//! Key material for did:key and related cryptographic operations
//!
//! This module contains types for managing cryptographic key material
//! associated with DIDs, including generation, serialization, and encoding.

use affinidi_crypto::{JWK, KeyType, Params};
use affinidi_encoding::{
    ED25519_PRIV, ED25519_PUB, P256_PRIV, P256_PUB, P384_PRIV, P384_PUB, SECP256K1_PRIV,
    SECP256K1_PUB, X25519_PRIV, X25519_PUB,
};
#[cfg(feature = "ml-dsa")]
use affinidi_encoding::{
    ML_DSA_44_PRIV_SEED, ML_DSA_44_PUB, ML_DSA_65_PRIV_SEED, ML_DSA_65_PUB, ML_DSA_87_PRIV_SEED,
    ML_DSA_87_PUB,
};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors related to key material operations
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum KeyError {
    #[error("Key error: {0}")]
    Key(String),

    #[error("Unsupported key type: {0}")]
    UnsupportedKeyType(String),

    #[error("Encoding error: {0}")]
    Encoding(#[from] affinidi_encoding::EncodingError),

    #[error("Crypto error: {0}")]
    Crypto(#[from] affinidi_crypto::CryptoError),
}

/// Type of key material for DID Document verification methods
#[derive(Debug, Clone, Deserialize, Serialize, Zeroize, PartialEq, Eq)]
pub enum KeyMaterialType {
    JsonWebKey2020,
    Multikey,
    X25519KeyAgreementKey2019,
    X25519KeyAgreementKey2020,
    Ed25519VerificationKey2018,
    Ed25519VerificationKey2020,
    EcdsaSecp256k1VerificationKey2019,
    Other,
}

/// Serialization format for key material
///
/// `Debug` shows which format it is, never the private key.
#[derive(Clone, Deserialize, Serialize, Zeroize)]
pub enum KeyMaterialFormat {
    #[serde(rename = "privateKeyJwk", rename_all = "camelCase")]
    JWK(JWK),

    #[serde(rename_all = "camelCase")]
    Multibase { private_key_multibase: String },

    #[serde(rename_all = "camelCase")]
    Base58 { private_key_base58: String },
}

/// What `Debug` prints in place of private key material.
const REDACTED: &str = "<redacted>";

impl std::fmt::Debug for KeyMaterialFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::JWK(jwk) => f.debug_tuple("JWK").field(jwk).finish(),
            Self::Multibase { .. } => f
                .debug_struct("Multibase")
                .field("private_key_multibase", &REDACTED)
                .finish(),
            Self::Base58 { .. } => f
                .debug_struct("Base58")
                .field("private_key_base58", &REDACTED)
                .finish(),
        }
    }
}

/// Shadow struct for deserialization
#[derive(Deserialize)]
struct KeyMaterialShadow {
    id: String,
    #[serde(rename = "type")]
    type_: KeyMaterialType,
    #[serde(flatten)]
    format: KeyMaterialFormat,
}

/// Key material associated with a DID
///
/// Contains both public and private key bytes along with metadata.
/// This type securely manages cryptographic key material and supports
/// various serialization formats (JWK, multibase). `Debug` never prints the
/// private key.
#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(try_from = "KeyMaterialShadow")]
pub struct KeyMaterial {
    /// Key ID (typically a DID URL like `did:key:z6Mk...#z6Mk...`)
    pub id: String,

    /// Type for DID Document verification methods
    #[serde(rename = "type")]
    pub type_: KeyMaterialType,

    /// Serialized form of the key
    #[serde(flatten)]
    pub format: KeyMaterialFormat,

    /// Raw private key bytes
    #[serde(skip)]
    pub(crate) private_bytes: Vec<u8>,

    /// Raw public key bytes
    #[serde(skip)]
    pub(crate) public_bytes: Vec<u8>,

    /// Cryptographic algorithm
    #[serde(skip)]
    pub(crate) key_type: KeyType,
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyMaterial")
            .field("id", &self.id)
            .field("type_", &self.type_)
            .field("format", &self.format)
            .field("private_bytes", &REDACTED)
            .field("public_bytes", &self.public_bytes)
            .field("key_type", &self.key_type)
            .finish()
    }
}

impl TryFrom<KeyMaterialShadow> for KeyMaterial {
    type Error = KeyError;

    fn try_from(shadow: KeyMaterialShadow) -> Result<Self, Self::Error> {
        match shadow.format {
            KeyMaterialFormat::JWK(jwk) => {
                let mut key = KeyMaterial::from_jwk(&jwk)?;
                key.id = shadow.id;
                key.type_ = shadow.type_;
                Ok(key)
            }
            _ => Err(KeyError::Key("Unsupported key material format".into())),
        }
    }
}

impl KeyMaterial {
    // ========== Generation Methods ==========

    /// Generate a new key pair of the specified type
    ///
    /// A curve whose feature is off is unsupported here, the same as a key
    /// type this crate has no generator for.
    pub fn generate(key_type: KeyType) -> Result<Self, KeyError> {
        match key_type {
            #[cfg(feature = "ed25519")]
            KeyType::Ed25519 => Ok(Self::generate_ed25519(None)),
            #[cfg(feature = "ed25519")]
            KeyType::X25519 => Self::generate_x25519(None),
            #[cfg(feature = "p256")]
            KeyType::P256 => Self::generate_p256(None),
            #[cfg(feature = "p384")]
            KeyType::P384 => Self::generate_p384(None),
            #[cfg(feature = "k256")]
            KeyType::Secp256k1 => Self::generate_secp256k1(None),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa44 => Ok(Self::generate_ml_dsa(
                affinidi_crypto::ml_dsa::ParameterSet::MlDsa44,
                None,
            )),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa65 => Ok(Self::generate_ml_dsa(
                affinidi_crypto::ml_dsa::ParameterSet::MlDsa65,
                None,
            )),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa87 => Ok(Self::generate_ml_dsa(
                affinidi_crypto::ml_dsa::ParameterSet::MlDsa87,
                None,
            )),
            _ => Err(KeyError::UnsupportedKeyType(format!("{key_type:?}"))),
        }
    }

    /// Generate an ML-DSA key pair (FIPS 204), optionally from a 32-byte
    /// seed. Its serialized form is the RFC 9964 AKP JWK, whose `priv` is the
    /// seed.
    #[cfg(feature = "ml-dsa")]
    pub fn generate_ml_dsa(
        parameter_set: affinidi_crypto::ml_dsa::ParameterSet,
        seed: Option<&[u8; 32]>,
    ) -> Self {
        let mut kp = parameter_set.generate(seed).into_parts();
        let seed: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
            kp.private_bytes
                .as_slice()
                .try_into()
                .expect("an ML-DSA key pair's private bytes are its 32-byte seed"),
        );
        let jwk = affinidi_crypto::ml_dsa::private_jwk(parameter_set, &seed);
        Self::from_parts(
            parameter_set.key_type(),
            std::mem::take(&mut *kp.private_bytes),
            kp.public_bytes,
            jwk,
        )
    }

    /// Generate a random Ed25519 signing key pair
    #[cfg(feature = "ed25519")]
    pub fn generate_ed25519(seed: Option<&[u8; 32]>) -> Self {
        let mut kp = affinidi_crypto::ed25519::generate(seed).into_parts();
        Self::from_parts(
            kp.key_type,
            std::mem::take(&mut *kp.private_bytes),
            kp.public_bytes,
            kp.jwk,
        )
    }

    /// Generate a random X25519 key agreement key pair
    #[cfg(feature = "ed25519")]
    pub fn generate_x25519(seed: Option<&[u8; 32]>) -> Result<Self, KeyError> {
        let mut kp = affinidi_crypto::ed25519::generate_x25519(seed).into_parts();
        Ok(Self::from_parts(
            kp.key_type,
            std::mem::take(&mut *kp.private_bytes),
            kp.public_bytes,
            kp.jwk,
        ))
    }

    /// Generate a random P-256 key pair
    #[cfg(feature = "p256")]
    pub fn generate_p256(seed: Option<&[u8]>) -> Result<Self, KeyError> {
        let mut kp = affinidi_crypto::p256::generate(seed)?.into_parts();
        Ok(Self::from_parts(
            kp.key_type,
            std::mem::take(&mut *kp.private_bytes),
            kp.public_bytes,
            kp.jwk,
        ))
    }

    /// Generate a random P-384 key pair
    #[cfg(feature = "p384")]
    pub fn generate_p384(seed: Option<&[u8]>) -> Result<Self, KeyError> {
        let mut kp = affinidi_crypto::p384::generate(seed)?.into_parts();
        Ok(Self::from_parts(
            kp.key_type,
            std::mem::take(&mut *kp.private_bytes),
            kp.public_bytes,
            kp.jwk,
        ))
    }

    /// Generate a random secp256k1 key pair
    #[cfg(feature = "k256")]
    pub fn generate_secp256k1(seed: Option<&[u8]>) -> Result<Self, KeyError> {
        let mut kp = affinidi_crypto::secp256k1::generate(seed)?.into_parts();
        Ok(Self::from_parts(
            kp.key_type,
            std::mem::take(&mut *kp.private_bytes),
            kp.public_bytes,
            kp.jwk,
        ))
    }

    /// Create KeyMaterial from raw key parts
    #[cfg(any(
        feature = "ed25519",
        feature = "p256",
        feature = "p384",
        feature = "k256",
        feature = "ml-dsa"
    ))]
    fn from_parts(
        key_type: KeyType,
        private_bytes: Vec<u8>,
        public_bytes: Vec<u8>,
        jwk: JWK,
    ) -> Self {
        KeyMaterial {
            id: String::new(),
            type_: KeyMaterialType::JsonWebKey2020,
            format: KeyMaterialFormat::JWK(jwk),
            private_bytes,
            public_bytes,
            key_type,
        }
    }

    // ========== Conversion Methods ==========

    /// Helper function to decode base64url to raw bytes
    fn decode_base64url(input: &str) -> Result<Vec<u8>, KeyError> {
        BASE64_URL_SAFE_NO_PAD
            .decode(input)
            .map_err(|e| KeyError::Key(format!("Failed to decode base64url: {e}")))
    }

    /// Creates KeyMaterial from a JWK
    pub fn from_jwk(jwk: &JWK) -> Result<Self, KeyError> {
        match &jwk.params {
            Params::EC(params) => {
                let key_type = KeyType::try_from(params.curve.as_str())?;
                let coordinate_len = ec_coordinate_length(key_type).ok_or_else(|| {
                    KeyError::UnsupportedKeyType(format!("{key_type:?} is not an EC curve"))
                })?;
                let x = Self::decode_base64url(&params.x)?;
                let y = Self::decode_base64url(&params.y)?;
                if x.len() != coordinate_len || y.len() != coordinate_len {
                    return Err(KeyError::Key(format!(
                        "{} JWK coordinates must be {coordinate_len} bytes each, got x: {}, y: {}",
                        params.curve,
                        x.len(),
                        y.len()
                    )));
                }

                // The SEC1 uncompressed form (`0x04 || x || y`) a generated
                // key carries, so `public_bytes` and `public_multibase` do not
                // depend on where the key came from. Right-length coordinates
                // are not enough: the point must lie on the named curve.
                let public_bytes = sec1_uncompressed(&x, &y);
                validate_ec_public_point(key_type, &public_bytes).map_err(|e| {
                    KeyError::Key(format!(
                        "{} JWK is not a valid public key: {e}",
                        params.curve
                    ))
                })?;

                Ok(KeyMaterial {
                    id: jwk.key_id.as_ref().unwrap_or(&String::new()).clone(),
                    type_: KeyMaterialType::JsonWebKey2020,
                    format: KeyMaterialFormat::JWK(jwk.clone()),
                    private_bytes: Self::decode_base64url(
                        params
                            .d
                            .as_ref()
                            .ok_or_else(|| KeyError::Key("Missing private key".into()))?,
                    )?,
                    public_bytes,
                    key_type,
                })
            }
            Params::OKP(params) => Ok(KeyMaterial {
                id: jwk.key_id.as_ref().unwrap_or(&String::new()).clone(),
                type_: KeyMaterialType::JsonWebKey2020,
                format: KeyMaterialFormat::JWK(jwk.clone()),
                private_bytes: Self::decode_base64url(
                    params
                        .d
                        .as_ref()
                        .ok_or_else(|| KeyError::Key("Missing private key".into()))?,
                )?,
                public_bytes: Self::decode_base64url(&params.x)?,
                key_type: KeyType::try_from(params.curve.as_str())?,
            }),
            // RFC 9964 AKP (ML-DSA): `alg` names the parameter set, `pub` must
            // have its length, `priv` must be the 32-byte seed deriving `pub`.
            #[cfg(feature = "ml-dsa")]
            Params::AKP(params) => {
                let key = affinidi_crypto::ml_dsa::decode_akp(params)?;
                let seed = key
                    .seed
                    .as_ref()
                    .ok_or_else(|| KeyError::Key("Missing private key".into()))?;
                Ok(KeyMaterial {
                    id: jwk.key_id.as_ref().unwrap_or(&String::new()).clone(),
                    type_: KeyMaterialType::JsonWebKey2020,
                    format: KeyMaterialFormat::JWK(jwk.clone()),
                    private_bytes: seed.to_vec(),
                    public_bytes: key.public_key.clone(),
                    key_type: key.parameter_set.key_type(),
                })
            }
            // `Params` is `#[non_exhaustive]`; reject unknown future kinds.
            _ => Err(KeyError::Key("unsupported JWK parameter kind".into())),
        }
    }

    /// Creates KeyMaterial from a JWK JSON value
    pub fn from_jwk_value(key_id: &str, jwk: &Value) -> Result<Self, KeyError> {
        let mut jwk: JWK = serde_json::from_value(jwk.clone())
            .map_err(|e| KeyError::Key(format!("Failed to parse JWK: {e}")))?;
        jwk.key_id = Some(key_id.to_string());
        Self::from_jwk(&jwk)
    }

    /// Get the public key as multibase (Base58btc) encoded string
    pub fn public_multibase(&self) -> Result<String, KeyError> {
        let codec = Self::public_codec(self.key_type)?;
        let bytes = self.compress_public_key()?;
        Ok(affinidi_encoding::encode_multikey(codec, &bytes))
    }

    /// Get the private key as multibase (Base58btc) encoded string
    pub fn private_multibase(&self) -> Result<String, KeyError> {
        let codec = Self::private_codec(self.key_type)?;
        Ok(affinidi_encoding::encode_multikey(
            codec,
            &self.private_bytes,
        ))
    }

    /// Map KeyType to public key codec.
    ///
    /// A key type with no codec here is an error. It used to map to codec 0,
    /// which encodes the key bytes under a multicodec that names no key type
    /// at all: a "multikey" nothing can decode correctly, produced without
    /// any error.
    fn public_codec(key_type: KeyType) -> Result<u64, KeyError> {
        match key_type {
            KeyType::Ed25519 => Ok(ED25519_PUB),
            KeyType::X25519 => Ok(X25519_PUB),
            KeyType::P256 => Ok(P256_PUB),
            KeyType::P384 => Ok(P384_PUB),
            KeyType::Secp256k1 => Ok(SECP256K1_PUB),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa44 => Ok(ML_DSA_44_PUB),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa65 => Ok(ML_DSA_65_PUB),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa87 => Ok(ML_DSA_87_PUB),
            other => Err(KeyError::UnsupportedKeyType(format!(
                "{other:?} has no public-key multicodec here"
            ))),
        }
    }

    /// Map KeyType to private key codec. As with [`Self::public_codec`], a
    /// key type with no codec is an error, never codec 0.
    fn private_codec(key_type: KeyType) -> Result<u64, KeyError> {
        match key_type {
            KeyType::Ed25519 => Ok(ED25519_PRIV),
            KeyType::X25519 => Ok(X25519_PRIV),
            KeyType::P256 => Ok(P256_PRIV),
            KeyType::P384 => Ok(P384_PRIV),
            KeyType::Secp256k1 => Ok(SECP256K1_PRIV),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa44 => Ok(ML_DSA_44_PRIV_SEED),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa65 => Ok(ML_DSA_65_PRIV_SEED),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa87 => Ok(ML_DSA_87_PRIV_SEED),
            other => Err(KeyError::UnsupportedKeyType(format!(
                "{other:?} has no private-key multicodec here"
            ))),
        }
    }

    /// Compress public key for EC curves (returns as-is for OKP)
    ///
    /// EC keys are held as SEC1 uncompressed points, `0x04 || x || y`.
    fn compress_public_key(&self) -> Result<Vec<u8>, KeyError> {
        match self.key_type {
            KeyType::Ed25519 | KeyType::X25519 => Ok(self.public_bytes.clone()),
            // An ML-DSA multikey carries the encoded verifying key as is.
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87 => Ok(self.public_bytes.clone()),
            KeyType::P256 | KeyType::Secp256k1 | KeyType::P384 => {
                let coordinate_len = ec_coordinate_length(self.key_type).unwrap_or_default();
                let bytes = &self.public_bytes;
                if bytes.len() != 1 + 2 * coordinate_len || bytes[0] != 0x04 {
                    return Err(KeyError::Key(format!(
                        "Invalid public key length: expected a {}-byte SEC1 uncompressed point, got {} bytes",
                        1 + 2 * coordinate_len,
                        bytes.len()
                    )));
                }
                let parity: u8 = if bytes[2 * coordinate_len].is_multiple_of(2) {
                    0x02
                } else {
                    0x03
                };
                let mut compressed = vec![parity];
                compressed.extend_from_slice(&bytes[1..=coordinate_len]);
                Ok(compressed)
            }
            _ => Err(KeyError::UnsupportedKeyType(format!("{:?}", self.key_type))),
        }
    }

    /// Get raw public key bytes
    pub fn public_bytes(&self) -> &[u8] {
        &self.public_bytes
    }

    /// Get raw private key bytes
    pub fn private_bytes(&self) -> &[u8] {
        &self.private_bytes
    }

    /// Get the key type
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// Convert Ed25519 key to X25519 for key agreement
    pub fn to_x25519(&self) -> Result<Self, KeyError> {
        if self.key_type != KeyType::Ed25519 {
            return Err(KeyError::Key(format!(
                "Can only convert Ed25519 to X25519, got {:?}",
                self.key_type
            )));
        }

        let x25519_private = affinidi_crypto::ed25519::ed25519_private_to_x25519(
            self.private_bytes
                .first_chunk::<32>()
                .ok_or_else(|| KeyError::Key("Invalid Ed25519 private key length".into()))?,
        );

        let x25519_sk = x25519_dalek::StaticSecret::from(x25519_private);
        let x25519_pk = x25519_dalek::PublicKey::from(&x25519_sk);

        let jwk = JWK::new(
            None,
            Params::OKP(affinidi_crypto::OctectParams::new(
                "X25519".to_string(),
                BASE64_URL_SAFE_NO_PAD.encode(x25519_pk.as_bytes()),
                Some(BASE64_URL_SAFE_NO_PAD.encode(x25519_sk.as_bytes())),
            )),
        );

        let mut key = Self::from_jwk(&jwk)?;
        key.id = self.id.clone();
        Ok(key)
    }
}

/// The length of one affine coordinate of an EC curve's public key, or `None`
/// for a key type that is not an EC curve.
pub(crate) fn ec_coordinate_length(key_type: KeyType) -> Option<usize> {
    match key_type {
        KeyType::P256 | KeyType::Secp256k1 => Some(32),
        KeyType::P384 => Some(48),
        KeyType::P521 => Some(66),
        _ => None,
    }
}

/// Check that `point` (SEC1, compressed or uncompressed) is a valid public key
/// on `key_type`'s curve: well formed, of the curve's length, and on the curve
/// (which also excludes the identity, which SEC1 cannot encode as a
/// coordinate pair). The curve arithmetic is `affinidi-crypto`'s.
///
/// A key type that is not an EC curve is an error.
pub(crate) fn validate_ec_public_point(key_type: KeyType, point: &[u8]) -> Result<(), String> {
    let checked = match key_type {
        KeyType::P256 => affinidi_crypto::p256::public_jwk(point),
        KeyType::P384 => affinidi_crypto::p384::public_jwk(point),
        KeyType::P521 => affinidi_crypto::p521::public_jwk(point),
        KeyType::Secp256k1 => affinidi_crypto::secp256k1::public_jwk(point),
        other => return Err(format!("{other:?} is not an EC curve")),
    };
    checked.map(|_| ()).map_err(|e| e.to_string())
}

/// An EC public key as a SEC1 uncompressed point: `0x04 || x || y`.
pub(crate) fn sec1_uncompressed(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut point = Vec::with_capacity(1 + x.len() + y.len());
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    point
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A key type with no multicodec is an error, never codec 0. P-521 key
    /// material loads from a JWK but has no codec here.
    #[test]
    fn a_key_type_without_a_codec_is_refused_not_encoded_as_codec_0() {
        let jwk = affinidi_crypto::p521::generate(None).unwrap().into_jwk();
        let key = KeyMaterial::from_jwk(&jwk).expect("a P-521 JWK loads");
        assert!(matches!(
            key.private_multibase(),
            Err(KeyError::UnsupportedKeyType(_))
        ));
        assert!(matches!(
            key.public_multibase(),
            Err(KeyError::UnsupportedKeyType(_))
        ));
        assert!(KeyMaterial::public_codec(KeyType::Unknown).is_err());
        assert!(KeyMaterial::private_codec(KeyType::Unknown).is_err());
    }

    /// Every ML-DSA parameter set generates, serializes as an AKP JWK, reads
    /// back, and encodes under its registered multicodecs.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_keys_generate_and_round_trip() {
        use affinidi_crypto::ml_dsa::ParameterSet;
        for set in ParameterSet::ALL {
            let key = KeyMaterial::generate(set.key_type()).expect("generates");
            assert_eq!(key.key_type(), set.key_type());
            assert_eq!(key.public_bytes().len(), set.public_key_len());
            assert_eq!(key.private_bytes().len(), 32);

            let (codec, public) =
                affinidi_encoding::decode_multikey_checked(&key.public_multibase().unwrap())
                    .unwrap();
            assert_eq!(codec.to_u64(), set.public_codec(), "{set}");
            assert_eq!(public, key.public_bytes());
            let (codec, seed) =
                affinidi_encoding::decode_multikey_checked(&key.private_multibase().unwrap())
                    .unwrap();
            assert_eq!(codec.to_u64(), set.private_seed_codec(), "{set}");
            assert_eq!(seed, key.private_bytes());

            let json = serde_json::to_value(&key).unwrap();
            assert_eq!(json["privateKeyJwk"]["kty"], "AKP", "{set}");
            assert_eq!(json["privateKeyJwk"]["alg"], set.alg(), "{set}");
            let read: KeyMaterial = serde_json::from_value(json).unwrap();
            assert_eq!(read.public_bytes(), key.public_bytes());
            assert_eq!(read.private_bytes(), key.private_bytes());
            assert_eq!(read.key_type(), set.key_type());

            let (did, generated) = crate::DID::generate_key(set.key_type()).unwrap();
            assert!(generated.id.starts_with(&did.to_string()));
        }
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_akp_jwk_negatives_are_refused() {
        use affinidi_crypto::ml_dsa::ParameterSet;
        let key = KeyMaterial::generate_ml_dsa(ParameterSet::MlDsa65, Some(&[3u8; 32]));
        let KeyMaterialFormat::JWK(jwk) = &key.format else {
            panic!("a generated key carries a JWK");
        };
        let value = serde_json::to_value(jwk).unwrap();

        let mut short_seed = value.clone();
        short_seed["priv"] = json!(BASE64_URL_SAFE_NO_PAD.encode([3u8; 16]));
        KeyMaterial::from_jwk_value("k", &short_seed).expect_err("16-byte seed");

        let mut wrong_alg = value.clone();
        wrong_alg["alg"] = json!("ML-DSA-87");
        KeyMaterial::from_jwk_value("k", &wrong_alg).expect_err("alg/key mismatch");

        let mut public_only = value;
        public_only.as_object_mut().unwrap().remove("priv");
        KeyMaterial::from_jwk_value("k", &public_only).expect_err("no private key");
    }

    /// A generated EC key, serialized and read back or rebuilt from its JWK,
    /// keeps its public bytes (SEC1 uncompressed) and its multikey.
    #[cfg(any(feature = "p256", feature = "p384", feature = "k256"))]
    fn assert_ec_round_trip(generated: KeyMaterial, sec1_len: usize) {
        assert_eq!(generated.public_bytes().len(), sec1_len);
        assert_eq!(generated.public_bytes()[0], 0x04);
        let multibase = generated.public_multibase().expect("multibase");

        let json = serde_json::to_value(&generated).expect("serializes");
        let read: KeyMaterial = serde_json::from_value(json).expect("deserializes");
        assert_eq!(read.key_type(), generated.key_type());
        assert_eq!(read.public_bytes(), generated.public_bytes());
        assert_eq!(read.public_multibase().expect("multibase"), multibase);

        let KeyMaterialFormat::JWK(jwk) = &generated.format else {
            panic!("a generated key carries a JWK");
        };
        let from_jwk = KeyMaterial::from_jwk(jwk).expect("from_jwk");
        assert_eq!(from_jwk.public_bytes(), generated.public_bytes());
        assert_eq!(from_jwk.public_multibase().expect("multibase"), multibase);
    }

    #[cfg(feature = "p256")]
    #[test]
    fn p256_from_jwk_matches_the_generated_key() {
        assert_ec_round_trip(KeyMaterial::generate_p256(None).unwrap(), 65);
    }

    #[cfg(feature = "p384")]
    #[test]
    fn p384_from_jwk_matches_the_generated_key() {
        assert_ec_round_trip(KeyMaterial::generate_p384(None).unwrap(), 97);
    }

    #[cfg(feature = "k256")]
    #[test]
    fn secp256k1_from_jwk_matches_the_generated_key() {
        assert_ec_round_trip(KeyMaterial::generate_secp256k1(None).unwrap(), 65);
    }

    #[cfg(feature = "p256")]
    #[test]
    fn from_jwk_refuses_ec_coordinates_of_the_wrong_length() {
        let key = KeyMaterial::generate_p256(None).unwrap();
        let KeyMaterialFormat::JWK(jwk) = &key.format else {
            panic!("a generated key carries a JWK");
        };
        let mut value = serde_json::to_value(jwk).unwrap();
        // One byte too long, then one byte too short.
        for x in [vec![7u8; 33], vec![7u8; 31]] {
            value["x"] = json!(BASE64_URL_SAFE_NO_PAD.encode(&x));
            let err = KeyMaterial::from_jwk_value("k", &value).expect_err("wrong length");
            assert!(err.to_string().contains("32 bytes"), "{err}");
        }
    }

    /// Right-length coordinates that are not a point on the curve are
    /// refused, for every EC curve: flipping a bit of `y` takes a valid key
    /// off its curve.
    #[cfg(all(feature = "p256", feature = "p384", feature = "k256"))]
    #[test]
    fn from_jwk_refuses_points_off_the_curve() {
        for key in [
            KeyMaterial::generate_p256(None).unwrap(),
            KeyMaterial::generate_p384(None).unwrap(),
            KeyMaterial::generate_secp256k1(None).unwrap(),
        ] {
            let KeyMaterialFormat::JWK(jwk) = &key.format else {
                panic!("a generated key carries a JWK");
            };
            let mut value = serde_json::to_value(jwk).unwrap();
            let mut y = BASE64_URL_SAFE_NO_PAD
                .decode(value["y"].as_str().unwrap())
                .unwrap();
            *y.last_mut().unwrap() ^= 1;
            value["y"] = json!(BASE64_URL_SAFE_NO_PAD.encode(&y));
            let err = KeyMaterial::from_jwk_value("k", &value).expect_err("off the curve");
            assert!(err.to_string().contains("not a valid public key"), "{err}");
            // All-zero coordinates are not a point either.
            let len = y.len();
            value["x"] = json!(BASE64_URL_SAFE_NO_PAD.encode(vec![0u8; len]));
            value["y"] = json!(BASE64_URL_SAFE_NO_PAD.encode(vec![0u8; len]));
            KeyMaterial::from_jwk_value("k", &value).expect_err("zero point");
        }
    }

    #[test]
    fn debug_does_not_print_the_private_key() {
        let jwk = json!({
            "crv": "Ed25519",
            "d": "ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM",
            "kty": "OKP",
            "x": "d17TbZmkoYHZUQpzJTcuOtq0tjWYm8CKvKGYHDW6ZaE"
        });
        let key = KeyMaterial::from_jwk_value("test", &jwk).expect("parses");
        let printed = format!("{key:?}");
        assert!(
            !printed.contains(&format!("{:?}", key.private_bytes)),
            "{printed}"
        );
        assert!(
            !printed.contains("ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM"),
            "{printed}"
        );
        assert!(
            printed.contains("private_bytes: \"<redacted>\""),
            "{printed}"
        );
        assert!(
            printed.contains(&format!("{:?}", key.public_bytes)),
            "{printed}"
        );
        let pretty = format!("{key:#?}");
        assert!(
            !pretty.contains("ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM"),
            "{pretty}"
        );
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn debug_of_a_generated_key_does_not_print_the_private_key() {
        let key = KeyMaterial::generate_ed25519(Some(&[7u8; 32]));
        let printed = format!("{key:?}");
        assert!(
            !printed.contains(&format!("{:?}", key.private_bytes())),
            "{printed}"
        );
        let multibase = key.private_multibase().expect("multibase");
        assert!(!printed.contains(&multibase), "{printed}");
    }

    #[test]
    fn debug_of_a_multibase_or_base58_format_does_not_print_the_key() {
        let multibase = KeyMaterialFormat::Multibase {
            private_key_multibase: "z3u2secretmultibase".into(),
        };
        let base58 = KeyMaterialFormat::Base58 {
            private_key_base58: "secretbase58".into(),
        };
        let printed = format!("{multibase:?} {base58:?}");
        assert!(!printed.contains("secret"), "{printed}");
        assert_eq!(
            printed,
            "Multibase { private_key_multibase: \"<redacted>\" } \
             Base58 { private_key_base58: \"<redacted>\" }"
        );
    }

    #[test]
    fn test_from_jwk_ed25519() {
        let jwk = json!({
            "crv": "Ed25519",
            "d": "ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM",
            "kty": "OKP",
            "x": "d17TbZmkoYHZUQpzJTcuOtq0tjWYm8CKvKGYHDW6ZaE"
        });

        let key = KeyMaterial::from_jwk_value("test", &jwk).expect("Failed to parse JWK");
        assert_eq!(key.key_type, KeyType::Ed25519);
        assert!(!key.private_bytes.is_empty());
        assert!(!key.public_bytes.is_empty());
    }

    #[test]
    fn test_to_x25519() {
        let jwk = json!({
            "crv": "Ed25519",
            "d": "ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM",
            "kty": "OKP",
            "x": "d17TbZmkoYHZUQpzJTcuOtq0tjWYm8CKvKGYHDW6ZaE"
        });

        let ed25519 = KeyMaterial::from_jwk_value("test", &jwk).expect("Failed to parse JWK");
        let x25519 = ed25519.to_x25519().expect("Failed to convert to X25519");

        assert_eq!(x25519.key_type, KeyType::X25519);
    }
}
