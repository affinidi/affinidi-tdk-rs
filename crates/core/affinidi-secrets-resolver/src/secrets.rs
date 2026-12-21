/*!
Handles Secrets - mainly used for internal representation and for saving to files (should always be encrypted)

*/

#[cfg(feature = "slh-dsa")]
use crate::multicodec::SLH_DSA_SHA2_128S_PUB;
#[cfg(feature = "ml-dsa")]
use crate::multicodec::{
    ML_DSA_44_PRIV_SEED, ML_DSA_44_PUB, ML_DSA_65_PRIV_SEED, ML_DSA_65_PUB, ML_DSA_87_PRIV_SEED,
    ML_DSA_87_PUB,
};
#[cfg(feature = "ml-kem")]
use crate::multicodec::{ML_KEM_768_PRIV, ML_KEM_768_PUB, ML_KEM_1024_PRIV, ML_KEM_1024_PUB};
use crate::{
    errors::{Result, SecretsResolverError},
    multicodec::{
        ED25519_PRIV, ED25519_PUB, MultiEncoded, MultiEncodedBuf, P256_PRIV, P256_PUB, P384_PRIV,
        P384_PUB, P521_PRIV, P521_PUB, SECP256K1_PRIV, SECP256K1_PUB, X25519_PRIV, X25519_PUB,
    },
};
pub use affinidi_crypto::KeyType;
use affinidi_crypto::{JWK, OctectParams, Params};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tracing::warn;
use unsigned_varint::encode as varint_encode;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A Shadow inner struct that helps with deserializing
/// Allows for post-processing of the JWK material
#[derive(Deserialize)]
struct SecretShadow {
    id: String,
    #[serde(rename = "type")]
    type_: SecretType,
    #[serde(flatten)]
    secret_material: SecretMaterial,
}

/// Public Structure that manages everything to do with Keys and Secrets
#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(try_from = "SecretShadow")]
pub struct Secret {
    /// A key ID identifying a secret (private key).
    pub id: String,

    /// Must have the same semantics as type ('type' field) of the corresponding method in DID Doc containing a public key.
    #[serde(rename = "type")]
    pub type_: SecretType,

    /// Value of the secret (private key)
    #[serde(flatten)]
    pub secret_material: SecretMaterial,

    /// Performance cheat to hold private key material in a single field
    #[serde(skip)]
    pub(crate) private_bytes: Vec<u8>,

    /// Performance cheat to hold public key material in a single field
    #[serde(skip)]
    pub(crate) public_bytes: Vec<u8>,

    /// What crypto type is this secret
    #[serde(skip)]
    pub(crate) key_type: KeyType,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret")
            .field("id", &self.id)
            .field("type_", &self.type_)
            .field("key_type", &self.key_type)
            .field("secret_material", &"[REDACTED]")
            .field("private_bytes", &"[REDACTED]")
            .field("public_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Converts the inner Secret Shadow to a public Shadow Struct
/// Handles post-deserializing crypto functions to populate a full Secret Struct
impl TryFrom<SecretShadow> for Secret {
    type Error = SecretsResolverError;

    fn try_from(shadow: SecretShadow) -> Result<Self> {
        match shadow.secret_material {
            SecretMaterial::JWK(jwk) => {
                let mut secret = Secret::from_jwk(&jwk)?;
                if !shadow.type_.fits(secret.key_type) {
                    return Err(SecretsResolverError::KeyError(format!(
                        "secret type {:?} does not match its {} key",
                        shadow.type_, secret.key_type
                    )));
                }
                secret.id = shadow.id;
                secret.type_ = shadow.type_;
                Ok(secret)
            }
            SecretMaterial::PrivateKeyMultibase(private) => {
                Secret::from_multibase(&private, Some(&shadow.id))
            }
            _ => Err(SecretsResolverError::KeyError(
                "Unsupported secret material type".into(),
            )),
        }
    }
}

/// Compresses a SEC1 uncompressed EC point (`0x04 || x || y`) to the
/// multicodec-encoded compressed form (`parity || x`), wrapped with
/// the given public-key codec. Returns `KeyError` if `public_bytes` is
/// too short for the claimed curve instead of panicking.
/// Decodes a base58btc multibase string (`z` prefix) into a buffer that is
/// wiped when dropped.
fn decode_base58btc_zeroizing(
    key: &str,
) -> std::result::Result<Zeroizing<Vec<u8>>, affinidi_encoding::EncodingError> {
    affinidi_encoding::decode_base58btc(key).map(Zeroizing::new)
}

/// Refuses key bytes whose length differs from what their multicodec requires
/// (codecs without a fixed length pass).
fn check_key_length(encoded: &MultiEncoded) -> Result<()> {
    let codec = encoded.codec_type();
    match codec.expected_key_length() {
        Some(expected) if encoded.data().len() != expected => {
            Err(SecretsResolverError::KeyError(format!(
                "Invalid key length for codec 0x{:x}: expected {expected} bytes, got {}",
                codec.to_u64(),
                encoded.data().len()
            )))
        }
        _ => Ok(()),
    }
}

fn compress_ec_point(
    public_bytes: &[u8],
    compressed_len: usize,
    codec: u64,
) -> Result<MultiEncodedBuf> {
    let coord_len = compressed_len - 1;
    let required = 1 + 2 * coord_len; // 0x04 || x || y
    if public_bytes.len() < required {
        return Err(SecretsResolverError::KeyError(format!(
            "public_bytes too short to compress: expected >= {required} bytes, got {}",
            public_bytes.len()
        )));
    }
    let last_y_byte = public_bytes[required - 1];
    let parity: u8 = if last_y_byte.is_multiple_of(2) {
        0x02
    } else {
        0x03
    };
    let mut compressed: Vec<u8> = Vec::with_capacity(compressed_len);
    compressed.push(parity);
    compressed.extend_from_slice(&public_bytes[1..=coord_len]);
    Ok(MultiEncodedBuf::encode_bytes(codec, &compressed))
}

/// Refuses a JWK member whose decoded length is not the curve's.
fn check_len(curve: &str, member: &str, bytes: &[u8], expected: usize) -> Result<()> {
    if bytes.len() != expected {
        return Err(SecretsResolverError::KeyError(format!(
            "{curve} JWK `{member}` must be {expected} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(())
}

fn pair_mismatch(key_type: KeyType) -> SecretsResolverError {
    SecretsResolverError::KeyError(format!(
        "{key_type:?} JWK public key does not match its private key `d`"
    ))
}

/// Checks that the SEC1 uncompressed `public` point is the public key of `d`.
/// A curve whose feature is not compiled in is only length-checked.
fn check_ec_pair(key_type: KeyType, d: &[u8], public: &[u8]) -> Result<()> {
    let derived: Vec<u8> = match key_type {
        #[cfg(feature = "p256")]
        KeyType::P256 => {
            affinidi_crypto::p256::generate(Some(d))?
                .into_parts()
                .public_bytes
        }
        #[cfg(feature = "k256")]
        KeyType::Secp256k1 => {
            affinidi_crypto::secp256k1::generate(Some(d))?
                .into_parts()
                .public_bytes
        }
        #[cfg(feature = "p384")]
        KeyType::P384 => {
            affinidi_crypto::p384::generate(Some(d))?
                .into_parts()
                .public_bytes
        }
        #[cfg(feature = "p521")]
        KeyType::P521 => {
            affinidi_crypto::p521::generate(Some(d))?
                .into_parts()
                .public_bytes
        }
        _ => {
            let _ = d;
            return Ok(());
        }
    };
    if derived != public {
        return Err(pair_mismatch(key_type));
    }
    Ok(())
}

/// Checks that `x` is the public key of `d` for Ed25519 / X25519.
fn check_okp_pair(key_type: KeyType, d: &[u8], x: &[u8]) -> Result<()> {
    let Some(seed) = d.first_chunk::<32>() else {
        return Err(pair_mismatch(key_type));
    };
    let derived: [u8; 32] = match key_type {
        KeyType::X25519 => PublicKey::from(&StaticSecret::from(*seed)).to_bytes(),
        #[cfg(feature = "ed25519")]
        KeyType::Ed25519 => {
            let public = affinidi_crypto::ed25519::generate(Some(seed))
                .into_parts()
                .public_bytes;
            match public.as_slice().try_into() {
                Ok(public) => public,
                Err(_) => return Err(pair_mismatch(key_type)),
            }
        }
        _ => return Ok(()),
    };
    if derived != x {
        return Err(pair_mismatch(key_type));
    }
    Ok(())
}

impl Secret {
    /// Helper function to get raw bytes
    fn convert_to_raw(input: &str) -> Result<Vec<u8>> {
        BASE64_URL_SAFE_NO_PAD
            .decode(input)
            .map_err(|e| SecretsResolverError::KeyError(format!("Failed to decode base64url: {e}")))
    }

    /// Converts a JWK to a Secret
    ///
    /// The key material is validated: `d`, `x` and `y` must have the lengths
    /// the curve requires (32 bytes for Ed25519, X25519, P-256 and secp256k1
    /// coordinates; 48 for P-384; 66 for P-521), an EC JWK must name one of
    /// those four curves, and where the curve is compiled in, `x`/`y` must be
    /// the public key of `d`.
    ///
    /// EC public bytes are held as the SEC1 uncompressed point
    /// `0x04 || x || y`, the same form the `generate_*` constructors produce,
    /// so a secret loaded from a JWK and one generated from the same scalar
    /// are indistinguishable.
    pub fn from_jwk(jwk: &JWK) -> Result<Self> {
        let missing_d =
            || SecretsResolverError::KeyError("Must have secret key available".to_string());
        match &jwk.params {
            Params::EC(params) => {
                let key_type = KeyType::try_from(params.curve.as_str())?;
                let coord_len = match key_type {
                    KeyType::P256 | KeyType::Secp256k1 => 32,
                    KeyType::P384 => 48,
                    KeyType::P521 => 66,
                    other => {
                        return Err(SecretsResolverError::KeyError(format!(
                            "EC JWK names curve {:?} ({other:?}), which is not an EC curve",
                            params.curve
                        )));
                    }
                };
                let x = Secret::convert_to_raw(&params.x)?;
                let y = Secret::convert_to_raw(&params.y)?;
                let d = Zeroizing::new(Secret::convert_to_raw(
                    params.d.as_ref().ok_or_else(missing_d)?,
                )?);
                check_len(&params.curve, "x", &x, coord_len)?;
                check_len(&params.curve, "y", &y, coord_len)?;
                check_len(&params.curve, "d", &d, coord_len)?;

                let mut public_bytes = Vec::with_capacity(1 + 2 * coord_len);
                public_bytes.push(0x04);
                public_bytes.extend_from_slice(&x);
                public_bytes.extend_from_slice(&y);
                check_ec_pair(key_type, &d, &public_bytes)?;

                Ok(Secret {
                    id: jwk.key_id.clone().unwrap_or_default(),
                    type_: SecretType::JsonWebKey2020,
                    secret_material: SecretMaterial::JWK(jwk.to_owned()),
                    private_bytes: d.to_vec(),
                    public_bytes,
                    key_type,
                })
            }
            Params::OKP(params) => {
                let key_type = KeyType::try_from(params.curve.as_str())?;
                let x = Secret::convert_to_raw(&params.x)?;
                let d = Zeroizing::new(Secret::convert_to_raw(
                    params.d.as_ref().ok_or_else(missing_d)?,
                )?);
                // OKP (RFC 8037) is only defined here for Ed25519 and X25519.
                // Any other curve name is refused rather than stored with an
                // unchecked `x` and `d`: ML-DSA keys are AKP JWKs, and no
                // other key type is written as OKP.
                if !matches!(key_type, KeyType::Ed25519 | KeyType::X25519) {
                    return Err(SecretsResolverError::KeyError(format!(
                        "unsupported OKP curve {}",
                        params.curve
                    )));
                }
                check_len(&params.curve, "x", &x, 32)?;
                check_len(&params.curve, "d", &d, 32)?;
                check_okp_pair(key_type, &d, &x)?;
                Ok(Secret {
                    id: jwk.key_id.clone().unwrap_or_default(),
                    type_: SecretType::JsonWebKey2020,
                    secret_material: SecretMaterial::JWK(jwk.to_owned()),
                    private_bytes: d.to_vec(),
                    public_bytes: x,
                    key_type,
                })
            }
            // RFC 9964 AKP: an `HPKE-10-KE` key or an ML-DSA key, each with a
            // seed as `priv`. The decoders refuse an unknown `alg`, a `pub` of
            // the wrong length, a seed that is not 32 bytes and a `pub` the
            // seed does not derive.
            #[cfg(feature = "hpke-10-ke")]
            Params::AKP(params) if params.alg == affinidi_crypto::hpke_10_ke::ALG => {
                let key = affinidi_crypto::hpke_10_ke::decode_akp(params)?;
                let private = key.private_key.as_ref().ok_or_else(missing_d)?;
                Ok(Secret {
                    id: jwk.key_id.clone().unwrap_or_default(),
                    type_: SecretType::JsonWebKey2020,
                    secret_material: SecretMaterial::JWK(jwk.to_owned()),
                    private_bytes: private.seed().to_vec(),
                    public_bytes: key.public_key.to_bytes().to_vec(),
                    key_type: KeyType::Hpke10Ke,
                })
            }
            #[cfg(all(feature = "ml-dsa", not(feature = "hpke-10-ke")))]
            Params::AKP(params) if params.alg == "HPKE-10-KE" => {
                Err(SecretsResolverError::KeyError(
                    "an HPKE-10-KE AKP JWK needs the `hpke-10-ke` feature".to_string(),
                ))
            }
            #[cfg(feature = "ml-dsa")]
            Params::AKP(params) => {
                let key = affinidi_crypto::ml_dsa::decode_akp(params)?;
                let seed = key.seed.as_ref().ok_or_else(missing_d)?;
                Ok(Secret {
                    id: jwk.key_id.clone().unwrap_or_default(),
                    type_: SecretType::JsonWebKey2020,
                    secret_material: SecretMaterial::JWK(jwk.to_owned()),
                    private_bytes: seed.to_vec(),
                    public_bytes: key.public_key.clone(),
                    key_type: key.parameter_set.key_type(),
                })
            }
            #[cfg(all(not(feature = "ml-dsa"), feature = "hpke-10-ke"))]
            Params::AKP(_) => Err(SecretsResolverError::KeyError(
                "an ML-DSA AKP JWK needs the `ml-dsa` feature".to_string(),
            )),
            #[cfg(not(any(feature = "ml-dsa", feature = "hpke-10-ke")))]
            Params::AKP(_) => Err(SecretsResolverError::KeyError(
                "AKP JWK needs the `ml-dsa` or `hpke-10-ke` feature".to_string(),
            )),
            // `Params` is `#[non_exhaustive]`; reject unknown future kinds.
            _ => Err(SecretsResolverError::KeyError(
                "unsupported JWK parameter kind".to_string(),
            )),
        }
    }

    /// The private AKP JWK (RFC 9964) of an ML-DSA secret: `alg`, `pub` and
    /// the 32-byte seed as `priv`, with this secret's id as `kid`.
    ///
    /// Refused for any other key type.
    #[cfg(feature = "ml-dsa")]
    pub fn to_ml_dsa_jwk(&self) -> Result<JWK> {
        let set = affinidi_crypto::ml_dsa::ParameterSet::from_key_type(self.key_type).ok_or_else(
            || {
                SecretsResolverError::KeyError(format!(
                    "{:?} is not an ML-DSA key; it has no AKP JWK",
                    self.key_type
                ))
            },
        )?;
        let seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(self.private_bytes.as_slice().try_into().map_err(|_| {
                SecretsResolverError::KeyError("ML-DSA seed must be 32 bytes".into())
            })?);
        let mut jwk = affinidi_crypto::ml_dsa::private_jwk(set, &seed);
        jwk.key_id = Some(self.id.clone());
        Ok(jwk)
    }

    /// Create a new Secret from a JWK held as a JSON [`Value`].
    ///
    /// `key_id` overrides any `kid` in the JWK.
    ///
    /// ```
    /// use affinidi_secrets_resolver::secrets::Secret;
    /// use serde_json::json;
    ///
    /// let jwk = json!({
    ///     "crv": "Ed25519",
    ///     "d": "ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM",
    ///     "kty": "OKP",
    ///     "x": "d17TbZmkoYHZUQpzJTcuOtq0tjWYm8CKvKGYHDW6ZaE"
    /// });
    ///
    /// let secret = Secret::from_jwk_value("did:example:123#key-1", &jwk)?;
    /// assert_eq!(secret.id, "did:example:123#key-1");
    /// # Ok::<(), affinidi_secrets_resolver::errors::SecretsResolverError>(())
    /// ```
    pub fn from_jwk_value(key_id: &str, jwk: &Value) -> Result<Self> {
        // Deserialize from the borrowed value: no copy of `d` outside the
        // (zeroize-on-drop) JWK.
        let mut jwk = JWK::deserialize(jwk)
            .map_err(|e| SecretsResolverError::KeyError(format!("Failed to parse JWK: {e}")))?;

        jwk.key_id = Some(key_id.to_string());
        Self::from_jwk(&jwk)
    }

    /// Create a new Secret from a JWK JSON string.
    ///
    /// `key_id` overrides any `kid` in the JWK.
    ///
    /// The private key in `jwk` stays in the caller's string, which this
    /// function cannot wipe. Hold it in a [`zeroize::Zeroizing`] buffer (or
    /// zeroize it after the call) where that matters.
    ///
    /// ```
    /// use affinidi_secrets_resolver::secrets::Secret;
    ///
    /// let jwk = r#"{
    ///     "crv": "Ed25519",
    ///     "d": "ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM",
    ///     "kty": "OKP",
    ///     "x": "d17TbZmkoYHZUQpzJTcuOtq0tjWYm8CKvKGYHDW6ZaE"
    /// }"#;
    ///
    /// let secret = Secret::from_jwk_str("did:example:123#key-1", jwk)?;
    /// assert_eq!(secret.id, "did:example:123#key-1");
    /// # Ok::<(), affinidi_secrets_resolver::errors::SecretsResolverError>(())
    /// ```
    pub fn from_jwk_str(key_id: &str, jwk: &str) -> Result<Self> {
        let mut jwk: JWK = serde_json::from_str(jwk)
            .map_err(|e| SecretsResolverError::KeyError(format!("Failed to parse JWK: {e}")))?;

        jwk.key_id = Some(key_id.to_string());
        Self::from_jwk(&jwk)
    }

    /// Create a new Secret from a JWK held as a JSON [`Value`].
    ///
    /// Despite the name this takes a [`Value`], not a string.
    #[deprecated(
        since = "0.5.15",
        note = "takes a `serde_json::Value`, not a string: use `from_jwk_value`, or `from_jwk_str` for a JSON string"
    )]
    pub fn from_str(key_id: &str, jwk: &Value) -> Result<Self> {
        Self::from_jwk_value(key_id, jwk)
    }

    /// Creates a secret from a multibase encoded key
    /// Inputs:
    /// private: multi-encoded private key string
    /// specified)
    /// kid: Optional Key ID (or random if not provided)
    ///
    pub fn from_multibase(private: &str, kid: Option<&str>) -> Result<Self> {
        let decoded = decode_base58btc_zeroizing(private).map_err(|e| {
            SecretsResolverError::KeyError(format!("Failed to decode private key: {e}"))
        })?;

        let private_bytes = MultiEncoded::new(decoded.as_slice())?;
        check_key_length(private_bytes)?;

        match private_bytes.codec() {
            ED25519_PRIV => {
                if private_bytes.data().len() != 32 {
                    return Err(SecretsResolverError::KeyError(
                        "Invalid ED25519 private key length".into(),
                    ));
                }
                let mut pb: [u8; 32] = [0; 32];
                pb.copy_from_slice(private_bytes.data());

                let secret = Secret::generate_ed25519(kid, Some(&pb));
                pb.zeroize();
                Ok(secret)
            }
            X25519_PRIV => {
                if private_bytes.data().len() != 32 {
                    return Err(SecretsResolverError::KeyError(
                        "Invalid X25519 private key length".into(),
                    ));
                }
                let mut pb: [u8; 32] = [0; 32];
                pb.copy_from_slice(private_bytes.data());

                let secret = Secret::generate_x25519(kid, Some(&pb));
                pb.zeroize();
                secret
            }
            P256_PRIV => {
                if private_bytes.data().len() != 32 {
                    return Err(SecretsResolverError::KeyError(
                        "Invalid P256 private key length".into(),
                    ));
                }

                Secret::generate_p256(kid, Some(private_bytes.data()))
            }
            P384_PRIV => Secret::generate_p384(kid, Some(private_bytes.data())),
            P521_PRIV => Secret::generate_p521(kid, Some(private_bytes.data())),
            SECP256K1_PRIV => Secret::generate_secp256k1(kid, Some(private_bytes.data())),
            #[cfg(feature = "ml-dsa")]
            ML_DSA_44_PRIV_SEED => {
                if private_bytes.data().len() != 32 {
                    return Err(SecretsResolverError::KeyError(
                        "Invalid ML-DSA-44 seed length".into(),
                    ));
                }
                let mut pb: [u8; 32] = [0; 32];
                pb.copy_from_slice(private_bytes.data());
                let s = Secret::generate_ml_dsa_44(kid, Some(&pb));
                pb.zeroize();
                Ok(s)
            }
            #[cfg(feature = "ml-dsa")]
            ML_DSA_65_PRIV_SEED => {
                if private_bytes.data().len() != 32 {
                    return Err(SecretsResolverError::KeyError(
                        "Invalid ML-DSA-65 seed length".into(),
                    ));
                }
                let mut pb: [u8; 32] = [0; 32];
                pb.copy_from_slice(private_bytes.data());
                let s = Secret::generate_ml_dsa_65(kid, Some(&pb));
                pb.zeroize();
                Ok(s)
            }
            #[cfg(feature = "ml-dsa")]
            ML_DSA_87_PRIV_SEED => {
                if private_bytes.data().len() != 32 {
                    return Err(SecretsResolverError::KeyError(
                        "Invalid ML-DSA-87 seed length".into(),
                    ));
                }
                let mut pb: [u8; 32] = [0; 32];
                pb.copy_from_slice(private_bytes.data());
                let s = Secret::generate_ml_dsa_87(kid, Some(&pb));
                pb.zeroize();
                Ok(s)
            }
            #[cfg(feature = "ml-kem")]
            ML_KEM_768_PRIV => Secret::from_ml_kem_768_bytes(kid, private_bytes.data()),
            #[cfg(feature = "ml-kem")]
            ML_KEM_1024_PRIV => Secret::from_ml_kem_1024_bytes(kid, private_bytes.data()),
            _ => Err(SecretsResolverError::KeyError(
                "Unsupported key type in from_multibase".into(),
            )),
        }
    }

    /// Decodes a multikey to raw bytes.
    ///
    /// The intermediate decoding is wiped. For a private key, prefer
    /// [`Secret::decode_multikey_zeroizing`], whose result is wiped on drop
    /// too.
    pub fn decode_multikey(key: &str) -> Result<Vec<u8>> {
        Self::decode_multikey_zeroizing(key).map(|bytes| bytes.to_vec())
    }

    /// Decodes a multikey to raw bytes held in [`Zeroizing`], so a decoded
    /// private key is wiped when it is dropped.
    ///
    /// The key must be base58btc multibase (`z` prefix), the encoding every
    /// multikey uses, and for a codec with a known key length
    /// ([`Codec::expected_key_length`](affinidi_encoding::Codec::expected_key_length))
    /// carry exactly that many bytes: the same checks as
    /// [`affinidi_encoding::decode_multikey_checked`], with the intermediate
    /// buffers wiped.
    pub fn decode_multikey_zeroizing(key: &str) -> Result<Zeroizing<Vec<u8>>> {
        let decoded = decode_base58btc_zeroizing(key).map_err(|e| {
            SecretsResolverError::KeyError(format!("Failed to multibase.decode key: {e}"))
        })?;
        let bytes = MultiEncoded::new(decoded.as_slice()).map_err(|e| {
            SecretsResolverError::KeyError(format!("Failed to load decoded key: {e}"))
        })?;
        check_key_length(bytes)?;
        Ok(Zeroizing::new(bytes.data().to_vec()))
    }

    /// Get the multibase (Base58btc) encoded public key
    ///
    /// Every key type is encoded base58btc (`z`), ML-DSA keys included. For
    /// the encoding the W3C Quantum-Resistant Cryptosuites draft requires of
    /// an ML-DSA Multikey (base64url, `u`), use
    /// [`get_public_multikey`](Self::get_public_multikey).
    pub fn get_public_keymultibase(&self) -> Result<String> {
        let encoded = self.public_multicodec_bytes()?;
        Ok(affinidi_encoding::encode_base58btc(&encoded.into_bytes()))
    }

    /// Get the public key as a Multikey in the encoding its key type
    /// requires: base64url (`u`) for an ML-DSA key, as the W3C
    /// Quantum-Resistant Cryptosuites draft specifies, and base58btc (`z`)
    /// for every other key type, the same string as
    /// [`get_public_keymultibase`](Self::get_public_keymultibase).
    ///
    /// See [`affinidi_encoding::canonical_multikey_prefix`].
    pub fn get_public_multikey(&self) -> Result<String> {
        let encoded = self.public_multicodec_bytes()?;
        let multi = MultiEncoded::new(encoded.as_bytes())
            .map_err(|e| SecretsResolverError::KeyError(format!("Invalid multicodec: {e}")))?;
        Ok(affinidi_encoding::encode_multikey_canonical(
            multi.codec(),
            multi.data(),
        ))
    }

    /// Hash of [`get_public_multikey`](Self::get_public_multikey), in the
    /// format of [`base58_hash_string`](Self::base58_hash_string).
    pub fn get_public_multikey_hash(&self) -> Result<String> {
        Secret::base58_hash_string(&self.get_public_multikey()?)
    }

    /// The public key with its multicodec header, not yet multibase encoded.
    fn public_multicodec_bytes(&self) -> Result<MultiEncodedBuf> {
        let encoded = match self.key_type {
            KeyType::Ed25519 => MultiEncodedBuf::encode_bytes(ED25519_PUB, &self.public_bytes),
            KeyType::X25519 => MultiEncodedBuf::encode_bytes(X25519_PUB, &self.public_bytes),
            KeyType::P256 => compress_ec_point(&self.public_bytes, 33, P256_PUB)?,
            KeyType::P384 => compress_ec_point(&self.public_bytes, 49, P384_PUB)?,
            KeyType::P521 => compress_ec_point(&self.public_bytes, 67, P521_PUB)?,
            KeyType::Secp256k1 => compress_ec_point(&self.public_bytes, 33, SECP256K1_PUB)?,
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa44 => MultiEncodedBuf::encode_bytes(ML_DSA_44_PUB, &self.public_bytes),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa65 => MultiEncodedBuf::encode_bytes(ML_DSA_65_PUB, &self.public_bytes),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa87 => MultiEncodedBuf::encode_bytes(ML_DSA_87_PUB, &self.public_bytes),
            #[cfg(feature = "slh-dsa")]
            KeyType::SlhDsaSha2_128s => {
                MultiEncodedBuf::encode_bytes(SLH_DSA_SHA2_128S_PUB, &self.public_bytes)
            }
            #[cfg(feature = "ml-kem")]
            KeyType::MlKem768 => MultiEncodedBuf::encode_bytes(ML_KEM_768_PUB, &self.public_bytes),
            #[cfg(feature = "ml-kem")]
            KeyType::MlKem1024 => {
                MultiEncodedBuf::encode_bytes(ML_KEM_1024_PUB, &self.public_bytes)
            }
            #[cfg(feature = "mlkem768-x25519")]
            KeyType::MlKem768X25519 => MultiEncodedBuf::encode_bytes(
                affinidi_crypto::mlkem768_x25519::MULTICODEC_PUB,
                &self.public_bytes,
            ),
            _ => {
                return Err(SecretsResolverError::KeyError(
                    "Unsupported key type".into(),
                ));
            }
        };
        Ok(encoded)
    }

    /// Generates a hash of the multikey - useful where you want to pre-rotate keys
    /// but not disclose the actual public key itself!
    pub fn get_public_keymultibase_hash(&self) -> Result<String> {
        let key = self.get_public_keymultibase()?;

        Secret::base58_hash_string(&key)
    }

    /// Will convert a string to a base58btc encoded multihash (SHA256) representation
    /// `base58<multihash<multikey>>`
    pub fn base58_hash_string(key: &str) -> Result<String> {
        let hash = Sha256::digest(key.as_bytes());
        // Multihash binary format: varint(code) || varint(length) || digest
        // SHA-256 code = 0x12
        let mut code_buf = varint_encode::u64_buffer();
        let code_varint = varint_encode::u64(0x12, &mut code_buf);
        let mut len_buf = varint_encode::u64_buffer();
        let len_varint = varint_encode::u64(hash.len() as u64, &mut len_buf);
        let mut bytes = Vec::with_capacity(code_varint.len() + len_varint.len() + hash.len());
        bytes.extend_from_slice(code_varint);
        bytes.extend_from_slice(len_varint);
        bytes.extend_from_slice(&hash);
        // Bare base58btc: the multibase `z` prefix is not part of this format.
        let mut encoded = affinidi_encoding::encode_base58btc(&bytes);
        encoded.remove(0);
        Ok(encoded)
    }

    /// Get the multibase (Base58btc) encoded private key
    pub fn get_private_keymultibase(&self) -> Result<String> {
        let encoded = match self.key_type {
            KeyType::Ed25519 => MultiEncodedBuf::encode_bytes(ED25519_PRIV, &self.private_bytes),
            KeyType::X25519 => MultiEncodedBuf::encode_bytes(X25519_PRIV, &self.private_bytes),
            KeyType::P256 => MultiEncodedBuf::encode_bytes(P256_PRIV, &self.private_bytes),
            KeyType::P384 => MultiEncodedBuf::encode_bytes(P384_PRIV, &self.private_bytes),
            KeyType::P521 => MultiEncodedBuf::encode_bytes(P521_PRIV, &self.private_bytes),
            KeyType::Secp256k1 => {
                MultiEncodedBuf::encode_bytes(SECP256K1_PRIV, &self.private_bytes)
            }
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa44 => {
                MultiEncodedBuf::encode_bytes(ML_DSA_44_PRIV_SEED, &self.private_bytes)
            }
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa65 => {
                MultiEncodedBuf::encode_bytes(ML_DSA_65_PRIV_SEED, &self.private_bytes)
            }
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa87 => {
                MultiEncodedBuf::encode_bytes(ML_DSA_87_PRIV_SEED, &self.private_bytes)
            }
            #[cfg(feature = "slh-dsa")]
            KeyType::SlhDsaSha2_128s => {
                return Err(SecretsResolverError::KeyError(
                    "SLH-DSA has no private-key multicodec registered; persist raw private_bytes \
                     instead of encoding as multikey"
                        .into(),
                ));
            }
            #[cfg(feature = "ml-kem")]
            KeyType::MlKem768 => {
                MultiEncodedBuf::encode_bytes(ML_KEM_768_PRIV, &self.private_bytes)
            }
            #[cfg(feature = "ml-kem")]
            KeyType::MlKem1024 => {
                MultiEncodedBuf::encode_bytes(ML_KEM_1024_PRIV, &self.private_bytes)
            }
            #[cfg(feature = "mlkem768-x25519")]
            KeyType::MlKem768X25519 => {
                return Err(SecretsResolverError::KeyError(
                    "MLKEM768-X25519 has no private-key multicodec (keys/_shared/0.5 §10.4);                      persist the 32-byte seed from get_private_bytes and reload it with                      Secret::from_mlkem768_x25519_seed"
                        .into(),
                ));
            }
            _ => {
                return Err(SecretsResolverError::KeyError(
                    "Unsupported key type".into(),
                ));
            }
        };
        let encoded = Zeroizing::new(encoded.into_bytes());
        Ok(affinidi_encoding::encode_base58btc(encoded.as_slice()))
    }

    /// Get the public key bytes
    pub fn get_public_bytes(&self) -> &[u8] {
        self.public_bytes.as_slice()
    }

    /// Get the private key bytes
    pub fn get_private_bytes(&self) -> &[u8] {
        self.private_bytes.as_slice()
    }

    /// What crypto type is this secret
    pub fn get_key_type(&self) -> KeyType {
        self.key_type
    }

    pub fn to_x25519(&self) -> Result<Secret> {
        if self.key_type != KeyType::Ed25519 {
            warn!(
                "Can only convert ED25519 to X25519! Current key type is {:#?}",
                self.key_type
            );
            Err(SecretsResolverError::KeyError(format!(
                "Can only convert ED25519 to X25519! Current key type is {:#?}",
                self.key_type
            )))
        } else {
            // Convert to X25519 Secret bytes
            let x25519_secret =
                Zeroizing::new(affinidi_crypto::ed25519::ed25519_private_to_x25519(
                    self.private_bytes.first_chunk::<32>().ok_or_else(|| {
                        SecretsResolverError::KeyError(format!(
                            "Ed25519 private key must be 32 bytes, got {}",
                            self.private_bytes.len()
                        ))
                    })?,
                ));

            let x25519_sk = StaticSecret::from(*x25519_secret);
            let x25519_pk = PublicKey::from(&x25519_sk);

            // The JWK is zeroize-on-drop, so the encoded `d` is wiped with it.
            let jwk = JWK::new(
                Some(self.id.clone()),
                Params::OKP(OctectParams::new(
                    "X25519".to_string(),
                    BASE64_URL_SAFE_NO_PAD.encode(x25519_pk.as_bytes()),
                    Some(BASE64_URL_SAFE_NO_PAD.encode(x25519_sk.as_bytes())),
                )),
            );

            Secret::from_jwk(&jwk)
        }
    }
}

/// Must have the same semantics as type ('type' field) of the corresponding method in DID Doc containing a public key.
#[derive(Debug, Clone, Deserialize, Serialize, Zeroize)]
pub enum SecretType {
    JsonWebKey2020,
    X25519KeyAgreementKey2019,
    X25519KeyAgreementKey2020,
    Ed25519VerificationKey2018,
    Ed25519VerificationKey2020,
    EcdsaSecp256k1VerificationKey2019,
    Multikey,
    Other,
}

impl SecretType {
    /// Whether a secret of this type can hold a `key_type` key. The
    /// key-specific types each name one key type; `JsonWebKey2020`,
    /// `Multikey` and `Other` hold any.
    pub fn fits(&self, key_type: KeyType) -> bool {
        match self {
            SecretType::Ed25519VerificationKey2018 | SecretType::Ed25519VerificationKey2020 => {
                key_type == KeyType::Ed25519
            }
            SecretType::X25519KeyAgreementKey2019 | SecretType::X25519KeyAgreementKey2020 => {
                key_type == KeyType::X25519
            }
            SecretType::EcdsaSecp256k1VerificationKey2019 => key_type == KeyType::Secp256k1,
            SecretType::JsonWebKey2020 | SecretType::Multikey | SecretType::Other => true,
        }
    }
}

// KeyType is re-exported from affinidi_crypto

/// Represents secret crypto material.
#[derive(Clone, Deserialize, Serialize, Zeroize)]
#[serde(rename_all = "camelCase")]
pub enum SecretMaterial {
    #[serde(rename = "privateKeyJwk")]
    JWK(JWK),

    PrivateKeyMultibase(String),

    Base58 {
        private_key_base58: String,
    },

    /// Not used - legacy reference
    /// This can be removed in the future (affinidi-messaging-didcomm using this)
    Multibase {
        private_key_multibase: String,
    },
}

impl std::fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Every variant carries private key bytes; never print them.
        let variant = match self {
            SecretMaterial::JWK(_) => "JWK",
            SecretMaterial::PrivateKeyMultibase(_) => "PrivateKeyMultibase",
            SecretMaterial::Base58 { .. } => "Base58",
            SecretMaterial::Multibase { .. } => "Multibase",
        };
        f.debug_tuple(variant).field(&"[REDACTED]").finish()
    }
}

#[cfg(test)]
mod tests {
    use super::Secret;
    use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
    use serde_json::json;

    /// generate -> serde -> deserialize keeps every EC secret's public bytes
    /// and multikey (#1050).
    #[test]
    fn ec_secrets_round_trip_through_serde() {
        let secrets = [
            Secret::generate_p256(Some("k"), None).unwrap(),
            Secret::generate_p384(Some("k"), None).unwrap(),
            Secret::generate_p521(Some("k"), None).unwrap(),
            Secret::generate_secp256k1(Some("k"), None).unwrap(),
            Secret::generate_ed25519(Some("k"), None),
            Secret::generate_x25519(Some("k"), None).unwrap(),
        ];
        for secret in secrets {
            let json = serde_json::to_string(&secret).unwrap();
            let back: Secret = serde_json::from_str(&json).unwrap();
            let kt = secret.get_key_type();
            assert_eq!(back.get_key_type(), kt);
            assert_eq!(back.get_public_bytes(), secret.get_public_bytes(), "{kt:?}");
            assert_eq!(
                back.get_private_bytes(),
                secret.get_private_bytes(),
                "{kt:?}"
            );
            assert_eq!(
                back.get_public_keymultibase().unwrap(),
                secret.get_public_keymultibase().unwrap(),
                "{kt:?}"
            );
            assert_eq!(
                back.get_public_keymultibase_hash().unwrap(),
                secret.get_public_keymultibase_hash().unwrap(),
                "{kt:?}"
            );
        }
    }

    fn jwk_with(mut jwk: serde_json::Value, member: &str, bytes: &[u8]) -> serde_json::Value {
        jwk[member] = json!(BASE64_URL_SAFE_NO_PAD.encode(bytes));
        jwk
    }

    /// Wrong-length JWK members are refused up front, not left to panic
    /// later (#1050).
    #[test]
    fn from_jwk_refuses_wrong_lengths() {
        let ed = json!({
            "crv": "Ed25519",
            "d": "ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM",
            "kty": "OKP",
            "x": "d17TbZmkoYHZUQpzJTcuOtq0tjWYm8CKvKGYHDW6ZaE"
        });
        assert!(Secret::from_jwk_value("k", &ed).is_ok());
        // A short `d` used to panic in `to_x25519`.
        assert!(Secret::from_jwk_value("k", &jwk_with(ed.clone(), "d", &[1u8; 16])).is_err());
        assert!(Secret::from_jwk_value("k", &jwk_with(ed.clone(), "x", &[1u8; 31])).is_err());

        let p256 = serde_json::to_value(Secret::generate_p256(None, None).unwrap()).unwrap();
        assert!(serde_json::from_value::<Secret>(p256.clone()).is_ok());
        for (member, len) in [("x", 31), ("y", 33), ("d", 16)] {
            let mut bad = p256.clone();
            bad["privateKeyJwk"][member] = json!(BASE64_URL_SAFE_NO_PAD.encode(vec![1u8; len]));
            assert!(
                serde_json::from_value::<Secret>(bad).is_err(),
                "P-256 {member} of {len} bytes accepted"
            );
        }
    }

    /// A JWK whose public part does not belong to `d` is refused.
    #[test]
    fn from_jwk_refuses_mismatched_pairs() {
        let a = serde_json::to_value(Secret::generate_p256(None, None).unwrap()).unwrap();
        let b = serde_json::to_value(Secret::generate_p256(None, None).unwrap()).unwrap();
        let mut mixed = a.clone();
        mixed["privateKeyJwk"]["d"] = b["privateKeyJwk"]["d"].clone();
        assert!(serde_json::from_value::<Secret>(mixed).is_err());

        let a = serde_json::to_value(Secret::generate_ed25519(None, None)).unwrap();
        let b = serde_json::to_value(Secret::generate_ed25519(None, None)).unwrap();
        let mut mixed = a.clone();
        mixed["privateKeyJwk"]["d"] = b["privateKeyJwk"]["d"].clone();
        assert!(serde_json::from_value::<Secret>(mixed).is_err());
    }

    /// OKP is only accepted for Ed25519 and X25519. Another curve name the
    /// key-type parser knows is refused, not stored with unchecked `x`/`d`.
    #[test]
    fn from_jwk_refuses_other_okp_curves() {
        for crv in ["P-256", "secp256k1", "Bls12381G2", "ML-DSA-44"] {
            let jwk = json!({
                "crv": crv,
                "kty": "OKP",
                "d": BASE64_URL_SAFE_NO_PAD.encode([1u8; 32]),
                "x": BASE64_URL_SAFE_NO_PAD.encode([2u8; 32]),
            });
            assert!(
                Secret::from_jwk_value("k", &jwk).is_err(),
                "OKP {crv} accepted"
            );
        }
    }

    /// A stored secret's `type` must fit the key its JWK holds.
    #[test]
    fn deserialize_refuses_a_type_that_does_not_fit_the_key() {
        let ed = serde_json::to_value(Secret::generate_ed25519(Some("k"), None)).unwrap();
        for (type_, ok) in [
            ("JsonWebKey2020", true),
            ("Multikey", true),
            ("Ed25519VerificationKey2020", true),
            ("Ed25519VerificationKey2018", true),
            ("X25519KeyAgreementKey2020", false),
            ("EcdsaSecp256k1VerificationKey2019", false),
        ] {
            let mut v = ed.clone();
            v["type"] = json!(type_);
            assert_eq!(serde_json::from_value::<Secret>(v).is_ok(), ok, "{type_}");
        }
        let x = serde_json::to_value(Secret::generate_x25519(Some("k"), None).unwrap()).unwrap();
        let mut v = x.clone();
        v["type"] = json!("Ed25519VerificationKey2020");
        assert!(serde_json::from_value::<Secret>(v).is_err());
        let mut v = x;
        v["type"] = json!("X25519KeyAgreementKey2019");
        assert!(serde_json::from_value::<Secret>(v).is_ok());
    }

    #[test]
    fn from_jwk_refuses_okp_curve_in_ec_params() {
        let mut v = serde_json::to_value(Secret::generate_p256(None, None).unwrap()).unwrap();
        v["privateKeyJwk"]["crv"] = json!("Ed25519");
        assert!(serde_json::from_value::<Secret>(v).is_err());
    }

    #[test]
    fn check_hash() {
        let input = "z6MkgfFvvWA7sw8WkNWyK3y74kwNVvWc7Qrs5tWnsnqMfLD3";
        let output = Secret::base58_hash_string(input).expect("Hash of input");
        assert_eq!(&output, "QmY1kaguPMgjndEh1sdDZ8kdjX4Uc1SW4vziMfgWC6ndnJ")
    }

    #[test]
    fn check_hash_bad() {
        let input = "z6MkgfFvvWA7sw8WkNWyK3y74kwNVvWc7Qrs5tWnsnqMfLD4";
        let output = Secret::base58_hash_string(input).expect("Hash of input");
        assert_ne!(&output, "QmY1kaguPMgjndEh1sdDZ8kdjX4Uc1SW4vziMfgWC6ndnJ")
    }

    #[test]
    fn check_x25519() {
        // ED25519 Secret Key
        // https://docs.rs/ed25519_to_curve25519/latest/ed25519_to_curve25519/fn.ed25519_sk_to_curve25519.html
        /* let ed25519_sk_bytes: [u8; 32] = [
            202, 104, 239, 81, 53, 110, 80, 252, 198, 23, 155, 162, 215, 98, 223, 173, 227, 188,
            110, 54, 127, 45, 185, 206, 174, 29, 44, 147, 76, 66, 196, 195,
        ]; */

        let x25519_sk_bytes: [u8; 32] = [
            200, 255, 64, 61, 17, 52, 112, 33, 205, 71, 186, 13, 131, 12, 241, 136, 223, 5, 152,
            40, 95, 187, 83, 168, 142, 10, 234, 215, 70, 210, 148, 104,
        ];

        // The following JWK is created from the ed25519 secret key above
        let jwk = json!({
        "crv": "Ed25519",
        "d": "ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM",
        "kty": "OKP",
        "x": "d17TbZmkoYHZUQpzJTcuOtq0tjWYm8CKvKGYHDW6ZaE"
        });

        let ed25519 = Secret::from_jwk_value("test", &jwk).unwrap();

        let x25519 = ed25519
            .to_x25519()
            .expect("Couldn't convert ed25519 to x25519");

        assert_eq!(x25519.private_bytes.as_slice(), x25519_sk_bytes);
    }

    #[test]
    fn to_x25519_keeps_the_id_and_carries_a_private_jwk() {
        let jwk = json!({
            "crv": "Ed25519",
            "d": "ymjvUTVuUPzGF5ui12LfreO8bjZ_LbnOrh0sk0xCxMM",
            "kty": "OKP",
            "x": "d17TbZmkoYHZUQpzJTcuOtq0tjWYm8CKvKGYHDW6ZaE"
        });
        let x25519 = Secret::from_jwk_value("did:example:alice#key-1", &jwk)
            .unwrap()
            .to_x25519()
            .unwrap();

        assert_eq!(x25519.id, "did:example:alice#key-1");
        assert_eq!(x25519.get_key_type(), super::KeyType::X25519);
        let super::SecretMaterial::JWK(material) = &x25519.secret_material else {
            panic!("expected JWK secret material");
        };
        assert_eq!(material.key_id.as_deref(), Some("did:example:alice#key-1"));
        let super::Params::OKP(params) = &material.params else {
            panic!("expected OKP params");
        };
        assert_eq!(params.curve, "X25519");
        assert_eq!(
            params.d.as_deref(),
            Some(
                BASE64_URL_SAFE_NO_PAD
                    .encode(x25519.get_private_bytes())
                    .as_str()
            )
        );
        assert_eq!(
            params.x,
            BASE64_URL_SAFE_NO_PAD.encode(x25519.get_public_bytes())
        );
    }

    #[test]
    fn decode_multikey_variants_agree() {
        let multikey = "z3u2c8oS2oKgATvakQzVF66EAcZWJqPUzGQzWMUTKnFkv5DR"; // gitleaks:allow (fixed test key)
        let plain = Secret::decode_multikey(multikey).unwrap();
        let zeroizing = Secret::decode_multikey_zeroizing(multikey).unwrap();
        assert_eq!(plain.len(), 32);
        assert_eq!(plain.as_slice(), zeroizing.as_slice());
        assert!(Secret::decode_multikey_zeroizing("").is_err());
    }

    #[test]
    fn decode_multikey_checks_the_key_length() {
        // An Ed25519 public key one byte short.
        let short = affinidi_encoding::encode_multikey(crate::multicodec::ED25519_PUB, &[7u8; 31]);
        let err = Secret::decode_multikey(&short).unwrap_err();
        assert!(
            err.to_string().contains("expected 32 bytes, got 31"),
            "{err}"
        );
        // A codec without a fixed length passes through.
        let unknown = affinidi_encoding::encode_multikey(0x3f, &[1, 2, 3]);
        assert_eq!(Secret::decode_multikey(&unknown).unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn decode_multikey_requires_base58btc() {
        // The same key in base16 multibase (`f` prefix).
        let key = Secret::generate_ed25519(None, Some(&[3u8; 32]));
        let multikey = key.get_public_keymultibase().unwrap();
        let bytes = affinidi_encoding::decode_base58btc(&multikey).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert!(Secret::decode_multikey(&format!("f{hex}")).is_err());
        assert!(Secret::from_multibase(&format!("f{hex}"), None).is_err());
    }

    #[test]
    fn from_multibase_refuses_a_short_private_key() {
        let short = affinidi_encoding::encode_multikey(crate::multicodec::ED25519_PRIV, &[7u8; 31]);
        assert!(Secret::from_multibase(&short, None).is_err());
    }

    #[test]
    fn check_secret_deserialize() {
        let txt = r#"{
        "id": "did:web:localhost%3A7037:mediator:v1:.well-known#key-2",
        "type": "JsonWebKey2020",
        "privateKeyJwk": {
            "crv": "secp256k1",
            "d": "Cs5xn7WCkUWEua5vGxjP9_wBzIzMtEwjQ4KWKHHQR14",
            "kty": "EC",
            "x": "Lk1FY8MmyLjBswU4KbLoBQ_1THZJBMx2n6aIBXt1uXo",
            "y": "tEv7EQHj4g4njOfrsjjDJBPKOI9RGWWMS8NYClo2cqo"
        }
    }"#;

        let secret = serde_json::from_str::<Secret>(txt);

        assert!(secret.is_ok());
    }

    #[test]
    fn from_multiencode_ed25519() {
        let seed = BASE64_URL_SAFE_NO_PAD
            .decode("oihAhqs-h9V9rq6KYEhiEWwdBDpTI7xL0EEiwC9heFg")
            .expect("Couldn't decode ed25519 BASE64 encoding");

        let public_bytes = BASE64_URL_SAFE_NO_PAD
            .decode("eC1vNebw6IJ8SJ4Tg9g2Q9W-Zy8xIS80byxTZXlPaHk")
            .expect("Couldn't BASE64 decode ed25519 public bytes");

        assert_eq!(seed.len(), 32);
        let mut private_bytes: [u8; 32] = [0; 32];
        private_bytes.copy_from_slice(seed.as_slice());

        let secret = Secret::generate_ed25519(None, Some(&private_bytes));

        assert_eq!(
            secret.get_private_keymultibase().unwrap(),
            "z3u2c8oS2oKgATvakQzVF66EAcZWJqPUzGQzWMUTKnFkv5DR"
        );
        assert_eq!(secret.get_public_bytes(), public_bytes.as_slice());
        assert_eq!(secret.get_private_bytes(), private_bytes.as_slice());

        let secret2 =
            Secret::from_multibase("z3u2c8oS2oKgATvakQzVF66EAcZWJqPUzGQzWMUTKnFkv5DR", None)
                .expect("Failed to transform ed25519 to secret");

        assert_eq!(
            secret2.get_public_keymultibase().unwrap(),
            secret.get_public_keymultibase().unwrap()
        );
        assert_eq!(secret2.get_public_bytes(), secret.get_public_bytes());
        assert_eq!(secret2.get_private_bytes(), secret.get_private_bytes());

        assert_eq!(
            secret2.get_private_keymultibase().unwrap(),
            secret.get_private_keymultibase().unwrap()
        );
    }

    #[test]
    fn from_multiencode_x25519() {
        let seed = BASE64_URL_SAFE_NO_PAD
            .decode("eYN37ZX0ij4TYdklZax2jiRiyHYMNOzwW2bvNauAzKk")
            .expect("Couldn't decode x25519 BASE64 encoding");

        let public_bytes = BASE64_URL_SAFE_NO_PAD
            .decode("Ephwf5xVmhVnDj2KtIPDKcGYBG9CQR_mZKlRqETZ62U")
            .expect("Couldn't BASE64 decode x25519 public bytes");

        assert_eq!(seed.len(), 32);
        let mut private_bytes: [u8; 32] = [0; 32];
        private_bytes.copy_from_slice(seed.as_slice());

        let secret = Secret::generate_x25519(None, Some(&private_bytes))
            .expect("x25519 generate secret failed");

        assert_eq!(
            secret.get_private_keymultibase().unwrap(),
            "z3weexK9erGUKF41d3tJoDu2Fetx1xnsC7WhFWnjuCJXJGxp"
        );
        assert_eq!(secret.get_public_bytes(), public_bytes.as_slice());
        assert_eq!(secret.get_private_bytes(), private_bytes.as_slice());

        let secret2 =
            Secret::from_multibase("z3weexK9erGUKF41d3tJoDu2Fetx1xnsC7WhFWnjuCJXJGxp", None)
                .expect("Failed to transform x25519 to secret");

        assert_eq!(
            secret2.get_public_keymultibase().unwrap(),
            secret.get_public_keymultibase().unwrap()
        );
        assert_eq!(secret2.get_public_bytes(), secret.get_public_bytes());
        assert_eq!(secret2.get_private_bytes(), secret.get_private_bytes());

        assert_eq!(
            secret2.get_private_keymultibase().unwrap(),
            secret.get_private_keymultibase().unwrap()
        );
    }

    #[test]
    fn from_multiencode_p256() {
        let seed = BASE64_URL_SAFE_NO_PAD
            .decode("B5ZIiXYkpEPczVbyWP85H75wrBifiRcFgtqYvI5I9AI")
            .expect("Couldn't decode P-256 BASE64 encoding");

        let pub_x = BASE64_URL_SAFE_NO_PAD
            .decode("Iy3cHBWCRhcjohhS-iSucYMUNjH77DIQRSdn-NylcCw")
            .expect("Couldn't BASE64 decode P-256 X public bytes");

        let pub_y = BASE64_URL_SAFE_NO_PAD
            .decode("p9MikGh-O3nbLWA-6tP4Oanch5AF3ZhRD907tQojH3k")
            .expect("Couldn't BASE64 decode P-256 Y public bytes");

        let public_bytes = [vec![4], pub_x, pub_y].concat();

        assert_eq!(seed.len(), 32);
        let mut private_bytes: [u8; 32] = [0; 32];
        private_bytes.copy_from_slice(seed.as_slice());

        let secret =
            Secret::generate_p256(None, Some(&private_bytes)).expect("P256 secret generate failed");

        assert_eq!(
            secret.get_private_keymultibase().unwrap(),
            "z42tiPvqM1uFz2QxbF7wTsQkfAf3hCsq1Uf9JbUMRaRiV1yb"
        );
        assert_eq!(secret.get_public_bytes(), public_bytes.as_slice());
        assert_eq!(secret.get_private_bytes(), private_bytes.as_slice());

        let secret2 =
            Secret::from_multibase("z42tiPvqM1uFz2QxbF7wTsQkfAf3hCsq1Uf9JbUMRaRiV1yb", None)
                .expect("Failed to transform P256 to secret");

        assert_eq!(
            secret2.get_public_keymultibase().unwrap(),
            secret.get_public_keymultibase().unwrap()
        );
        assert_eq!(secret2.get_public_bytes(), secret.get_public_bytes());
        assert_eq!(secret2.get_private_bytes(), secret.get_private_bytes());

        assert_eq!(
            secret2.get_private_keymultibase().unwrap(),
            secret.get_private_keymultibase().unwrap()
        );
    }

    #[test]
    fn from_multiencode_p384() {
        let seed = BASE64_URL_SAFE_NO_PAD
            .decode("nka5zKVpVpOdCKdZZgnZ-VaSXk6V_ovYibzr2nf-mKAgct6wBdvWCXWLaNr80zY0")
            .expect("Couldn't decode P-384 BASE64 encoding");

        let pub_x = BASE64_URL_SAFE_NO_PAD
            .decode("uitQkpTA3Vw8t_qOGrdLlbIzdzF0K9NsScgsVgmpQdQJgshCifOCUehxeazzL-Ow")
            .expect("Couldn't BASE64 decode P-384 X public bytes");

        let pub_y = BASE64_URL_SAFE_NO_PAD
            .decode("4BIcrueQfhxfnrqToZEOujOfJOmwEsWJAdFNZ9dksIBCnWiCLBEn2HnR7ikyyPMJ")
            .expect("Couldn't BASE64 decode P-384 Y public bytes");

        let public_bytes = [vec![4], pub_x, pub_y].concat();

        assert_eq!(seed.len(), 48);
        let mut private_bytes: [u8; 48] = [0; 48];
        private_bytes.copy_from_slice(seed.as_slice());

        let secret =
            Secret::generate_p384(None, Some(&private_bytes)).expect("P384 secret generate failed");

        assert_eq!(
            secret.get_private_keymultibase().unwrap(),
            "z2fapqKp6mPoQCwkQzvL9Ns35Y57R4LRRfVwbXoSTQjTHdjD4MqFZnw5PueieuTWG4pN5q"
        );
        assert_eq!(secret.get_public_bytes(), public_bytes.as_slice());
        assert_eq!(secret.get_private_bytes(), private_bytes.as_slice());

        let secret2 = Secret::from_multibase(
            "z2fapqKp6mPoQCwkQzvL9Ns35Y57R4LRRfVwbXoSTQjTHdjD4MqFZnw5PueieuTWG4pN5q",
            None,
        )
        .expect("Failed to transform P384 to secret");

        assert_eq!(
            secret2.get_public_keymultibase().unwrap(),
            secret.get_public_keymultibase().unwrap()
        );
        assert_eq!(secret2.get_public_bytes(), secret.get_public_bytes());
        assert_eq!(secret2.get_private_bytes(), secret.get_private_bytes());

        assert_eq!(
            secret2.get_private_keymultibase().unwrap(),
            secret.get_private_keymultibase().unwrap()
        );
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn from_multiencode_ml_dsa_44() {
        let seed = [7u8; 32];
        let secret = Secret::generate_ml_dsa_44(Some("k-44"), Some(&seed));

        let mb = secret.get_private_keymultibase().expect("encode priv");
        let pub_mb = secret.get_public_keymultibase().expect("encode pub");

        let secret2 = Secret::from_multibase(&mb, Some("k-44")).expect("decode");
        assert_eq!(secret2.get_public_bytes(), secret.get_public_bytes());
        assert_eq!(secret2.get_private_bytes(), secret.get_private_bytes());
        assert_eq!(
            secret2.get_public_keymultibase().unwrap(),
            pub_mb,
            "public multikey roundtrip"
        );
    }

    /// Varint-encoded multicodec prefix bytes for the given codec.
    #[cfg(any(feature = "ml-dsa", feature = "slh-dsa"))]
    fn varint_prefix(codec: u64) -> Vec<u8> {
        let mut buf = [0u8; 10];
        use unsigned_varint::encode;
        let slice = encode::u64(codec, &mut buf);
        slice.to_vec()
    }

    /// After multibase-decoding a multikey string, the first N bytes must
    /// match the registered varint multicodec. This guards against the class
    /// of bug where we invent our own codec value — tests that only sign and
    /// verify cannot catch it because encode and decode use the same constant.
    /// `get_public_multikey` follows the W3C Quantum-Resistant Cryptosuites
    /// draft: base64url (`ukC` / `ukS`) for ML-DSA, while
    /// `get_public_keymultibase` keeps its base58btc output. Both decode to
    /// the same key bytes.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_public_multikey_is_base64url() {
        let seed = [9u8; 32];
        for (secret, prefix) in [
            (Secret::generate_ml_dsa_44(None, Some(&seed)), "ukC"),
            (Secret::generate_ml_dsa_65(None, Some(&seed)), "ukS"),
            (Secret::generate_ml_dsa_87(None, Some(&seed)), "u"),
        ] {
            let canonical = secret.get_public_multikey().unwrap();
            let legacy = secret.get_public_keymultibase().unwrap();
            assert!(canonical.starts_with(prefix), "{}", &canonical[..4]);
            assert!(legacy.starts_with('z'));
            assert_eq!(
                affinidi_encoding::decode_multikey(&canonical).unwrap(),
                affinidi_encoding::decode_multikey(&legacy).unwrap(),
            );
            assert_eq!(
                secret.get_public_multikey_hash().unwrap(),
                Secret::base58_hash_string(&canonical).unwrap()
            );
        }
    }

    /// For a classical key the canonical Multikey is the base58btc one.
    #[test]
    fn classical_public_multikey_is_base58btc() {
        let secret = Secret::generate_ed25519(None, Some(&[4u8; 32]));
        assert_eq!(
            secret.get_public_multikey().unwrap(),
            secret.get_public_keymultibase().unwrap()
        );
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_multikey_uses_registered_codecs() {
        use crate::multicodec::{
            ML_DSA_44_PRIV_SEED, ML_DSA_44_PUB, ML_DSA_65_PRIV_SEED, ML_DSA_65_PUB,
            ML_DSA_87_PRIV_SEED, ML_DSA_87_PUB,
        };
        use affinidi_crypto::KeyType;

        let cases: &[(KeyType, u64, u64, usize, usize)] = &[
            // (key_type, pub codec, priv-seed codec, pub_len, priv_len)
            (
                KeyType::MlDsa44,
                ML_DSA_44_PUB,
                ML_DSA_44_PRIV_SEED,
                1312,
                32,
            ),
            (
                KeyType::MlDsa65,
                ML_DSA_65_PUB,
                ML_DSA_65_PRIV_SEED,
                1952,
                32,
            ),
            (
                KeyType::MlDsa87,
                ML_DSA_87_PUB,
                ML_DSA_87_PRIV_SEED,
                2592,
                32,
            ),
        ];

        for (kt, pub_code, priv_code, pub_len, priv_len) in cases {
            let s = match kt {
                KeyType::MlDsa44 => Secret::generate_ml_dsa_44(None, Some(&[1u8; 32])),
                KeyType::MlDsa65 => Secret::generate_ml_dsa_65(None, Some(&[1u8; 32])),
                KeyType::MlDsa87 => Secret::generate_ml_dsa_87(None, Some(&[1u8; 32])),
                _ => unreachable!(),
            };

            let pub_mb = s.get_public_keymultibase().unwrap();
            let pub_raw = affinidi_encoding::decode_base58btc(&pub_mb).unwrap();
            let expected = varint_prefix(*pub_code);
            assert_eq!(
                &pub_raw[..expected.len()],
                expected.as_slice(),
                "{kt:?} pub codec prefix mismatch (expected {pub_code:#06x})"
            );
            assert_eq!(pub_raw.len() - expected.len(), *pub_len);

            let priv_mb = s.get_private_keymultibase().unwrap();
            let priv_raw = affinidi_encoding::decode_base58btc(&priv_mb).unwrap();
            let expected = varint_prefix(*priv_code);
            assert_eq!(
                &priv_raw[..expected.len()],
                expected.as_slice(),
                "{kt:?} priv-seed codec prefix mismatch (expected {priv_code:#06x})"
            );
            assert_eq!(priv_raw.len() - expected.len(), *priv_len);
        }
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn slh_dsa_multikey_uses_registered_public_codec() {
        use crate::multicodec::SLH_DSA_SHA2_128S_PUB;
        let s = Secret::generate_slh_dsa_sha2_128s(None);
        let pub_mb = s.get_public_keymultibase().unwrap();
        let raw = affinidi_encoding::decode_base58btc(&pub_mb).unwrap();
        let expected = varint_prefix(SLH_DSA_SHA2_128S_PUB);
        assert_eq!(&raw[..expected.len()], expected.as_slice());
        assert_eq!(raw.len() - expected.len(), 32);
    }

    #[test]
    fn get_public_keymultibase_bounds_check_p256() {
        // Construct a Secret with deliberately too-short EC public_bytes.
        // The compression path used to panic on index 64; now it must
        // return a structured error.
        let mut s = Secret::generate_p256(None, Some(&[1u8; 32])).unwrap();
        s.public_bytes.clear(); // zero bytes — clearly insufficient
        let err = s.get_public_keymultibase().unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("too short"),
            "expected bounds-check error, got: {msg}"
        );
    }

    #[test]
    fn get_public_keymultibase_bounds_check_p384() {
        let mut s = Secret::generate_p384(None, Some(&[1u8; 48])).unwrap();
        s.public_bytes.truncate(10);
        assert!(s.get_public_keymultibase().is_err());
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn slh_dsa_private_multibase_unsupported() {
        // SLH-DSA has no registered private-key multicodec; we surface that
        // as an error rather than inventing a code.
        let secret = Secret::generate_slh_dsa_sha2_128s(Some("k-slh"));
        assert!(secret.get_private_keymultibase().is_err());
        // Public-key encoding still works (slhdsa-sha2-128s-pub = 0x1220).
        assert!(secret.get_public_keymultibase().is_ok());
    }

    #[test]
    fn from_multiencode_secp256k1() {
        let seed = BASE64_URL_SAFE_NO_PAD
            .decode("CzR8XKYmrxbeEeUKojSgXUskLmGjbLXFf4CoJd6he6A")
            .expect("Couldn't decode secp256k1 BASE64 encoding");

        let pub_x = BASE64_URL_SAFE_NO_PAD
            .decode("jcGMDsxKBME8GmaN_-XTaAEKk2ET6ajWe_8-2RsU-is")
            .expect("Couldn't BASE64 decode secp256k1 X public bytes");

        let pub_y = BASE64_URL_SAFE_NO_PAD
            .decode("9ECTinCwW9bA36fmUBg0_iu0oyLR-Tn54guX8exrUjM")
            .expect("Couldn't BASE64 decode secp256k1 Y public bytes");

        let public_bytes = [vec![4], pub_x, pub_y].concat();

        assert_eq!(seed.len(), 32);
        let mut private_bytes: [u8; 32] = [0; 32];
        private_bytes.copy_from_slice(seed.as_slice());

        let secret = Secret::generate_secp256k1(None, Some(&private_bytes))
            .expect("secp256k1 secret generate failed");

        assert_eq!(
            secret.get_private_keymultibase().unwrap(),
            "z3vLUkda21MTbdECEEyjUWEQmJ8r1CKekvRLqQbZXxfLieL7"
        );
        assert_eq!(secret.get_public_bytes(), public_bytes.as_slice());
        assert_eq!(secret.get_private_bytes(), private_bytes.as_slice());

        let secret2 =
            Secret::from_multibase("z3vLUkda21MTbdECEEyjUWEQmJ8r1CKekvRLqQbZXxfLieL7", None)
                .expect("Failed to transform secp256k1 to secret");

        assert_eq!(
            secret2.get_public_keymultibase().unwrap(),
            secret.get_public_keymultibase().unwrap()
        );
        assert_eq!(secret2.get_public_bytes(), secret.get_public_bytes());
        assert_eq!(secret2.get_private_bytes(), secret.get_private_bytes());

        assert_eq!(
            secret2.get_private_keymultibase().unwrap(),
            secret.get_private_keymultibase().unwrap()
        );
    }
}
