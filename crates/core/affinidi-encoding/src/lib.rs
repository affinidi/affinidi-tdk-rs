//! Multibase and multicodec encoding utilities for Affinidi TDK
//!
//! This crate provides encoding primitives used across the TDK:
//! - Multibase encoding/decoding (base58btc, base64url)
//! - Multicodec varint prefixes and codec constants
//! - Utilities for encoding/decoding DID keys

mod base58;
pub mod did_key;
pub mod multibase;
pub mod multicodec;

pub use multibase::{
    BASE58BTC_PREFIX, BASE64URL_PREFIX, MAX_BASE58BTC_LEN, MAX_MULTIKEY_LEN,
    canonical_multikey_prefix, decode_base58btc, decode_base64url, decode_multikey,
    decode_multikey_canonical, decode_multikey_checked, decode_multikey_expecting,
    decode_multikey_with_codec, encode_base58btc, encode_base64url, encode_multikey,
    encode_multikey_canonical, validate_base58btc,
};
pub use multicodec::{
    BLS12381_G1_PUB, BLS12381_G2_PUB, Codec, ED25519_PRIV, ED25519_PUB, ML_DSA_44_PRIV_SEED,
    ML_DSA_44_PUB, ML_DSA_65_PRIV_SEED, ML_DSA_65_PUB, ML_DSA_87_PRIV_SEED, ML_DSA_87_PUB,
    ML_KEM_512_PUB, ML_KEM_512_PUB_LEN, ML_KEM_768_PRIV, ML_KEM_768_PUB, ML_KEM_768_PUB_LEN,
    ML_KEM_1024_PRIV, ML_KEM_1024_PUB, ML_KEM_1024_PUB_LEN, MultiEncoded, MultiEncodedBuf,
    P256_PRIV, P256_PUB, P384_PRIV, P384_PUB, P521_PRIV, P521_PUB, SECP256K1_PRIV, SECP256K1_PUB,
    SLH_DSA_SHA2_128S_PUB, X25519_PRIV, X25519_PUB,
};

mod error;
pub use error::EncodingError;
