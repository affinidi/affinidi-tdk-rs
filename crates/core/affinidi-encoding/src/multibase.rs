//! Multibase encoding/decoding utilities
//!
//! Multibase is a protocol for self-describing base encodings.
//! The first character indicates the encoding used.
//!
//! See: <https://github.com/multiformats/multibase>

use crate::EncodingError;
use crate::multicodec::{Codec, MultiEncoded};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};

/// Multibase prefix for base58btc (Bitcoin alphabet)
pub const BASE58BTC_PREFIX: char = 'z';

/// Multibase prefix for base64url without padding (RFC 4648 §5)
pub const BASE64URL_PREFIX: char = 'u';

/// The longest string [`decode_base58btc`] accepts, in bytes, prefix included.
///
/// The longest one the TDK uses is a long-form did:peer:4 document, which has
/// this limit too; a signature by SLH-DSA-SHA2-128s is about 10,730 characters.
/// Use [`MAX_MULTIKEY_LEN`] for a key.
pub const MAX_BASE58BTC_LEN: usize = 16 * 1024;

/// Decode a base58btc multibase string (must start with 'z')
///
/// Returns the decoded bytes without the prefix. A string longer than
/// [`MAX_BASE58BTC_LEN`] is refused.
pub fn decode_base58btc(s: &str) -> Result<Vec<u8>, EncodingError> {
    let Some(encoded) = s.strip_prefix(BASE58BTC_PREFIX) else {
        let prefix = s.chars().next().unwrap_or('\0');
        return Err(EncodingError::InvalidMultibasePrefix(prefix));
    };
    if s.len() > MAX_BASE58BTC_LEN {
        return Err(EncodingError::Base58TooLong {
            len: s.len(),
            max: MAX_BASE58BTC_LEN,
        });
    }

    crate::base58::decode(encoded)
}

/// Encode bytes as base58btc with multibase prefix 'z'
pub fn encode_base58btc(bytes: &[u8]) -> String {
    format!("{}{}", BASE58BTC_PREFIX, bs58::encode(bytes).into_string())
}

/// Decode a base64url (no padding) multibase string (must start with 'u')
///
/// Returns the decoded bytes without the prefix. Padding characters (`=`)
/// are refused: the multibase `u` encoding is base64url *without* padding.
pub fn decode_base64url(s: &str) -> Result<Vec<u8>, EncodingError> {
    let Some(encoded) = s.strip_prefix(BASE64URL_PREFIX) else {
        let prefix = s.chars().next().unwrap_or('\0');
        return Err(EncodingError::InvalidMultibasePrefix(prefix));
    };

    BASE64_URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| EncodingError::InvalidBase64Url(e.to_string()))
}

/// Encode bytes as base64url (no padding) with multibase prefix 'u'
pub fn encode_base64url(bytes: &[u8]) -> String {
    format!(
        "{}{}",
        BASE64URL_PREFIX,
        BASE64_URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// The multibase prefix a Multikey of `codec` is encoded with.
///
/// The W3C Quantum-Resistant Cryptosuites draft
/// (<https://w3c.github.io/vc-di-quantum-resistant/>, "Multikey") requires
/// an ML-DSA public key to be encoded as base64url with the `u` header.
/// That draft defines ML-DSA-44 and ML-DSA-65 only; ML-DSA-87 follows the
/// same rule so that the whole ML-DSA family has one encoding. Every other
/// key type is base58btc (`z`), as the Controlled Identifiers Multikey
/// format specifies, except SLH-DSA-SHA2-128s, which the `did:key` method
/// (w3c-ccg/did-key-spec#78) also encodes base64url.
pub fn canonical_multikey_prefix(codec: Codec) -> char {
    match codec {
        Codec::MlDsa44Pub | Codec::MlDsa65Pub | Codec::MlDsa87Pub | Codec::SlhDsaSha2_128sPub => {
            BASE64URL_PREFIX
        }
        _ => BASE58BTC_PREFIX,
    }
}

/// The longest Multikey string the decoders accept, in bytes.
///
/// The largest public key the TDK knows, ML-DSA-87 (2,592 bytes plus a
/// 2-byte multicodec prefix), is about 3,540 characters in base58btc and
/// 3,460 in base64url. A longer string is refused before it is decoded.
pub const MAX_MULTIKEY_LEN: usize = 8192;

/// Decode the multibase layer of a Multikey: base58btc (`z`) for every
/// codec, or base64url (`u`) for a codec whose canonical encoding is `u`.
///
/// base58btc stays accepted for ML-DSA keys because the TDK encoded them
/// that way before 0.2.2 and those keys are already in use. base64url is
/// refused for any codec whose canonical encoding is base58btc, so that a
/// classical key (Ed25519, P-256, ...) keeps a single Multikey string.
///
/// An ML-DSA key therefore has two accepted strings. Compare keys by their
/// decoded bytes or by [`encode_multikey_canonical`], never by the string a
/// caller supplied, or use [`decode_multikey_canonical`] to accept only the
/// canonical string.
fn decode_multikey_multibase(key: &str) -> Result<Vec<u8>, EncodingError> {
    if key.len() > MAX_MULTIKEY_LEN {
        return Err(EncodingError::MultikeyTooLong {
            len: key.len(),
            max: MAX_MULTIKEY_LEN,
        });
    }
    match key.chars().next() {
        Some(BASE58BTC_PREFIX) => decode_base58btc(key),
        Some(BASE64URL_PREFIX) => {
            let bytes = decode_base64url(key)?;
            let codec = MultiEncoded::new(&bytes)?.codec_type();
            if canonical_multikey_prefix(codec) != BASE64URL_PREFIX {
                return Err(EncodingError::NonCanonicalMultibase {
                    codec: codec.to_u64(),
                    prefix: BASE64URL_PREFIX,
                });
            }
            Ok(bytes)
        }
        other => Err(EncodingError::InvalidMultibasePrefix(other.unwrap_or('\0'))),
    }
}

/// Validate that a string is valid base58btc multibase (starts with 'z' and decodes correctly)
pub fn validate_base58btc(s: &str) -> Result<(), EncodingError> {
    decode_base58btc(s)?;
    Ok(())
}

/// Decode a multikey string (multibase + multicodec encoded)
///
/// Returns just the key bytes without the multicodec prefix.
/// This is the inverse of how keys are encoded in DID documents (publicKeyMultibase).
pub fn decode_multikey(key: &str) -> Result<Vec<u8>, EncodingError> {
    let bytes = decode_multikey_multibase(key)?;
    let multi_encoded = MultiEncoded::new(&bytes)?;
    Ok(multi_encoded.data().to_vec())
}

/// Decode a multikey string and return both codec and key bytes
pub fn decode_multikey_with_codec(key: &str) -> Result<(u64, Vec<u8>), EncodingError> {
    let bytes = decode_multikey_multibase(key)?;
    let multi_encoded = MultiEncoded::new(&bytes)?;
    Ok((multi_encoded.codec(), multi_encoded.data().to_vec()))
}

/// Decode a multikey string, returning its codec and key bytes, and enforce
/// the codec's key length.
///
/// This is the validating counterpart of [`decode_multikey_with_codec`]: the
/// string must be base58btc (`z` prefix), carry a well-formed multicodec
/// prefix, and — for every codec with a known
/// [`Codec::expected_key_length`] — exactly that many key bytes. A codec this
/// crate does not know is returned as [`Codec::Unknown`] without a length
/// check; the caller decides whether to accept it.
///
/// EC public keys are expected in compressed SEC1 form (33 bytes for P-256
/// and secp256k1, 49 for P-384, 67 for P-521), as the Multikey format
/// requires.
pub fn decode_multikey_checked(key: &str) -> Result<(Codec, Vec<u8>), EncodingError> {
    let bytes = decode_multikey_multibase(key)?;
    let multi_encoded = MultiEncoded::new(&bytes)?;
    let codec = multi_encoded.codec_type();
    let data = multi_encoded.data();
    check_key_length(codec, data)?;
    Ok((codec, data.to_vec()))
}

/// Decode a multikey string that must carry the `expected` codec, returning
/// its key bytes with the codec's key length enforced.
///
/// Fails with [`EncodingError::UnexpectedCodec`] for any other codec, and
/// with [`EncodingError::InvalidKeyLength`] for a key of the wrong length.
pub fn decode_multikey_expecting(key: &str, expected: Codec) -> Result<Vec<u8>, EncodingError> {
    let bytes = decode_multikey_multibase(key)?;
    let multi_encoded = MultiEncoded::new(&bytes)?;
    let codec = multi_encoded.codec_type();
    if codec != expected {
        return Err(EncodingError::UnexpectedCodec {
            expected: expected.to_u64(),
            actual: codec.to_u64(),
        });
    }
    let data = multi_encoded.data();
    check_key_length(codec, data)?;
    Ok(data.to_vec())
}

/// Refuse key bytes whose length differs from the codec's expected length.
fn check_key_length(codec: Codec, data: &[u8]) -> Result<(), EncodingError> {
    match codec.expected_key_length() {
        Some(expected) if data.len() != expected => Err(EncodingError::InvalidKeyLength {
            codec: codec.to_u64(),
            expected,
            actual: data.len(),
        }),
        _ => Ok(()),
    }
}

/// Decode a Multikey that must be in its codec's canonical encoding (see
/// [`canonical_multikey_prefix`]), returning its codec and key bytes, with
/// the key length checked as [`decode_multikey_checked`] does.
///
/// This refuses the legacy base58btc (`z`) form of an ML-DSA key with
/// [`EncodingError::NonCanonicalMultibase`], so each key has exactly one
/// accepted string. Use it where a Multikey string is compared, hashed or
/// used as an identifier.
pub fn decode_multikey_canonical(key: &str) -> Result<(Codec, Vec<u8>), EncodingError> {
    let (codec, data) = decode_multikey_checked(key)?;
    let prefix = canonical_multikey_prefix(codec);
    if !key.starts_with(prefix) {
        return Err(EncodingError::NonCanonicalMultibase {
            codec: codec.to_u64(),
            prefix: key.chars().next().unwrap_or('\0'),
        });
    }
    Ok((codec, data))
}

/// Encode key bytes with a multicodec prefix as a Multikey in the encoding
/// its codec requires: base64url (`u`) for an ML-DSA or SLH-DSA public key,
/// base58btc (`z`) for everything else. See [`canonical_multikey_prefix`].
///
/// Use this, rather than [`encode_multikey`], to produce a Multikey that
/// conforms to the W3C Quantum-Resistant Cryptosuites draft.
pub fn encode_multikey_canonical(codec: u64, key_bytes: &[u8]) -> String {
    let encoded = crate::multicodec::MultiEncodedBuf::encode_bytes(codec, key_bytes);
    if canonical_multikey_prefix(Codec::from_u64(codec)) == BASE64URL_PREFIX {
        encode_base64url(encoded.as_bytes())
    } else {
        encode_base58btc(encoded.as_bytes())
    }
}

/// Encode key bytes with a multicodec prefix as a multibase (base58btc) string
///
/// This is the inverse of `decode_multikey`. The result is suitable for
/// use as a DID key identifier or publicKeyMultibase value.
pub fn encode_multikey(codec: u64, key_bytes: &[u8]) -> String {
    let encoded = crate::multicodec::MultiEncodedBuf::encode_bytes(codec, key_bytes);
    encode_base58btc(encoded.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base58btc_is_decoded_up_to_a_limit() {
        // Digits of any value; "1" alone would cost nothing.
        let text = |len: usize| format!("z{}", "z".repeat(len - 1));
        assert!(decode_base58btc(&text(MAX_BASE58BTC_LEN)).is_ok());
        let began = std::time::Instant::now();
        for len in [MAX_BASE58BTC_LEN + 1, 1024 * 1024] {
            let refused = decode_base58btc(&text(len));
            assert!(
                matches!(refused, Err(EncodingError::Base58TooLong { len: l, .. }) if l == len)
            );
            assert!(validate_base58btc(&text(len)).is_err());
        }
        assert!(began.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn test_decode_base58btc() {
        // "z" + base58btc("hello") = "zCn8eVZg"
        let result = decode_base58btc("zCn8eVZg").unwrap();
        assert_eq!(result, b"hello");
    }

    #[test]
    fn test_encode_base58btc() {
        let encoded = encode_base58btc(b"hello");
        assert_eq!(encoded, "zCn8eVZg");
    }

    #[test]
    fn test_roundtrip() {
        let original = b"test data for encoding";
        let encoded = encode_base58btc(original);
        let decoded = decode_base58btc(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_invalid_prefix() {
        let result = decode_base58btc("fABCDEF"); // 'f' is hex, not base58btc
        assert!(matches!(
            result.unwrap_err(),
            EncodingError::InvalidMultibasePrefix('f')
        ));
    }

    #[test]
    fn test_invalid_base58() {
        // '0', 'O', 'I', 'l' are not valid base58 characters
        let result = decode_base58btc("z0OIl");
        assert!(matches!(
            result.unwrap_err(),
            EncodingError::InvalidBase58(_)
        ));
    }

    #[test]
    fn decode_multikey_checked_accepts_a_well_formed_key() {
        let key = encode_multikey(crate::ED25519_PUB, &[7u8; 32]);
        let (codec, bytes) = decode_multikey_checked(&key).unwrap();
        assert_eq!(codec, Codec::Ed25519Pub);
        assert_eq!(bytes, [7u8; 32]);
    }

    #[test]
    fn decode_multikey_checked_refuses_a_truncated_key() {
        let key = encode_multikey(crate::ED25519_PUB, &[7u8; 31]);
        assert!(matches!(
            decode_multikey_checked(&key).unwrap_err(),
            EncodingError::InvalidKeyLength {
                codec: crate::ED25519_PUB,
                expected: 32,
                actual: 31
            }
        ));
        // An uncompressed P-256 point is not a Multikey.
        let key = encode_multikey(crate::P256_PUB, &[4u8; 65]);
        assert!(matches!(
            decode_multikey_checked(&key).unwrap_err(),
            EncodingError::InvalidKeyLength { expected: 33, .. }
        ));
    }

    #[test]
    fn decode_multikey_checked_passes_unknown_codecs_through() {
        let key = encode_multikey(0x55, &[1, 2, 3]);
        let (codec, bytes) = decode_multikey_checked(&key).unwrap();
        assert_eq!(codec, Codec::Unknown(0x55));
        assert_eq!(bytes, [1, 2, 3]);
    }

    #[test]
    fn decode_multikey_checked_refuses_unknown_multibase() {
        assert!(matches!(
            decode_multikey_checked("fed01").unwrap_err(),
            EncodingError::InvalidMultibasePrefix('f')
        ));
    }

    #[test]
    fn decode_multikey_expecting_checks_codec_then_length() {
        let key = encode_multikey(crate::X25519_PUB, &[0u8; 32]);
        assert!(matches!(
            decode_multikey_expecting(&key, Codec::Ed25519Pub).unwrap_err(),
            EncodingError::UnexpectedCodec {
                expected: crate::ED25519_PUB,
                actual: crate::X25519_PUB
            }
        ));
        assert_eq!(
            decode_multikey_expecting(&key, Codec::X25519Pub).unwrap(),
            [0u8; 32]
        );
        let short = encode_multikey(crate::X25519_PUB, &[0u8; 16]);
        assert!(matches!(
            decode_multikey_expecting(&short, Codec::X25519Pub).unwrap_err(),
            EncodingError::InvalidKeyLength { .. }
        ));
    }

    #[test]
    fn base64url_roundtrip_and_no_padding() {
        let encoded = encode_base64url(b"hello");
        assert_eq!(encoded, "uaGVsbG8");
        assert_eq!(decode_base64url(&encoded).unwrap(), b"hello");
        assert!(matches!(
            decode_base64url("uaGVsbG8=").unwrap_err(),
            EncodingError::InvalidBase64Url(_)
        ));
        assert!(matches!(
            decode_base64url("zCn8eVZg").unwrap_err(),
            EncodingError::InvalidMultibasePrefix('z')
        ));
    }

    /// The W3C draft's Multikey prefixes: `u` + base64url of the varint
    /// header gives `ukC` for ML-DSA-44 and `ukS` for ML-DSA-65.
    #[test]
    fn canonical_ml_dsa_multikeys_use_base64url() {
        let k44 = encode_multikey_canonical(crate::ML_DSA_44_PUB, &[1u8; 1312]);
        let k65 = encode_multikey_canonical(crate::ML_DSA_65_PUB, &[2u8; 1952]);
        let k87 = encode_multikey_canonical(crate::ML_DSA_87_PUB, &[3u8; 2592]);
        assert!(k44.starts_with("ukC"), "{}", &k44[..8]);
        assert!(k65.starts_with("ukS"), "{}", &k65[..8]);
        assert!(k87.starts_with('u'));
        // 2 header bytes + 1312 key bytes = 1314 bytes -> 1752 chars + 'u'
        assert_eq!(k44.len(), 1 + 1752);

        assert_eq!(
            decode_multikey_checked(&k44).unwrap(),
            (Codec::MlDsa44Pub, vec![1u8; 1312])
        );
        assert_eq!(
            decode_multikey_expecting(&k65, Codec::MlDsa65Pub).unwrap(),
            vec![2u8; 1952]
        );
        assert_eq!(decode_multikey(&k87).unwrap(), vec![3u8; 2592]);
    }

    #[test]
    fn canonical_classical_multikeys_stay_base58btc() {
        let k = encode_multikey_canonical(crate::ED25519_PUB, &[7u8; 32]);
        assert_eq!(k, encode_multikey(crate::ED25519_PUB, &[7u8; 32]));
        assert!(k.starts_with("z6Mk"));
    }

    /// Keys encoded base58btc before 0.2.2 keep decoding.
    #[test]
    fn base58btc_ml_dsa_multikeys_still_decode() {
        let k = encode_multikey(crate::ML_DSA_44_PUB, &[1u8; 1312]);
        assert!(k.starts_with('z'));
        assert_eq!(
            decode_multikey_checked(&k).unwrap(),
            (Codec::MlDsa44Pub, vec![1u8; 1312])
        );
    }

    /// `decode_multikey_canonical` accepts only the canonical string, so an
    /// ML-DSA key has exactly one accepted form there.
    #[test]
    fn canonical_decoder_refuses_legacy_ml_dsa_form() {
        let canonical = encode_multikey_canonical(crate::ML_DSA_44_PUB, &[1u8; 1312]);
        let legacy = encode_multikey(crate::ML_DSA_44_PUB, &[1u8; 1312]);
        assert_eq!(
            decode_multikey_canonical(&canonical).unwrap(),
            (Codec::MlDsa44Pub, vec![1u8; 1312])
        );
        assert!(matches!(
            decode_multikey_canonical(&legacy).unwrap_err(),
            EncodingError::NonCanonicalMultibase {
                codec: crate::ML_DSA_44_PUB,
                prefix: 'z'
            }
        ));
        let ed = encode_multikey(crate::ED25519_PUB, &[7u8; 32]);
        assert_eq!(
            decode_multikey_canonical(&ed).unwrap(),
            (Codec::Ed25519Pub, vec![7u8; 32])
        );
    }

    /// An over-long Multikey is refused before any base58 or base64url
    /// decoding, and the longest real key still decodes.
    #[test]
    fn over_long_multikey_is_refused_before_decoding() {
        let k87 = encode_multikey(crate::ML_DSA_87_PUB, &[3u8; 2592]);
        assert!(k87.len() <= MAX_MULTIKEY_LEN);
        assert_eq!(decode_multikey(&k87).unwrap(), vec![3u8; 2592]);

        for prefix in ['z', 'u'] {
            let long = format!("{prefix}{}", "2".repeat(MAX_MULTIKEY_LEN));
            for result in [
                decode_multikey(&long).map(|_| ()),
                decode_multikey_with_codec(&long).map(|_| ()),
                decode_multikey_checked(&long).map(|_| ()),
                decode_multikey_canonical(&long).map(|_| ()),
            ] {
                assert!(matches!(
                    result.unwrap_err(),
                    EncodingError::MultikeyTooLong {
                        max: MAX_MULTIKEY_LEN,
                        ..
                    }
                ));
            }
        }
    }

    /// base64url is refused for a classical key, so an Ed25519 key has one
    /// Multikey string only.
    #[test]
    fn base64url_classical_multikey_is_refused() {
        let encoded =
            crate::multicodec::MultiEncodedBuf::encode_bytes(crate::ED25519_PUB, &[7u8; 32]);
        let k = encode_base64url(encoded.as_bytes());
        for result in [
            decode_multikey_checked(&k).map(|_| ()),
            decode_multikey(&k).map(|_| ()),
            decode_multikey_with_codec(&k).map(|_| ()),
            decode_multikey_expecting(&k, Codec::Ed25519Pub).map(|_| ()),
        ] {
            assert!(matches!(
                result.unwrap_err(),
                EncodingError::NonCanonicalMultibase {
                    codec: crate::ED25519_PUB,
                    prefix: 'u'
                }
            ));
        }
    }

    #[test]
    fn test_did_key_identifier() {
        // Real did:key identifier (ed25519)
        let id = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let result = decode_base58btc(id);
        assert!(result.is_ok());
        let bytes = result.unwrap();
        // First byte should be 0xed (ed25519 multicodec prefix)
        assert_eq!(bytes[0], 0xed);
    }
}
