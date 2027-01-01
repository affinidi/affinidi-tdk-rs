//! `did:key` framing: `did:key:` followed by a multikey.
//!
//! These helpers only frame and validate bytes (multibase, multicodec and the
//! codec's key length). They do not check that the key is a valid curve point.
//!
//! Each key type has one multibase header and one verification-method
//! fragment (w3c-ccg/did-key-spec#78):
//!
//! | Key type | Header | Fragment |
//! |---|---|---|
//! | Ed25519, X25519, P-256, P-384, P-521, secp256k1, BLS | `z` | the multibase value |
//! | ML-DSA-44/65/87, SLH-DSA-SHA2-128s | `u` | `vm` |
//!
//! So a classical key keeps `did:key:z…#z…`, and a post-quantum key is
//! `did:key:u…#vm`, which keeps a multi-kilobyte key out of the fragment.
//!
//! See: <https://w3c-ccg.github.io/did-key-spec/>

use crate::EncodingError;
use crate::multibase::{
    BASE64URL_PREFIX, canonical_multikey_prefix, decode_multikey_canonical,
    encode_multikey_canonical,
};
use crate::multicodec::Codec;

/// The `did:key` method prefix.
pub const DID_KEY_PREFIX: &str = "did:key:";

/// The fixed verification-method fragment of the key types whose header is
/// `u` (ML-DSA, SLH-DSA).
pub const VM_FRAGMENT: &str = "vm";

/// Strip the `did:key:` prefix, returning the multikey.
fn multikey(did: &str) -> Result<&str, EncodingError> {
    did.strip_prefix(DID_KEY_PREFIX)
        .ok_or_else(|| EncodingError::InvalidDidKey(format!("expected '{DID_KEY_PREFIX}' prefix")))
}

/// Decode a `did:key` DID to its codec and key bytes, enforcing the codec's
/// key length as [`crate::decode_multikey_checked`] does.
///
/// The multikey must use the header its key type requires: a base58btc (`z`)
/// ML-DSA or SLH-DSA key is refused with
/// [`EncodingError::NonCanonicalMultibase`], so each key has one `did:key`.
///
/// The input is the bare DID: a DID URL with a `#fragment` or path is not
/// accepted. Strip the fragment first if you hold a verification-method id,
/// or use [`decode_vm`].
pub fn decode(did: &str) -> Result<(Codec, Vec<u8>), EncodingError> {
    decode_multikey_canonical(multikey(did)?)
}

/// Decode a `did:key` DID that must carry the `expected` codec, returning its
/// key bytes with the codec's key length and header enforced.
pub fn decode_expecting(did: &str, expected: Codec) -> Result<Vec<u8>, EncodingError> {
    let (codec, data) = decode(did)?;
    if codec != expected {
        return Err(EncodingError::UnexpectedCodec {
            expected: expected.to_u64(),
            actual: codec.to_u64(),
        });
    }
    Ok(data)
}

/// Encode key bytes under the given multicodec as a `did:key` DID, with the
/// header the key type requires (`u` for ML-DSA and SLH-DSA, `z` otherwise).
pub fn encode(codec: u64, key_bytes: &[u8]) -> String {
    format!(
        "{DID_KEY_PREFIX}{}",
        encode_multikey_canonical(codec, key_bytes)
    )
}

/// Whether `codec`'s `did:key` verification method uses the fixed fragment
/// [`VM_FRAGMENT`] rather than the multibase value.
pub fn uses_vm_fragment(codec: Codec) -> bool {
    canonical_multikey_prefix(codec) == BASE64URL_PREFIX
}

/// The verification-method fragment for the key `multikey` of type `codec`:
/// [`VM_FRAGMENT`] for ML-DSA and SLH-DSA, the multikey itself otherwise.
pub fn vm_fragment(codec: Codec, multikey: &str) -> &str {
    if uses_vm_fragment(codec) {
        VM_FRAGMENT
    } else {
        multikey
    }
}

/// The verification-method id of a `did:key` DID: `did:key:z…#z…` for a
/// classical key, `did:key:u…#vm` for ML-DSA or SLH-DSA.
pub fn vm_id(did: &str) -> Result<String, EncodingError> {
    let mk = multikey(did)?;
    let (codec, _) = decode_multikey_canonical(mk)?;
    Ok(format!("{did}#{}", vm_fragment(codec, mk)))
}

/// Decode a `did:key` verification-method id (`did:key:…#fragment`),
/// returning the codec and key bytes.
///
/// The fragment must be the one the key type defines (see [`vm_fragment`]).
/// For ML-DSA and SLH-DSA the multibase value is also accepted as a
/// deprecated alias, which is what this crate emitted before 0.2.4; set
/// `accept_legacy` to `false` to refuse it. A bare DID, with no fragment, is
/// refused with [`EncodingError::InvalidDidKey`].
pub fn decode_vm(vm: &str, accept_legacy: bool) -> Result<(Codec, Vec<u8>), EncodingError> {
    let (did, fragment) = vm.split_once('#').ok_or_else(|| {
        EncodingError::InvalidDidKey("verification method id has no '#' fragment".into())
    })?;
    let mk = multikey(did)?;
    let (codec, data) = decode_multikey_canonical(mk)?;
    let expected = vm_fragment(codec, mk);
    let legacy = accept_legacy && uses_vm_fragment(codec) && fragment == mk;
    if fragment != expected && !legacy {
        return Err(EncodingError::InvalidDidKey(format!(
            "verification method fragment must be '{}' for this key type",
            if uses_vm_fragment(codec) {
                VM_FRAGMENT
            } else {
                "the multibase value"
            }
        )));
    }
    Ok((codec, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ED25519_PUB, ML_DSA_44_PUB, SLH_DSA_SHA2_128S_PUB, X25519_PUB};

    #[test]
    fn round_trip() {
        let did = encode(ED25519_PUB, &[3u8; 32]);
        assert!(did.starts_with("did:key:z6Mk"));
        assert_eq!(decode(&did).unwrap(), (Codec::Ed25519Pub, vec![3u8; 32]));
        assert_eq!(
            decode_expecting(&did, Codec::Ed25519Pub).unwrap(),
            [3u8; 32]
        );
    }

    #[test]
    fn known_vector() {
        let did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let (codec, bytes) = decode(did).unwrap();
        assert_eq!(codec, Codec::Ed25519Pub);
        assert_eq!(encode(ED25519_PUB, &bytes), did);
    }

    #[test]
    fn refuses_bad_framing() {
        assert!(matches!(
            decode("z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK").unwrap_err(),
            EncodingError::InvalidDidKey(_)
        ));
        assert!(matches!(
            decode("did:key:6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK").unwrap_err(),
            EncodingError::InvalidMultibasePrefix('6')
        ));
        let truncated = encode(ED25519_PUB, &[3u8; 16]);
        assert!(matches!(
            decode(&truncated).unwrap_err(),
            EncodingError::InvalidKeyLength { .. }
        ));
        let other = encode(X25519_PUB, &[3u8; 32]);
        assert!(matches!(
            decode_expecting(&other, Codec::Ed25519Pub).unwrap_err(),
            EncodingError::UnexpectedCodec { .. }
        ));
        // A base58btc ML-DSA key is not a did:key: the header is `u`.
        let z = format!(
            "{DID_KEY_PREFIX}{}",
            crate::encode_multikey(ML_DSA_44_PUB, &[3u8; 1312])
        );
        assert!(matches!(
            decode(&z).unwrap_err(),
            EncodingError::NonCanonicalMultibase { .. }
        ));
        let other = encode(X25519_PUB, &[3u8; 32]);
        assert!(matches!(
            decode_expecting(&other, Codec::Ed25519Pub).unwrap_err(),
            EncodingError::UnexpectedCodec { .. }
        ));
    }

    /// The did-key-spec SLH-DSA-SHA2-128s test vector.
    const SLH_DSA_DID: &str = "did:key:uoCRW2Hoic3RiapKp2rwPXhTHpbW-hj278B52xaMB-jUCXQ";

    #[test]
    fn spec_vector_round_trips_with_u_header() {
        let (codec, bytes) = decode(SLH_DSA_DID).unwrap();
        assert_eq!(codec, Codec::SlhDsaSha2_128sPub);
        assert_eq!(bytes.len(), 32);
        assert_eq!(encode(SLH_DSA_SHA2_128S_PUB, &bytes), SLH_DSA_DID);
    }

    #[test]
    fn vm_ids_follow_the_key_type() {
        assert_eq!(vm_id(SLH_DSA_DID).unwrap(), format!("{SLH_DSA_DID}#vm"));
        let ml = encode(ML_DSA_44_PUB, &[7u8; 1312]);
        assert!(ml.starts_with("did:key:ukC"));
        assert_eq!(vm_id(&ml).unwrap(), format!("{ml}#vm"));

        let ed = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        assert_eq!(
            vm_id(ed).unwrap(),
            format!("{ed}#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
        );
    }

    #[test]
    fn decode_vm_checks_the_fragment() {
        let ed = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let ed_vm = vm_id(ed).unwrap();
        assert_eq!(decode_vm(&ed_vm, false).unwrap().0, Codec::Ed25519Pub);
        // `#vm` is not the fragment of a classical key.
        assert!(decode_vm(&format!("{ed}#vm"), true).is_err());
        assert!(decode_vm(&format!("{ed}#key-1"), true).is_err());
        assert!(decode_vm(ed, true).is_err());

        let ml = encode(ML_DSA_44_PUB, &[7u8; 1312]);
        assert!(decode_vm(&format!("{ml}#vm"), false).is_ok());
        // The old `#<multibase>` form is a deprecated alias for PQ keys.
        let legacy = format!("{ml}#{}", ml.strip_prefix(DID_KEY_PREFIX).unwrap());
        assert!(decode_vm(&legacy, true).is_ok());
        assert!(decode_vm(&legacy, false).is_err());
        assert!(decode_vm(&format!("{ml}#other"), true).is_err());
    }
}
