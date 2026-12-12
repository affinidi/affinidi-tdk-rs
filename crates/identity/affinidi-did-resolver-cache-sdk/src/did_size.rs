//! The DID size guard, and the allowance it makes for ML-DSA keys.
//!
//! `max_did_size_in_bytes` (default 1000) bounds what an untrusted DID string
//! can cost before it is parsed. Neither W3C DID Core nor the did:key and
//! did:peer specifications set a maximum DID length; the cap is this client's
//! own denial-of-service guard. An ML-DSA public key (FIPS 204) is 1312, 1952
//! or 2592 bytes, so its `did:key` is 1804, 2678 or 3552 characters and could
//! never pass a cap sized for classical keys.
//!
//! With the `ml-dsa` feature, the guard does not count an ML-DSA public key
//! that the DID itself carries: the multikey of a `did:key` or `did:peer:0`
//! (and the same multikey as the DID URL's fragment, the verification
//! method's id), and each signing-purpose key of a `did:peer:2`. A key is
//! recognised by the exact length of its multikey, before parsing, and only
//! for at most `max_did_parts` keys, so a DID that passes the guard is at
//! most `max_did_size_in_bytes + max_did_parts × 3544` bytes with no single
//! multikey over 3544 characters (one base58 decode each). After parsing,
//! every key the guard did not count must decode to an ML-DSA codec, or the
//! DID is refused as oversized after all: the allowance is for ML-DSA keys
//! only, not for anything of their length. Every other part of the DID — the
//! method, other keys, services, the path, the query — still counts.

use crate::errors::DIDCacheError;

/// The base58btc multikey lengths of ML-DSA-44, -65 and -87 public keys:
/// `z` + base58(varint codec ‖ key). Fixed per parameter set (the two-byte
/// varint prefix pins the leading digits), as `ml_dsa_multikey_lengths_are_fixed`
/// checks.
#[cfg(feature = "ml-dsa")]
const ML_DSA_MULTIKEY_LENS: [usize; 3] = [1796, 2670, 3544];

/// What the guard has measured: how many bytes it did not count, and the
/// multikeys that account for them, which must turn out to be ML-DSA keys.
pub(crate) struct Measured<'a> {
    /// Bytes of the DID that count against `max_did_size_in_bytes`.
    pub(crate) counted: usize,
    /// The multikeys left uncounted.
    #[cfg_attr(not(feature = "ml-dsa"), allow(dead_code))]
    uncounted_keys: Vec<&'a str>,
}

impl Measured<'_> {
    /// Confirm that every uncounted key is an ML-DSA public key.
    pub(crate) fn confirm(&self, did: &str, limit: usize) -> Result<(), DIDCacheError> {
        #[cfg(feature = "ml-dsa")]
        for key in &self.uncounted_keys {
            let is_ml_dsa = affinidi_encoding::decode_multikey_checked(key)
                .map(|(codec, _)| {
                    matches!(
                        codec.to_u64(),
                        affinidi_encoding::ML_DSA_44_PUB
                            | affinidi_encoding::ML_DSA_65_PUB
                            | affinidi_encoding::ML_DSA_87_PUB
                    )
                })
                .unwrap_or(false);
            if !is_ml_dsa {
                return Err(too_large(did.len(), limit));
            }
        }
        let _ = (did, limit);
        Ok(())
    }
}

/// The size error, as the guard has always reported it.
pub(crate) fn too_large(size: usize, limit: usize) -> DIDCacheError {
    DIDCacheError::DIDError(format!(
        "The DID size of {size} bytes exceeds the limit of {limit}. Please ensure the size is less than {limit}."
    ))
}

/// Measure `did` for the size guard. Without the `ml-dsa` feature every
/// byte counts.
pub(crate) fn measure(did: &str, max_keys: usize) -> Measured<'_> {
    #[cfg(feature = "ml-dsa")]
    {
        let uncounted_keys = ml_dsa_shaped_keys(did, max_keys);
        let uncounted: usize = uncounted_keys.iter().map(|key| key.len()).sum();
        Measured {
            counted: did.len() - uncounted,
            uncounted_keys,
        }
    }
    #[cfg(not(feature = "ml-dsa"))]
    {
        let _ = max_keys;
        Measured {
            counted: did.len(),
            uncounted_keys: Vec::new(),
        }
    }
}

/// The substrings of `did` that have the length of an ML-DSA multikey, where
/// a did:key, did:peer:0 or did:peer:2 carries a key: at most `max_keys`.
#[cfg(feature = "ml-dsa")]
fn ml_dsa_shaped_keys(did: &str, max_keys: usize) -> Vec<&str> {
    let is_ml_dsa_shaped =
        |key: &str| key.starts_with('z') && ML_DSA_MULTIKEY_LENS.contains(&key.len());
    // The DID ends at its path, query or fragment.
    let end = did.find(['/', '?', '#']).unwrap_or(did.len());
    let (bare, rest) = did.split_at(end);
    let mut keys = Vec::new();

    let single = bare
        .strip_prefix("did:key:")
        .or_else(|| bare.strip_prefix("did:peer:0"));
    if let Some(key) = single {
        if is_ml_dsa_shaped(key) {
            keys.push(key);
            // A verification method's id: `<did>#<multikey>`.
            if let Some(fragment) = rest.strip_prefix('#')
                && fragment == key
            {
                keys.push(fragment);
            }
        }
    } else if let Some(parts) = bare.strip_prefix("did:peer:2.") {
        // Signing purposes only: an ML-DSA key under `E` is refused at
        // resolution, so it gets no allowance.
        keys.extend(
            parts
                .split('.')
                .filter(|part| part.starts_with(['V', 'A', 'I', 'D']))
                .map(|part| &part[1..])
                .filter(|key| is_ml_dsa_shaped(key))
                .take(max_keys),
        );
    }
    keys
}

#[cfg(all(test, feature = "ml-dsa"))]
mod tests {
    use super::*;

    /// The multikey of every ML-DSA public key has its set's length, from the
    /// smallest key value to the largest.
    #[test]
    fn ml_dsa_multikey_lengths_are_fixed() {
        let sets = [
            (affinidi_encoding::ML_DSA_44_PUB, 1312),
            (affinidi_encoding::ML_DSA_65_PUB, 1952),
            (affinidi_encoding::ML_DSA_87_PUB, 2592),
        ];
        for ((codec, key_len), expected) in sets.into_iter().zip(ML_DSA_MULTIKEY_LENS) {
            for fill in [0x00, 0xff] {
                let key = affinidi_encoding::encode_multikey(codec, &vec![fill; key_len]);
                assert_eq!(key.len(), expected, "codec 0x{codec:x}, fill {fill:#x}");
            }
        }
    }

    #[test]
    fn classical_dids_count_in_full() {
        let did = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        assert_eq!(measure(did, 12).counted, did.len());
    }

    #[test]
    fn an_ml_dsa_shaped_key_is_uncounted_but_must_be_ml_dsa() {
        let ml_dsa =
            affinidi_encoding::encode_multikey(affinidi_encoding::ML_DSA_65_PUB, &[7u8; 1952]);
        let did = format!("did:key:{ml_dsa}#{ml_dsa}");
        let measured = measure(&did, 12);
        assert_eq!(measured.counted, "did:key:#".len());
        assert!(measured.confirm(&did, 1000).is_ok());

        // Something else of the same length is not an ML-DSA key.
        let other = format!("z{}", "1".repeat(ml_dsa.len() - 1));
        let did = format!("did:key:{other}");
        let measured = measure(&did, 12);
        assert_eq!(measured.counted, "did:key:".len());
        assert!(measured.confirm(&did, 1000).is_err());
    }

    #[test]
    fn did_peer_2_allowance_is_per_signing_key_and_bounded() {
        let ml_dsa =
            affinidi_encoding::encode_multikey(affinidi_encoding::ML_DSA_44_PUB, &[7u8; 1312]);
        let x25519 = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        let did = format!("did:peer:2.V{ml_dsa}.E{x25519}");
        assert_eq!(measure(&did, 12).counted, did.len() - ml_dsa.len());

        // Under `E` the key gets no allowance.
        let did = format!("did:peer:2.E{ml_dsa}");
        assert_eq!(measure(&did, 12).counted, did.len());

        // No more than `max_keys` keys go uncounted.
        let did = format!("did:peer:2.V{ml_dsa}.A{ml_dsa}.I{ml_dsa}");
        assert_eq!(measure(&did, 2).counted, did.len() - 2 * ml_dsa.len());
    }
}
