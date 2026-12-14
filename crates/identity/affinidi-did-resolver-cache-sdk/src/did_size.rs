//! The DID size guard, and the allowance it makes for one ML-DSA key.
//!
//! `max_did_size_in_bytes` (default 1000) and `max_did_parts` (default 12)
//! bound what an untrusted DID string can cost before it is parsed. Neither
//! W3C DID Core nor the did:key and did:peer specifications set a maximum DID
//! length; the caps are this client's own denial-of-service guard. Both are
//! checked on the raw string, before any base58 decode or parse: the DID is
//! resolved before anything it signed or encrypted is checked, so whoever
//! sends it chooses the work.
//!
//! An ML-DSA public key (FIPS 204) is 1312, 1952 or 2592 bytes, so its
//! `did:key` is 1804, 2678 or 3552 characters and could never pass a cap
//! sized for classical keys. With the `ml-dsa` feature the guard leaves **one**
//! ML-DSA-shaped key per DID uncounted:
//!
//! - the multikey of a `did:key` or `did:peer:0`, and the same multikey as the
//!   DID URL's fragment (the verification method's id), or
//! - the first ML-DSA-shaped key under purpose `V` of a `did:peer:2`.
//!
//! Every other byte counts, including any further ML-DSA key, so a DID that
//! passes is at most `max_did_size_in_bytes + 2 × 3544` bytes and carries at
//! most one ML-DSA key. One exemption per DID, not one per key: any 2592 bytes
//! are a valid ML-DSA-87 public key, so an allowance per key let a sender mint
//! unlimited distinct `did:peer:2`s of eleven keys (about 39 KB, 32 bytes of
//! it counted), each decoded at about 2.3 ms a key and cached as a document of
//! about 1.8 MB.
//!
//! The exemption is recognised by the exact length of the multikey, without
//! decoding it. That it really is an ML-DSA key is left to the parse that
//! follows, which decodes every key once: affinidi-did-common (0.6.3 and
//! later) accepts a `did:key`, `did:peer:0` or `did:peer:2` key only if its
//! codec is a public-key codec and its length the codec's fixed length, and no
//! public-key codec other than ML-DSA has a multikey of an ML-DSA length
//! (`only_ml_dsa_keys_have_ml_dsa_multikey_lengths` holds that). A second
//! decode here, as 0.10.3 made, would double the cost of the one key the
//! allowance admits.

use crate::errors::DIDCacheError;

/// The base58btc multikey lengths of ML-DSA-44, -65 and -87 public keys:
/// `z` + base58(varint codec ‖ key). Fixed per parameter set (the two-byte
/// varint prefix pins the leading digits), as `ml_dsa_multikey_lengths_are_fixed`
/// checks.
#[cfg(feature = "ml-dsa")]
const ML_DSA_MULTIKEY_LENS: [usize; 3] = [1796, 2670, 3544];

/// The base64url multikey lengths of ML-DSA-44, -65 and -87 public keys:
/// `u` + base64url-no-pad(varint codec ‖ key), the encoding did:key requires
/// for ML-DSA (w3c-ccg/did-key-spec#78) and the W3C Quantum-Resistant
/// Cryptosuites use. Shorter than the base58btc lengths, so `MAX_UNCOUNTED`
/// still bounds them.
#[cfg(feature = "ml-dsa")]
const ML_DSA_BASE64URL_MULTIKEY_LENS: [usize; 3] = [1753, 2607, 3460];

/// The most bytes the guard leaves uncounted in one DID. Two multikey lengths,
/// but one key: the ML-DSA-87 multikey of a `did:key` / `did:peer:0` (3544
/// characters) and the *same* multikey repeated as the DID URL's fragment,
/// which is how that key's verification method is identified
/// (`<did>#<multikey>`). A fragment that is not identical to the key counts
/// in full. A `did:peer:2` leaves only one `V` key uncounted, at most 3544.
///
/// No DID gets a second key: `uncounted` returns the first exempt key and
/// nothing more, and a second ML-DSA key counts at full length, as
/// `a_did_peer_2_leaves_one_signing_key_uncounted` and
/// `eleven_ml_dsa_keys_are_refused_by_length` (here) and
/// `a_did_peer_2_with_two_ml_dsa_keys_is_refused_before_decoding` (in
/// `lib.rs`) show.
#[cfg(feature = "ml-dsa")]
const MAX_UNCOUNTED: usize = 2 * ML_DSA_MULTIKEY_LENS[2];
#[cfg(not(feature = "ml-dsa"))]
const MAX_UNCOUNTED: usize = 0;

/// The size error, as the guard has always reported it.
pub(crate) fn too_large(size: usize, limit: usize) -> DIDCacheError {
    DIDCacheError::DIDError(format!(
        "The DID size of {size} bytes exceeds the limit of {limit}. Please ensure the size is less than {limit}."
    ))
}

/// The structural checks a DID string must pass before it is parsed: its
/// size, less at most one ML-DSA key, against `limit`, and the number of
/// `.`-separated parts of its method-specific id against `max_parts`.
///
/// Linear in the length of `did` and decodes nothing.
pub(crate) fn check(did: &str, limit: usize, max_parts: usize) -> Result<(), DIDCacheError> {
    // Longer than anything the allowance could admit: refused without looking.
    if did.len() > limit.saturating_add(MAX_UNCOUNTED) {
        return Err(too_large(did.len(), limit));
    }
    // `uncounted` returns the length of substrings of `did` (at most the key
    // and its fragment, disjoint), so it never exceeds `did.len()`. The
    // subtraction saturates anyway: were that to break, the DID would count
    // as zero bytes in release builds, which the length check above still
    // bounds at `limit + MAX_UNCOUNTED`.
    let uncounted = uncounted(did);
    debug_assert!(uncounted <= did.len(), "uncounted bytes exceed the DID");
    if did.len().saturating_sub(uncounted) > limit {
        return Err(too_large(did.len(), limit));
    }

    if let Some(id) = method_specific_id(did) {
        let parts = id.matches('.').count() + 1;
        if parts > max_parts {
            return Err(DIDCacheError::DIDError(format!(
                "The total number of keys and/or services must be less than or equal to {max_parts}, but {parts} were found."
            )));
        }
    }
    Ok(())
}

/// The method-specific id of `did`, split as `DID::from_str` splits it: after
/// `did:<method>:`, up to the path, query or fragment. `None` for a string the
/// parse will refuse anyway.
fn method_specific_id(did: &str) -> Option<&str> {
    let (_method, rest) = did.strip_prefix("did:")?.split_once(':')?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// How many bytes of `did` the guard leaves uncounted. Without the `ml-dsa`
/// feature every byte counts.
#[cfg(not(feature = "ml-dsa"))]
fn uncounted(_did: &str) -> usize {
    0
}

/// How many bytes of `did` the guard leaves uncounted: the one ML-DSA-shaped
/// key it allows, as described in the module documentation.
#[cfg(feature = "ml-dsa")]
fn uncounted(did: &str) -> usize {
    let is_ml_dsa_shaped = |key: &str| {
        (key.starts_with('z') && ML_DSA_MULTIKEY_LENS.contains(&key.len()))
            || (key.starts_with('u') && ML_DSA_BASE64URL_MULTIKEY_LENS.contains(&key.len()))
    };
    // The DID ends at its path, query or fragment.
    let end = did.find(['/', '?', '#']).unwrap_or(did.len());
    let (bare, rest) = did.split_at(end);

    let single = bare
        .strip_prefix("did:key:")
        .or_else(|| bare.strip_prefix("did:peer:0"));
    if let Some(key) = single {
        if !is_ml_dsa_shaped(key) {
            return 0;
        }
        // A did:key's ML-DSA verification method is `<did>#vm` (counted, two
        // bytes); a did:peer:0's, and a did:key's before did-key-spec#78, is
        // `<did>#<multikey>`: the same key, so the same allowance.
        let fragment = rest.strip_prefix('#').filter(|fragment| *fragment == key);
        return key.len() + fragment.map_or(0, str::len);
    }

    if let Some(parts) = bare.strip_prefix("did:peer:2.") {
        // One signing (`V`) key: authentication and assertion. Any other
        // ML-DSA key, under any purpose, counts in full, which a single one
        // (1796 bytes or more) is enough to push over the default cap. An
        // ML-DSA key under `E` is refused at parse in any case.
        return parts
            .split('.')
            .filter_map(|part| part.strip_prefix('V'))
            .find(|key| is_ml_dsa_shaped(key))
            .map_or(0, str::len);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classical_dids_count_in_full() {
        let did = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        assert_eq!(uncounted(did), 0);
        assert!(check(did, did.len(), 12).is_ok());
        assert!(check(did, did.len() - 1, 12).is_err());
    }

    /// The part count is read from the raw string, as `DID::from_str` would
    /// split it: the path, query and fragment are not parts.
    #[test]
    fn the_part_count_is_checked_before_parsing() {
        let did = "did:peer:2.Va.Vb.Vc#x.y.z";
        // `2`, `Va`, `Vb`, `Vc`.
        assert!(check(did, 1000, 4).is_ok());
        let err = check(did, 1000, 3).unwrap_err().to_string();
        assert!(err.contains("but 4 were found"), "got: {err}");
        // Not a DID: left to the parse to refuse.
        assert!(check("not-a-did", 1000, 1).is_ok());
    }

    #[cfg(feature = "ml-dsa")]
    fn ml_dsa(codec: u64, len: usize) -> String {
        affinidi_encoding::encode_multikey(codec, &vec![7u8; len])
    }

    /// The base64url multikey of every ML-DSA public key has its set's
    /// length.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_base64url_multikey_lengths_are_fixed() {
        let sets = [
            (affinidi_encoding::ML_DSA_44_PUB, 1312),
            (affinidi_encoding::ML_DSA_65_PUB, 1952),
            (affinidi_encoding::ML_DSA_87_PUB, 2592),
        ];
        for ((codec, key_len), expected) in sets.into_iter().zip(ML_DSA_BASE64URL_MULTIKEY_LENS) {
            for fill in [0x00, 0xff] {
                let key = affinidi_encoding::encode_multikey_canonical(codec, &vec![fill; key_len]);
                assert!(key.starts_with('u'));
                assert_eq!(key.len(), expected, "codec 0x{codec:x}, fill {fill:#x}");
            }
        }
    }

    /// A spec did:key (`u` header, `#vm` fragment) has its key uncounted and
    /// only `did:key:` and `#vm` counted.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn a_base64url_did_key_with_a_vm_fragment_is_admitted() {
        for (codec, len) in [
            (affinidi_encoding::ML_DSA_44_PUB, 1312),
            (affinidi_encoding::ML_DSA_65_PUB, 1952),
            (affinidi_encoding::ML_DSA_87_PUB, 2592),
        ] {
            let did = affinidi_encoding::did_key::encode(codec, &vec![7u8; len]);
            assert_eq!(did.len() - uncounted(&did), "did:key:".len());
            let vm = affinidi_encoding::did_key::vm_id(&did).unwrap();
            assert_eq!(vm.len() - uncounted(&vm), "did:key:#vm".len());
            assert!(check(&vm, 1000, 12).is_ok());
        }
    }

    /// The multikey of every ML-DSA public key has its set's length, from the
    /// smallest key value to the largest.
    #[cfg(feature = "ml-dsa")]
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

    /// The guard does not decode the key it leaves uncounted, because the
    /// parse accepts a key only under a public-key codec at that codec's
    /// fixed length. That is only sound while no public-key codec but ML-DSA
    /// has a multikey of an ML-DSA length, and while every public-key codec
    /// has a fixed length (a variable-length one could be padded to an
    /// ML-DSA length). Checked over every codec value a two-byte varint can
    /// carry, so a codec added to affinidi-encoding is checked too.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn only_ml_dsa_keys_have_ml_dsa_multikey_lengths() {
        use affinidi_encoding::Codec;
        for value in 0..0x1_0000u64 {
            let codec = Codec::from_u64(value);
            if !codec.is_public() {
                continue;
            }
            let len = codec
                .expected_key_length()
                .unwrap_or_else(|| panic!("public codec 0x{value:x} has no fixed length"));
            let is_ml_dsa = matches!(
                value,
                affinidi_encoding::ML_DSA_44_PUB
                    | affinidi_encoding::ML_DSA_65_PUB
                    | affinidi_encoding::ML_DSA_87_PUB
            );
            for fill in [0x00, 0xff] {
                let multikey = affinidi_encoding::encode_multikey(value, &vec![fill; len]);
                assert_eq!(
                    ML_DSA_MULTIKEY_LENS.contains(&multikey.len()),
                    is_ml_dsa,
                    "codec 0x{value:x} ({len} bytes) has a {}-character multikey",
                    multikey.len()
                );
            }
        }
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn a_did_key_leaves_its_key_and_fragment_uncounted() {
        for (codec, len) in [
            (affinidi_encoding::ML_DSA_44_PUB, 1312),
            (affinidi_encoding::ML_DSA_65_PUB, 1952),
            (affinidi_encoding::ML_DSA_87_PUB, 2592),
        ] {
            let key = ml_dsa(codec, len);
            let did = format!("did:key:{key}#{key}");
            assert_eq!(did.len() - uncounted(&did), "did:key:#".len());
            assert!(check(&did, 1000, 12).is_ok());

            let did = format!("did:peer:0{key}#{key}");
            assert_eq!(did.len() - uncounted(&did), "did:peer:0#".len());
            assert!(check(&did, 1000, 12).is_ok());
        }

        // A different fragment counts.
        let key = ml_dsa(affinidi_encoding::ML_DSA_44_PUB, 1312);
        let did = format!("did:key:{key}#{}", "a".repeat(key.len()));
        assert!(check(&did, 1000, 12).is_err());
    }

    /// One `V` key of a did:peer:2 is uncounted; a second ML-DSA key, under
    /// any purpose, counts in full and the DID is refused before anything is
    /// decoded.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn a_did_peer_2_leaves_one_signing_key_uncounted() {
        let x25519 = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        for (codec, len) in [
            (affinidi_encoding::ML_DSA_44_PUB, 1312),
            (affinidi_encoding::ML_DSA_65_PUB, 1952),
            (affinidi_encoding::ML_DSA_87_PUB, 2592),
        ] {
            let key = ml_dsa(codec, len);
            let did = format!("did:peer:2.V{key}.E{x25519}");
            assert_eq!(uncounted(&did), key.len());
            assert!(check(&did, 1000, 12).is_ok());

            for second in ["V", "A", "I", "D"] {
                let did = format!("did:peer:2.V{key}.{second}{key}.E{x25519}");
                assert_eq!(uncounted(&did), key.len(), "second key under {second}");
                let err = check(&did, 1000, 12).unwrap_err().to_string();
                assert!(err.contains("exceeds the limit"), "got: {err}");
            }
        }

        // Only `V`: a lone ML-DSA key under another purpose counts.
        let key = ml_dsa(affinidi_encoding::ML_DSA_44_PUB, 1312);
        for purpose in ["A", "I", "D", "E"] {
            let did = format!("did:peer:2.{purpose}{key}");
            assert_eq!(uncounted(&did), 0, "purpose {purpose}");
        }
    }

    /// The attack of the review: eleven ML-DSA-87 keys, about 39 KB. Refused
    /// by length alone.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn eleven_ml_dsa_keys_are_refused_by_length() {
        let key = ml_dsa(affinidi_encoding::ML_DSA_87_PUB, 2592);
        let parts: Vec<String> = (0..11).map(|_| format!("V{key}")).collect();
        let did = format!("did:peer:2.{}", parts.join("."));
        assert!(did.len() > 1000 + MAX_UNCOUNTED);
        let err = check(&did, 1000, 12).unwrap_err().to_string();
        assert!(err.contains("exceeds the limit"), "got: {err}");
    }

    #[cfg(not(feature = "ml-dsa"))]
    #[test]
    fn without_the_feature_every_byte_counts() {
        let did = format!("did:key:z{}", "2".repeat(2669));
        assert!(check(&did, 1000, 12).is_err());
    }
}
