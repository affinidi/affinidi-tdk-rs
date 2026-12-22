//! The DID size guard, and the allowance it makes for one ML-DSA key and one
//! key-encapsulation key.
//!
//! `max_did_size_in_bytes` (default 1000) and `max_did_parts` (default 12)
//! bound what an untrusted DID string can cost before it is parsed. Neither
//! W3C DID Core nor the did:key and did:peer specifications set a maximum DID
//! length; the caps are this client's own denial-of-service guard. Both are
//! checked on the raw string, before any base58 decode or parse: the DID is
//! resolved before anything it signed or encrypted is checked, so whoever
//! sends it chooses the work.
//!
//! ## One ML-DSA key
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
//! ## One key-encapsulation key per protocol
//!
//! A `did:peer:2` may carry an ML-KEM-512, -768 or -1024 key (FIPS 203: 800,
//! 1184 or 1568 bytes) or a TSP `MLKEM768-X25519` key (1216 bytes) under
//! purpose `E` (affinidi-did-common 0.6.7): the key the hybrid post-quantum
//! DIDComm envelope encapsulates to, or TSP seals to. Their multikeys are
//! 1097, 1621, 2145 and 1667 characters, so a post-quantum client's
//! `did:peer:2` would be refused at the default cap. DIDComm and TSP each take
//! only their own key type, so a client reachable over both carries one of
//! each. The guard leaves **one ML-KEM key and one `MLKEM768-X25519` key** per
//! DID uncounted: the first key of each kind under `E` of a `did:peer:2`,
//! told apart by the length of its multikey. Only base58btc (`z`): these codecs'
//! canonical multibase is base58btc, and affinidi-encoding refuses a `u`
//! multikey for them. `did:key` and `did:peer:0` refuse KEM keys, so they get
//! no KEM allowance.
//!
//! This allowance is not behind a feature. The ML-DSA one is because ML-DSA
//! did:key resolution is (affinidi-did-common's `ml-dsa` feature pulls in the
//! ML-DSA implementation); a KEM key needs no crypto to resolve, and
//! affinidi-did-common 0.6.7 accepts one in a `did:peer:2` in every build, so
//! the guard admits what the parse accepts in every build too.
//!
//! ## The bound
//!
//! Every other byte counts, including any further ML-DSA or KEM-shaped key,
//! so a DID that passes is at most `max_did_size_in_bytes + 2 × 3544` bytes
//! (a `did:key` whose fragment repeats its ML-DSA-87 key; a `did:peer:2` is at
//! most `max_did_size_in_bytes + 3544 + 2145 + 1667`, which is the larger), or
//! `max_did_size_in_bytes + 2145 + 1667` without the `ml-dsa` feature. It
//! carries at most one ML-DSA key and one KEM key of each kind above that cap.
//! One exemption per DID, not one per key: any
//! 2592 bytes are a valid ML-DSA-87 public key, so an allowance per key let a
//! sender mint unlimited distinct `did:peer:2`s of eleven keys (about 39 KB,
//! 32 bytes of it counted), each decoded at about 2.3 ms a key and cached as
//! a document of about 1.8 MB. The same holds for KEM keys, which are any
//! bytes of the right length too, so they get one exemption per kind as well.
//! The KEM keys add base58 decodes of at most 2145 and 1667 characters,
//! together cheaper than the ML-DSA-87 one (base58 decoding is quadratic in
//! length: about three fifths of its cost), and grow the largest admitted document by its share of every
//! repetition of the DID (`MIN_CACHE_MAX_BYTES` is sized for it).
//!
//! ## Recognised by length
//!
//! Both exemptions are recognised by the exact length of the multikey,
//! without decoding it. That it really is such a key is left to the parse
//! that follows, which decodes every key once: affinidi-did-common (0.6.3 and
//! later; 0.6.7 for KEM keys) accepts a `did:key`, `did:peer:0` or
//! `did:peer:2` key only if its codec is a public-key codec (or, under `E` of
//! a `did:peer:2`, a KEM codec) and its length the codec's fixed length. No
//! other accepted codec has a multikey of an ML-DSA length or of a KEM length,
//! and no KEM length is an ML-DSA length
//! (`only_ml_dsa_keys_have_ml_dsa_multikey_lengths` and
//! `only_kem_keys_have_kem_multikey_lengths` hold that). A second decode here,
//! as 0.10.3 made, would double the cost of the keys the allowance admits.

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

/// The base58btc multikey lengths of the ML-KEM-512, -768 and -1024 keys a
/// `did:peer:2` may carry under `E` for DIDComm, `z` + base58(varint codec ‖
/// key). Fixed per key type, as `kem_multikey_lengths_are_fixed` checks.
const ML_KEM_MULTIKEY_LENS: [usize; 3] = [1097, 1621, 2145];

/// The same for the `MLKEM768-X25519` key TSP seals to.
const TSP_KEM_MULTIKEY_LENS: [usize; 1] = [1667];

/// The most the two key-encapsulation keys leave uncounted: an ML-KEM-1024
/// multikey and an `MLKEM768-X25519` one.
const MAX_KEM_UNCOUNTED: usize = 2145 + 1667;

/// The most bytes the guard leaves uncounted in one DID.
///
/// With the `ml-dsa` feature, two multikey lengths but one key: the ML-DSA-87
/// multikey of a `did:key` / `did:peer:0` (3544 characters) and the *same*
/// multikey repeated as the DID URL's fragment, which is how that key's
/// verification method is identified (`<did>#<multikey>`). A fragment that is
/// not identical to the key counts in full. A `did:peer:2` leaves one `V` key
/// and one `E` KEM key of each kind uncounted, at most 3544 + 2145 + 1667,
/// which is more. Without it, one KEM key of each kind.
///
/// No DID gets a second key of any kind: `uncounted` takes the first
/// exempt key of each and nothing more, and a second one counts at full
/// length, as `a_did_peer_2_leaves_one_signing_key_uncounted`,
/// `a_did_peer_2_leaves_one_kem_key_of_each_kind_uncounted` and
/// `eleven_ml_dsa_keys_are_refused_by_length` (here) and
/// `a_did_peer_2_with_two_ml_dsa_keys_is_refused_before_decoding` (in
/// `lib.rs`) show.
#[cfg(feature = "ml-dsa")]
const MAX_UNCOUNTED: usize = max(
    2 * ML_DSA_MULTIKEY_LENS[2],
    ML_DSA_MULTIKEY_LENS[2] + MAX_KEM_UNCOUNTED,
);
#[cfg(not(feature = "ml-dsa"))]
const MAX_UNCOUNTED: usize = MAX_KEM_UNCOUNTED;

#[cfg(feature = "ml-dsa")]
const fn max(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// The size error, as the guard has always reported it.
pub(crate) fn too_large(size: usize, limit: usize) -> DIDCacheError {
    DIDCacheError::DIDError(format!(
        "The DID size of {size} bytes exceeds the limit of {limit}. Please ensure the size is less than {limit}."
    ))
}

/// The structural checks a DID string must pass before it is parsed: its
/// size, less at most one ML-DSA key and one KEM key of each kind, against `limit`, and the number of
/// `.`-separated parts of its method-specific id against `max_parts`.
///
/// Linear in the length of `did` and decodes nothing.
pub(crate) fn check(did: &str, limit: usize, max_parts: usize) -> Result<(), DIDCacheError> {
    // Longer than anything the allowance could admit: refused without looking.
    if did.len() > limit.saturating_add(MAX_UNCOUNTED) {
        return Err(too_large(did.len(), limit));
    }
    // `uncounted` returns the length of substrings of `did` (at most the key
    // and its fragment, or a `V` key and two `E` keys, disjoint), so it never exceeds `did.len()`. The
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

/// Whether `key` has the length of an ML-DSA multikey. Without the `ml-dsa`
/// feature no key does.
#[cfg(feature = "ml-dsa")]
fn is_ml_dsa_shaped(key: &str) -> bool {
    (key.starts_with('z') && ML_DSA_MULTIKEY_LENS.contains(&key.len()))
        || (key.starts_with('u') && ML_DSA_BASE64URL_MULTIKEY_LENS.contains(&key.len()))
}
#[cfg(not(feature = "ml-dsa"))]
fn is_ml_dsa_shaped(_key: &str) -> bool {
    false
}

/// The length of the first key under `E` in the `.`-separated `parts` of a
/// `did:peer:2` that has one of these key-encapsulation multikey lengths, or 0.
fn first_kem_len(parts: &str, lens: &[usize]) -> usize {
    parts
        .split('.')
        .filter_map(|part| part.strip_prefix('E'))
        .find(|key| key.starts_with('z') && lens.contains(&key.len()))
        .map_or(0, str::len)
}

/// How many bytes of `did` the guard leaves uncounted: the one ML-DSA-shaped
/// key and the one KEM-shaped key of each kind it allows, as described in the module
/// documentation.
fn uncounted(did: &str) -> usize {
    // The DID ends at its path, query or fragment.
    let end = did.find(['/', '?', '#']).unwrap_or(did.len());
    let (bare, rest) = did.split_at(end);

    let single = bare
        .strip_prefix("did:key:")
        .or_else(|| bare.strip_prefix("did:peer:0"));
    if let Some(key) = single {
        // No KEM allowance: did:key and did:peer:0 refuse KEM keys.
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
        let signing = parts
            .split('.')
            .filter_map(|part| part.strip_prefix('V'))
            .find(|key| is_ml_dsa_shaped(key))
            .map_or(0, str::len);
        // One key-agreement (`E`) ML-KEM key, for DIDComm, and one
        // `MLKEM768-X25519` key, for TSP. Any other KEM-shaped key counts in
        // full: a second ML-KEM-512 key (1097 bytes) alone exceeds the
        // default cap. A KEM key under any purpose but `E` is refused at
        // parse, and counts in full here.
        let didcomm = first_kem_len(parts, &ML_KEM_MULTIKEY_LENS);
        let tsp = first_kem_len(parts, &TSP_KEM_MULTIKEY_LENS);
        return signing + didcomm + tsp;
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
    fn without_the_feature_ml_dsa_keys_count() {
        let did = format!("did:key:z{}", "2".repeat(2669));
        assert_eq!(uncounted(&did), 0);
        assert!(check(&did, 1000, 12).is_err());
    }

    const X25519: &str = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
    const ED25519: &str = "z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
    /// A DIDComm service accepting the hybrid post-quantum envelope.
    const SERVICE: &str = "SeyJ0IjoiZG0iLCJzIjp7InVyaSI6Imh0dHBzOi8vbWVkaWF0b3IuZXhhbXBsZS5jb20vZGlkY29tbSIsImEiOlsiZGlkY29tbS92MjtlbnY9cHEtaHlicmlkIiwiZGlkY29tbS92MiJdfX0";

    /// Every key-encapsulation key a did:peer:2 may carry, with its length.
    const KEM_KEYS: [(u64, usize); 4] = [
        (affinidi_encoding::ML_KEM_512_PUB, 800),
        (affinidi_encoding::ML_KEM_768_PUB, 1184),
        (affinidi_encoding::ML_KEM_1024_PUB, 1568),
        (affinidi_did_common::posture::MLKEM768_X25519_PUB, 1216),
    ];

    /// The length of each of [`KEM_KEYS`]' multikeys, in the same order.
    fn kem_multikey_lens() -> Vec<usize> {
        [&ML_KEM_MULTIKEY_LENS[..], &TSP_KEM_MULTIKEY_LENS[..]].concat()
    }

    fn kem(codec: u64, len: usize) -> String {
        affinidi_encoding::encode_multikey(codec, &vec![7u8; len])
    }

    /// The multikey of every KEM key has its type's length, from the smallest
    /// key value to the largest, and is base58btc, the only multibase the
    /// parse accepts for these codecs.
    #[test]
    fn kem_multikey_lengths_are_fixed() {
        for ((codec, key_len), expected) in KEM_KEYS.into_iter().zip(kem_multikey_lens()) {
            for fill in [0x00, 0xff] {
                let key = affinidi_encoding::encode_multikey(codec, &vec![fill; key_len]);
                assert_eq!(key.len(), expected, "codec 0x{codec:x}, fill {fill:#x}");
                let canonical =
                    affinidi_encoding::encode_multikey_canonical(codec, &vec![fill; key_len]);
                assert_eq!(canonical, key, "codec 0x{codec:x} is canonically base58btc");
            }
        }
        assert_eq!(
            ML_KEM_MULTIKEY_LENS.into_iter().max().unwrap()
                + TSP_KEM_MULTIKEY_LENS.into_iter().max().unwrap(),
            MAX_KEM_UNCOUNTED
        );
        assert!(!ML_KEM_MULTIKEY_LENS.contains(&TSP_KEM_MULTIKEY_LENS[0]));
    }

    /// The parse accepts a base58btc KEM key under `E` and nothing else for
    /// these codecs: a base64url form is not canonical and is refused, so the
    /// guard need not recognise one.
    #[test]
    fn the_parse_refuses_a_base64url_kem_key() {
        for (codec, len) in KEM_KEYS {
            let key = kem(codec, len);
            let did = format!("did:peer:2.V{ED25519}.E{key}");
            assert!(
                did.parse::<affinidi_did_common::DID>().is_ok(),
                "codec 0x{codec:x} under E"
            );
            let bytes = affinidi_encoding::decode_base58btc(&key).unwrap();
            let u = affinidi_encoding::encode_base64url(&bytes);
            let did = format!("did:peer:2.V{ED25519}.E{u}");
            assert!(
                did.parse::<affinidi_did_common::DID>().is_err(),
                "codec 0x{codec:x} as base64url"
            );
        }
    }

    /// The guard does not decode the KEM key it leaves uncounted, because the
    /// parse accepts a did:peer:2 key only under a public-key codec or a KEM
    /// codec, at that codec's fixed length. That is only sound while no
    /// public-key codec has a multikey of a KEM length, and no KEM key has a
    /// multikey of an ML-DSA length (base58btc or base64url). Checked over
    /// every codec value a two-byte varint can carry, as
    /// `only_ml_dsa_keys_have_ml_dsa_multikey_lengths` is.
    #[test]
    fn only_kem_keys_have_kem_multikey_lengths() {
        use affinidi_encoding::Codec;
        for value in 0..0x1_0000u64 {
            let codec = Codec::from_u64(value);
            if !codec.is_public() {
                continue;
            }
            let len = codec
                .expected_key_length()
                .unwrap_or_else(|| panic!("public codec 0x{value:x} has no fixed length"));
            for fill in [0x00, 0xff] {
                let multikey = affinidi_encoding::encode_multikey(value, &vec![fill; len]);
                assert!(
                    !kem_multikey_lens().contains(&multikey.len()),
                    "codec 0x{value:x} ({len} bytes) has a {}-character multikey",
                    multikey.len()
                );
            }
        }
        // The ML-DSA multikey lengths, base58btc and base64url, written out so
        // this holds in builds without the `ml-dsa` feature too.
        const ML_DSA_LENS: [usize; 6] = [1796, 2670, 3544, 1753, 2607, 3460];
        for len in kem_multikey_lens() {
            assert!(!ML_DSA_LENS.contains(&len), "KEM length {len}");
        }
        #[cfg(feature = "ml-dsa")]
        for len in ML_DSA_MULTIKEY_LENS
            .into_iter()
            .chain(ML_DSA_BASE64URL_MULTIKEY_LENS)
        {
            assert!(ML_DSA_LENS.contains(&len));
        }
    }

    /// The post-quantum client's did:peer:2: Ed25519 `V`, X25519 `E`, a KEM
    /// key under `E` and a DIDComm service, admitted at the defaults for
    /// every KEM key type. A second key of the same kind, under any purpose,
    /// counts in full and the DID is refused before anything is decoded.
    #[test]
    fn a_did_peer_2_leaves_one_kem_key_of_each_kind_uncounted() {
        for (codec, len) in KEM_KEYS {
            let key = kem(codec, len);
            let did = format!("did:peer:2.V{ED25519}.E{X25519}.E{key}.{SERVICE}");
            assert_eq!(uncounted(&did), key.len(), "codec 0x{codec:x}");
            assert!(did.len() > 1000);
            assert!(check(&did, 1000, 12).is_ok(), "codec 0x{codec:x}");

            for second in ["E", "V", "A", "I", "D"] {
                let did = format!("did:peer:2.V{ED25519}.E{X25519}.E{key}.{second}{key}");
                assert_eq!(uncounted(&did), key.len(), "second key under {second}");
                let err = check(&did, 1000, 12).unwrap_err().to_string();
                assert!(err.contains("exceeds the limit"), "got: {err}");
            }
        }

        // One of each kind, in either order: a client reachable over DIDComm
        // and TSP. A second of either kind counts in full, whichever set.
        let tsp = kem(affinidi_did_common::posture::MLKEM768_X25519_PUB, 1216);
        for (codec, len) in &KEM_KEYS[..3] {
            let didcomm = kem(*codec, *len);
            for (a, b) in [(&didcomm, &tsp), (&tsp, &didcomm)] {
                let did = format!("did:peer:2.V{ED25519}.E{X25519}.E{a}.E{b}.{SERVICE}");
                assert_eq!(uncounted(&did), a.len() + b.len(), "codec 0x{codec:x}");
                assert!(check(&did, 1000, 12).is_ok(), "codec 0x{codec:x}");
                for (other, len) in KEM_KEYS {
                    let did = format!("{did}.E{}", kem(other, len));
                    assert_eq!(uncounted(&did), a.len() + b.len());
                    assert!(check(&did, 1000, 12).is_err(), "third 0x{other:x}");
                }
            }
        }

        // Two ML-KEM-1024 keys: one counts in full.
        let key = kem(affinidi_encoding::ML_KEM_1024_PUB, 1568);
        let did = format!("did:peer:2.V{ED25519}.E{key}.E{key}");
        assert!(check(&did, 1000, 12).is_err());

        // Only `E`: a lone KEM-shaped key under another purpose counts.
        for purpose in ["V", "A", "I", "D"] {
            let did = format!("did:peer:2.V{ED25519}.{purpose}{key}");
            assert_eq!(uncounted(&did), 0, "purpose {purpose}");
            assert!(check(&did, 1000, 12).is_err(), "purpose {purpose}");
        }

        // No allowance outside did:peer:2: did:key and did:peer:0 refuse KEM
        // keys at parse.
        for did in [format!("did:key:{key}"), format!("did:peer:0{key}")] {
            assert_eq!(uncounted(&did), 0);
            assert!(check(&did, 1000, 12).is_err());
        }
    }

    /// One ML-DSA `V` key and one KEM `E` key: both uncounted, so the
    /// post-quantum did:peer:2 with an ML-DSA-65 signing key passes too.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn a_did_peer_2_leaves_one_ml_dsa_and_one_kem_key_uncounted() {
        let signing = ml_dsa(affinidi_encoding::ML_DSA_65_PUB, 1952);
        let key = kem(affinidi_encoding::ML_KEM_1024_PUB, 1568);
        let did = format!("did:peer:2.V{ED25519}.V{signing}.E{X25519}.E{key}.{SERVICE}");
        assert_eq!(uncounted(&did), signing.len() + key.len());
        assert!(check(&did, 1000, 12).is_ok());

        // The largest did:peer:2 the guard admits is under `MAX_UNCOUNTED`.
        let signing = ml_dsa(affinidi_encoding::ML_DSA_87_PUB, 2592);
        let tsp = kem(affinidi_did_common::posture::MLKEM768_X25519_PUB, 1216);
        let did = format!("did:peer:2.V{signing}.E{key}.E{tsp}");
        assert_eq!(uncounted(&did), MAX_UNCOUNTED);

        // A KEM-shaped key is not an ML-DSA key: under `V` it counts.
        let did = format!("did:peer:2.V{key}.V{signing}");
        assert_eq!(uncounted(&did), signing.len());
    }
}
