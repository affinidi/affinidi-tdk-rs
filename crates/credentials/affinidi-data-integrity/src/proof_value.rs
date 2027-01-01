//! Decoding a `proofValue`.

use affinidi_encoding::{BASE58BTC_PREFIX, EncodingError, decode_base58btc};

/// The longest `proofValue` that is decoded in base58flickr, base36 or base10,
/// which no suite here writes. A signature of 64 bytes takes about 160
/// characters in base10.
///
/// base58btc has [`MAX_BASE58BTC_LEN`](affinidi_encoding::MAX_BASE58BTC_LEN): the longest signature a suite here makes,
/// SLH-DSA-SHA2-128s with 7,856 bytes, is about 10,730 characters. The other
/// bases have no limit here: a bbs-2023 proof, in base64url, grows with the
/// document.
const MAX_LEN: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ProofValueError {
    #[error("{len} characters are more than the {max} allowed")]
    TooLong { len: usize, max: usize },
    #[error(transparent)]
    Base58(EncodingError),
    #[error(transparent)]
    Multibase(#[from] multibase::Error),
}

/// The bytes of a `proofValue`, by its multibase header.
pub(crate) fn decode(proof_value: &str) -> Result<Vec<u8>, ProofValueError> {
    if proof_value.starts_with(BASE58BTC_PREFIX) {
        return decode_base58btc(proof_value).map_err(|e| match e {
            EncodingError::Base58TooLong { len, max } => ProofValueError::TooLong { len, max },
            other => ProofValueError::Base58(other),
        });
    }
    // Those of RFC 4648, base2, base8 and z-base-32.
    let has_no_limit = proof_value.starts_with([
        '0', '7', 'f', 'F', 'b', 'B', 'c', 'C', 'v', 'V', 't', 'T', 'h', 'm', 'M', 'u', 'U',
    ]);
    if !has_no_limit && proof_value.len() > MAX_LEN {
        return Err(ProofValueError::TooLong {
            len: proof_value.len(),
            max: MAX_LEN,
        });
    }
    Ok(multibase::decode(proof_value)?.1)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use affinidi_encoding::MAX_BASE58BTC_LEN;
    use affinidi_secrets_resolver::secrets::Secret;
    use serde_json::json;

    use super::*;
    use crate::{DataIntegrityError, DataIntegrityProof, SignOptions, VerifyOptions};

    #[test]
    fn base58_is_decoded_up_to_a_limit() {
        let long = [("z", MAX_BASE58BTC_LEN)];
        let others = ["Z", "k", "K", "9"].map(|prefix| (prefix, MAX_LEN));
        for (prefix, max) in long.into_iter().chain(others) {
            let text = |len: usize| format!("{prefix}{}", "9".repeat(len - 1));
            assert!(decode(&text(max)).is_ok(), "{prefix}");
            let began = Instant::now();
            for len in [max + 1, 1024 * 1024] {
                let refused = decode(&text(len));
                assert!(
                    matches!(refused, Err(ProofValueError::TooLong { .. })),
                    "{prefix}"
                );
            }
            assert!(began.elapsed() < Duration::from_secs(10), "{prefix}");
        }
    }

    #[test]
    fn the_longest_signature_and_long_base64url_are_decoded() {
        let signature = vec![0xff; 7856];
        let text = multibase::encode(multibase::Base::Base58Btc, &signature);
        assert_eq!(decode(&text).unwrap(), signature);
        let derived = vec![0xff; 768 * 1024];
        let text = multibase::encode(multibase::Base::Base64Url, &derived);
        let began = Instant::now();
        assert_eq!(decode(&text).unwrap(), derived);
        assert!(began.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn a_long_proof_value_is_refused_at_once() {
        let document = json!({ "a": 1 });
        let secret = Secret::generate_ed25519(None, Some(&[1; 32]));
        let signed = DataIntegrityProof::sign(&document, &secret, SignOptions::new());
        let mut proof = signed.await.unwrap();
        proof.proof_value = Some("z".repeat(1024 * 1024));
        let began = Instant::now();
        let key = secret.get_public_bytes();
        let verified = proof.verify_with_public_key(&document, key, VerifyOptions::new());
        assert!(matches!(
            verified,
            Err(DataIntegrityError::MalformedProof(_))
        ));
        let conforms = crate::conformance::verify_conformance(&proof, proof.cryptosuite);
        assert!(matches!(conforms, Err(DataIntegrityError::Conformance(_))));
        assert!(began.elapsed() < Duration::from_secs(10));
    }
}
