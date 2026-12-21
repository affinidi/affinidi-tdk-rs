//! `HPKE-10-KE` JWE key management (MLKEM1024-P384), beside the hybrid envelope.
#![cfg(feature = "post-quantum")]

use affinidi_crypto::hpke_10_ke::{self, PrivateKey};
use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
use affinidi_crypto::ml_kem::MlKem768PrivateKey;
use affinidi_messaging_didcomm::DIDCommError;
use affinidi_messaging_didcomm::jwe::decrypt::{
    decrypt_bound, decrypt_bound_pq, decrypt_hpke_10_ke, jwe_alg,
};
use affinidi_messaging_didcomm::jwe::encrypt::{self, PqRecipient};
use affinidi_messaging_didcomm::jwe::envelope::{
    ALG_ANONCRYPT_HPKE_10_KE, ALG_ANONCRYPT_PQ, is_post_quantum_alg,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{Value, json};

const BOB: &str = "did:example:bob#hpke";
const CAROL: &str = "did:example:carol#hpke";

fn mutate(jwe: &str, f: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_str(jwe).unwrap();
    f(&mut v);
    v.to_string()
}

fn flip_b64(v: &mut Value) {
    let mut raw = Base64UrlUnpadded::decode_vec(v.as_str().unwrap()).unwrap();
    raw[0] ^= 1;
    *v = json!(Base64UrlUnpadded::encode_string(&raw));
}

fn pack(bob: &PrivateKey) -> String {
    encrypt::anoncrypt_hpke_10_ke(b"quantum hello", &[(BOB, &bob.public_key())]).unwrap()
}

#[test]
fn test_round_trip_for_two_recipients() {
    let (bob, carol) = (PrivateKey::generate(), PrivateKey::generate());
    let jwe = encrypt::anoncrypt_hpke_10_ke(
        b"quantum hello",
        &[(BOB, &bob.public_key()), (CAROL, &carol.public_key())],
    )
    .unwrap();
    assert_eq!(jwe_alg(&jwe).unwrap(), ALG_ANONCRYPT_HPKE_10_KE);

    for (kid, key) in [(BOB, &bob), (CAROL, &carol)] {
        let out = decrypt_hpke_10_ke(&jwe, kid, key).unwrap();
        assert_eq!(out.plaintext, b"quantum hello");
        assert!(!out.authenticated);
        assert!(out.sender_kid.is_none());
        assert_eq!(out.header.alg, ALG_ANONCRYPT_HPKE_10_KE);
        assert!(out.is_post_quantum());
    }
    // Each recipient has its own `ek` of the HPKE encapsulated-key size.
    let v: Value = serde_json::from_str(&jwe).unwrap();
    let eks: Vec<Vec<u8>> = v["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Base64UrlUnpadded::decode_vec(r["header"]["ek"].as_str().unwrap()).unwrap())
        .collect();
    assert!(eks.iter().all(|ek| ek.len() == 1665));
    assert_ne!(eks[0], eks[1]);
}

#[test]
fn test_wrong_key_or_kid_is_refused() {
    let bob = PrivateKey::generate();
    let jwe = pack(&bob);
    assert!(decrypt_hpke_10_ke(&jwe, BOB, &PrivateKey::generate()).is_err());
    assert!(decrypt_hpke_10_ke(&jwe, CAROL, &bob).is_err());
}

#[test]
fn test_tampering_is_refused() {
    let bob = PrivateKey::generate();
    let jwe = pack(&bob);
    assert!(decrypt_hpke_10_ke(&jwe, BOB, &bob).is_ok());

    let ek = mutate(&jwe, |v| flip_b64(&mut v["recipients"][0]["header"]["ek"]));
    assert!(decrypt_hpke_10_ke(&ek, BOB, &bob).is_err());

    let wrapped = mutate(&jwe, |v| flip_b64(&mut v["recipients"][0]["encrypted_key"]));
    assert!(decrypt_hpke_10_ke(&wrapped, BOB, &bob).is_err());

    let ciphertext = mutate(&jwe, |v| flip_b64(&mut v["ciphertext"]));
    assert!(decrypt_hpke_10_ke(&ciphertext, BOB, &bob).is_err());

    let no_ek = mutate(&jwe, |v| {
        v["recipients"][0]["header"]
            .as_object_mut()
            .unwrap()
            .remove("ek");
    });
    assert!(matches!(
        decrypt_hpke_10_ke(&no_ek, BOB, &bob),
        Err(DIDCommError::InvalidMessage(_))
    ));

    let short_ek = mutate(&jwe, |v| {
        v["recipients"][0]["header"]["ek"] = json!("AAAA");
    });
    assert!(matches!(
        decrypt_hpke_10_ke(&short_ek, BOB, &bob),
        Err(DIDCommError::KeyWrap(_))
    ));
}

/// `enc` is in the HPKE info and the protected header is the content AAD: a
/// header naming another `enc` or `alg` is refused before any decapsulation.
#[test]
fn test_header_alg_and_enc_are_pinned() {
    let bob = PrivateKey::generate();
    let jwe = pack(&bob);
    let with_header = |f: &dyn Fn(&mut Value)| {
        mutate(&jwe, |v| {
            let raw = Base64UrlUnpadded::decode_vec(v["protected"].as_str().unwrap()).unwrap();
            let mut h: Value = serde_json::from_slice(&raw).unwrap();
            f(&mut h);
            v["protected"] = json!(Base64UrlUnpadded::encode_string(h.to_string().as_bytes()));
        })
    };
    let enc = with_header(&|h| h["enc"] = json!("A256GCM"));
    assert!(matches!(
        decrypt_hpke_10_ke(&enc, BOB, &bob),
        Err(DIDCommError::UnsupportedAlgorithm(_))
    ));
    let alg = with_header(&|h| h["alg"] = json!(ALG_ANONCRYPT_PQ));
    assert!(matches!(
        decrypt_hpke_10_ke(&alg, BOB, &bob),
        Err(DIDCommError::UnsupportedAlgorithm(_))
    ));
    // Any other header change breaks the content AAD.
    let typ = with_header(&|h| h["typ"] = json!("other"));
    assert!(decrypt_hpke_10_ke(&typ, BOB, &bob).is_err());
}

#[test]
fn test_the_classical_decrypt_refuses_it() {
    let bob = PrivateKey::generate();
    let jwe = pack(&bob);
    let classical = PrivateKeyAgreement::generate(Curve::X25519);
    assert!(matches!(
        decrypt_bound(&jwe, BOB, &classical, None),
        Err(DIDCommError::UnsupportedAlgorithm(_))
    ));
    assert!(!is_post_quantum_alg(ALG_ANONCRYPT_HPKE_10_KE));
}

#[test]
fn test_decrypt_bound_pq_refuses_it() {
    let bob = PrivateKey::generate();
    let jwe = pack(&bob);
    let ka = PrivateKeyAgreement::generate(Curve::X25519);
    let pq = MlKem768PrivateKey::generate();
    assert!(matches!(
        decrypt_bound_pq(&jwe, BOB, &ka, &pq, None),
        Err(DIDCommError::UnsupportedAlgorithm(_))
    ));
}

#[test]
fn test_wrong_size_cek_is_refused() {
    let bob = PrivateKey::generate();
    let jwe = pack(&bob);
    // A valid HPKE envelope whose CEK is 32 bytes, not the 64 `A256CBC-HS512` needs.
    let sealed = hpke_10_ke::seal_cek("A256CBC-HS512", &[7u8; 32], &bob.public_key()).unwrap();
    let short = mutate(&jwe, |v| {
        v["recipients"][0]["header"]["ek"] = json!(Base64UrlUnpadded::encode_string(&sealed.ek));
        v["recipients"][0]["encrypted_key"] =
            json!(Base64UrlUnpadded::encode_string(&sealed.encrypted_key));
    });
    assert!(matches!(
        decrypt_hpke_10_ke(&short, BOB, &bob),
        Err(DIDCommError::KeyWrap(_))
    ));
}

#[test]
fn test_jwe_alg_refuses_malformed_input() {
    assert!(jwe_alg("not json").is_err());
    assert!(jwe_alg("{}").is_err());
    assert!(jwe_alg(r#"{"protected":"!!!"}"#).is_err());
    let no_alg = Base64UrlUnpadded::encode_string(b"{}");
    assert!(jwe_alg(&json!({"protected": no_alg}).to_string()).is_err());
}

#[test]
fn test_packing_refuses_no_recipients_or_empty_kid() {
    let bob = PrivateKey::generate();
    assert!(encrypt::anoncrypt_hpke_10_ke(b"x", &[]).is_err());
    assert!(encrypt::anoncrypt_hpke_10_ke(b"x", &[("", &bob.public_key())]).is_err());
}

/// The existing hybrid envelope is untouched.
#[test]
fn test_the_hybrid_envelope_still_works() {
    let ka = PrivateKeyAgreement::generate(Curve::X25519);
    let pq = MlKem768PrivateKey::generate();
    let (ka_pub, pq_pub) = (ka.public_key(), pq.public_key());
    let jwe = encrypt::anoncrypt_pq(
        b"hybrid hello",
        &[PqRecipient {
            kid: "did:example:bob#x",
            public: &ka_pub,
            pq_kid: "did:example:bob#pq",
            pq_public: &pq_pub,
        }],
    )
    .unwrap();
    assert_eq!(jwe_alg(&jwe).unwrap(), ALG_ANONCRYPT_PQ);
    let out = decrypt_bound_pq(&jwe, "did:example:bob#x", &ka, &pq, None).unwrap();
    assert_eq!(out.plaintext, b"hybrid hello");
    assert!(out.is_post_quantum());
    // And the HPKE decrypt refuses a hybrid JWE.
    assert!(decrypt_hpke_10_ke(&jwe, "did:example:bob#x", &PrivateKey::generate()).is_err());
}
