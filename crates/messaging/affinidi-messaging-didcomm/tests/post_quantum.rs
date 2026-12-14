//! Hybrid post-quantum envelope (ECDH + ML-KEM-768 / ML-KEM-1024) and
//! ML-DSA-44/65/87 JWS.
#![cfg(feature = "post-quantum")]

use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
use affinidi_crypto::ml_kem::{
    MlKem768PrivateKey, MlKem1024PrivateKey, MlKemPrivateKey, MlKemPublicKey,
};
use affinidi_messaging_didcomm::DIDCommError;
use affinidi_messaging_didcomm::jwe::decrypt::{
    SenderKey, authcrypt_sender_kid, decrypt_bound, decrypt_bound_pq, decrypt_bound_pq_for,
    recipient_pq_kid,
};
use affinidi_messaging_didcomm::jwe::encrypt::{self, PqRecipient};
use affinidi_messaging_didcomm::jwe::envelope::{
    ALG_ANONCRYPT_PQ, ALG_ANONCRYPT_PQ_1024, ALG_AUTHCRYPT_PQ, ALG_AUTHCRYPT_PQ_1024, Jwe,
    ProtectedHeader,
};
use affinidi_messaging_didcomm::jws::sign;
use affinidi_messaging_didcomm::jws::verify::{
    MlDsaParameterSet, SignerKey, VerifyKey, verify_bound, verify_ml_dsa_65_bound,
    verify_ml_dsa_bound,
};
use base64ct::{Base64UrlUnpadded, Encoding};

const ALICE: &str = "did:example:alice#key-x25519";
const BOB: &str = "did:example:bob#key-x25519";
const BOB_PQ: &str = "did:example:bob#key-mlkem768";

struct Party {
    ka: PrivateKeyAgreement,
    pq: MlKem768PrivateKey,
}

fn party() -> Party {
    Party {
        ka: PrivateKeyAgreement::generate(Curve::X25519),
        pq: MlKem768PrivateKey::generate(),
    }
}

fn header(jwe: &str) -> ProtectedHeader {
    let jwe: Jwe = serde_json::from_str(jwe).unwrap();
    ProtectedHeader::from_base64url(&jwe.protected).unwrap()
}

#[test]
fn authcrypt_pq_round_trip() {
    let alice = party();
    let bob = party();
    let (bob_pub, bob_pq_pub) = (bob.ka.public_key(), bob.pq.public_key());

    let jwe = encrypt::authcrypt_pq(
        b"quantum-safe hello",
        ALICE,
        &alice.ka,
        &[PqRecipient {
            kid: BOB,
            public: &bob_pub,
            pq_kid: BOB_PQ,
            pq_public: &bob_pq_pub,
        }],
    )
    .unwrap();

    assert_eq!(header(&jwe).alg, ALG_AUTHCRYPT_PQ);
    assert_eq!(authcrypt_sender_kid(&jwe).unwrap().as_deref(), Some(ALICE));
    assert_eq!(
        recipient_pq_kid(&jwe, BOB).unwrap().as_deref(),
        Some(BOB_PQ)
    );

    let alice_pub = alice.ka.public_key();
    let out = decrypt_bound_pq(
        &jwe,
        BOB,
        &bob.ka,
        &bob.pq,
        Some(SenderKey::new(ALICE, &alice_pub)),
    )
    .unwrap();
    assert_eq!(out.plaintext, b"quantum-safe hello");
    assert!(out.authenticated);
    assert!(out.is_post_quantum());
    assert_eq!(out.sender_kid.as_deref(), Some(ALICE));
}

#[test]
fn anoncrypt_pq_round_trip_multi_recipient() {
    let bob = party();
    let carol = party();
    let (bp, bq) = (bob.ka.public_key(), bob.pq.public_key());
    let (cp, cq) = (carol.ka.public_key(), carol.pq.public_key());

    let jwe = encrypt::anoncrypt_pq(
        b"to both",
        &[
            PqRecipient {
                kid: BOB,
                public: &bp,
                pq_kid: BOB_PQ,
                pq_public: &bq,
            },
            PqRecipient {
                kid: "did:example:carol#x",
                public: &cp,
                pq_kid: "did:example:carol#pq",
                pq_public: &cq,
            },
        ],
    )
    .unwrap();
    assert_eq!(header(&jwe).alg, ALG_ANONCRYPT_PQ);
    assert_eq!(authcrypt_sender_kid(&jwe).unwrap(), None);

    for (kid, p) in [(BOB, &bob), ("did:example:carol#x", &carol)] {
        let out = decrypt_bound_pq(&jwe, kid, &p.ka, &p.pq, None).unwrap();
        assert_eq!(out.plaintext, b"to both");
        assert!(!out.authenticated);
        assert!(out.is_post_quantum());
    }
}

#[test]
fn classical_envelopes_carry_no_pq_fields_and_still_decrypt_through_the_pq_entry_point() {
    let bob = party();
    let jwe = encrypt::anoncrypt(b"classic", &[(BOB, &bob.ka.public_key())]).unwrap();
    assert!(!jwe.contains("pq_kid") && !jwe.contains("\"ek\""));
    assert_eq!(recipient_pq_kid(&jwe, BOB).unwrap(), None);

    let out = decrypt_bound_pq(&jwe, BOB, &bob.ka, &bob.pq, None).unwrap();
    assert_eq!(out.plaintext, b"classic");
    assert!(!out.is_post_quantum());
}

fn bob_pq_anoncrypt(bob: &Party) -> String {
    let (bp, bq) = (bob.ka.public_key(), bob.pq.public_key());
    encrypt::anoncrypt_pq(
        b"secret",
        &[PqRecipient {
            kid: BOB,
            public: &bp,
            pq_kid: BOB_PQ,
            pq_public: &bq,
        }],
    )
    .unwrap()
}

#[test]
fn pq_envelope_without_the_ml_kem_key_is_refused() {
    let bob = party();
    let jwe = bob_pq_anoncrypt(&bob);
    let Err(err) = decrypt_bound(&jwe, BOB, &bob.ka, None) else {
        panic!("decrypted without the ML-KEM key")
    };
    assert!(matches!(err, DIDCommError::KeyAgreement(_)), "{err:?}");
}

#[test]
fn the_classical_key_alone_cannot_open_a_pq_envelope() {
    // Breaking X25519 is not enough: the wrong ML-KEM key gives a different
    // shared secret and the key unwrap fails.
    let bob = party();
    let jwe = bob_pq_anoncrypt(&bob);
    let mallory_pq = MlKem768PrivateKey::generate();
    assert!(decrypt_bound_pq(&jwe, BOB, &bob.ka, &mallory_pq, None).is_err());
}

#[test]
fn the_ml_kem_key_alone_cannot_open_a_pq_envelope() {
    let bob = party();
    let jwe = bob_pq_anoncrypt(&bob);
    let wrong_ka = PrivateKeyAgreement::generate(Curve::X25519);
    assert!(decrypt_bound_pq(&jwe, BOB, &wrong_ka, &bob.pq, None).is_err());
}

fn tamper_recipient(jwe: &str, f: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut v: serde_json::Value = serde_json::from_str(jwe).unwrap();
    f(&mut v["recipients"][0]["header"]);
    v.to_string()
}

#[test]
fn tampered_or_missing_ml_kem_ciphertext_is_refused() {
    let bob = party();
    let jwe = bob_pq_anoncrypt(&bob);

    let flipped = tamper_recipient(&jwe, |h| {
        let mut ct = Base64UrlUnpadded::decode_vec(h["ek"].as_str().unwrap()).unwrap();
        ct[10] ^= 1;
        h["ek"] = Base64UrlUnpadded::encode_string(&ct).into();
    });
    assert!(decrypt_bound_pq(&flipped, BOB, &bob.ka, &bob.pq, None).is_err());

    let truncated = tamper_recipient(&jwe, |h| h["ek"] = "AAAA".into());
    assert!(decrypt_bound_pq(&truncated, BOB, &bob.ka, &bob.pq, None).is_err());

    let missing = tamper_recipient(&jwe, |h| {
        h.as_object_mut().unwrap().remove("ek");
    });
    assert!(decrypt_bound_pq(&missing, BOB, &bob.ka, &bob.pq, None).is_err());
}

#[test]
fn pq_authcrypt_enforces_sender_binding() {
    let alice = party();
    let bob = party();
    let mallory = party();
    let (bp, bq) = (bob.ka.public_key(), bob.pq.public_key());
    let jwe = encrypt::authcrypt_pq(
        b"from alice",
        ALICE,
        &alice.ka,
        &[PqRecipient {
            kid: BOB,
            public: &bp,
            pq_kid: BOB_PQ,
            pq_public: &bq,
        }],
    )
    .unwrap();

    // No sender key supplied.
    let Err(err) = decrypt_bound_pq(&jwe, BOB, &bob.ka, &bob.pq, None) else {
        panic!("decrypted without a sender key")
    };
    assert!(matches!(err, DIDCommError::SenderKeyBinding(_)), "{err:?}");

    // A key resolved for someone else.
    let mp = mallory.ka.public_key();
    let Err(err) = decrypt_bound_pq(
        &jwe,
        BOB,
        &bob.ka,
        &bob.pq,
        Some(SenderKey::new("did:example:mallory#k", &mp)),
    ) else {
        panic!("decrypted under another sender's key")
    };
    assert!(matches!(err, DIDCommError::SenderKeyBinding(_)), "{err:?}");

    // The right kid but the wrong key fails the unwrap.
    assert!(
        decrypt_bound_pq(
            &jwe,
            BOB,
            &bob.ka,
            &bob.pq,
            Some(SenderKey::new(ALICE, &mp))
        )
        .is_err()
    );
}

#[test]
fn ml_dsa_65_jws_round_trip_and_alg_binding() {
    const KID: &str = "did:example:alice#mldsa";
    let kp = affinidi_crypto::ml_dsa::generate_ml_dsa_65(None);
    let seed: [u8; 32] = kp.private_bytes.as_slice().try_into().unwrap();
    let jws = sign::sign_ml_dsa_65(b"{\"type\":\"pq\"}", KID, &seed).unwrap();

    let verified = verify_ml_dsa_65_bound(&jws, KID, &kp.public_bytes).unwrap();
    assert_eq!(verified.payload, b"{\"type\":\"pq\"}");
    assert_eq!(verified.signer_kid.as_deref(), Some(KID));

    // Another signer's kid is refused before any verification.
    let Err(err) = verify_ml_dsa_65_bound(&jws, "did:example:mallory#k", &kp.public_bytes) else {
        panic!("verified for another kid")
    };
    assert!(matches!(err, DIDCommError::SignerKeyBinding(_)), "{err:?}");

    // Another ML-DSA key does not verify it.
    let other = affinidi_crypto::ml_dsa::generate_ml_dsa_65(None);
    assert!(verify_ml_dsa_65_bound(&jws, KID, &other.public_bytes).is_err());

    // The classical verifier refuses it: its signature is not 64 bytes.
    let ed = VerifyKey::Ed25519([0u8; 32]);
    assert!(verify_bound(&jws, SignerKey::new(KID, &ed)).is_err());
}

/// Every ML-DSA parameter set signs and verifies a JWS whose `alg` is its
/// RFC 9964 name.
#[test]
fn ml_dsa_jws_round_trip_for_every_parameter_set() {
    const KID: &str = "did:example:alice#mldsa";
    for set in MlDsaParameterSet::ALL {
        let seed = [7u8; 32];
        let kp = set.generate(Some(&seed));
        let jws = sign::sign_ml_dsa(b"{\"type\":\"pq\"}", KID, set, &seed).unwrap();
        assert_eq!(protected_alg(&jws), set.alg());

        let verified = verify_ml_dsa_bound(&jws, KID, set, &kp.public_bytes).unwrap();
        assert_eq!(verified.payload, b"{\"type\":\"pq\"}", "{set}");
        assert_eq!(verified.signer_kid.as_deref(), Some(KID));

        // Another key of the same set does not verify it.
        let other = set.generate(Some(&[1u8; 32]));
        assert!(verify_ml_dsa_bound(&jws, KID, set, &other.public_bytes).is_err());
    }

    // The per-set helpers name the same algorithms.
    let seed = [3u8; 32];
    for (jws, set) in [
        (
            sign::sign_ml_dsa_44(b"{}", KID, &seed).unwrap(),
            MlDsaParameterSet::MlDsa44,
        ),
        (
            sign::sign_ml_dsa_65(b"{}", KID, &seed).unwrap(),
            MlDsaParameterSet::MlDsa65,
        ),
        (
            sign::sign_ml_dsa_87(b"{}", KID, &seed).unwrap(),
            MlDsaParameterSet::MlDsa87,
        ),
    ] {
        assert_eq!(protected_alg(&jws), set.alg());
        let public = set.generate(Some(&seed)).public_bytes.clone();
        verify_ml_dsa_bound(&jws, KID, set, &public).unwrap();
    }
}

/// The parameter set is the resolved key's, never the header's: a JWS whose
/// `alg` names another set than the key's is refused as an unsupported
/// algorithm, for every pair of sets, before any signature check.
#[test]
fn ml_dsa_jws_refuses_a_header_alg_of_another_parameter_set() {
    const KID: &str = "did:example:alice#mldsa";
    let seed = [9u8; 32];
    for signed_with in MlDsaParameterSet::ALL {
        let jws = sign::sign_ml_dsa(b"{}", KID, signed_with, &seed).unwrap();
        for key_set in MlDsaParameterSet::ALL
            .into_iter()
            .filter(|s| *s != signed_with)
        {
            let key = key_set.generate(Some(&seed));
            let Err(err) = verify_ml_dsa_bound(&jws, KID, key_set, &key.public_bytes) else {
                panic!("a {signed_with} JWS verified under a {key_set} key");
            };
            assert!(
                matches!(err, DIDCommError::UnsupportedAlgorithm(_)),
                "{signed_with} JWS, {key_set} key: {err:?}"
            );
        }
    }
}

/// Rewriting the header `alg` to match a different key does not help: the
/// header is integrity-protected, and a key of the wrong length for the set
/// the caller resolved is refused.
#[test]
fn ml_dsa_jws_with_a_rewritten_alg_is_refused() {
    const KID: &str = "did:example:alice#mldsa";
    let seed = [4u8; 32];
    let k44 = MlDsaParameterSet::MlDsa44.generate(Some(&seed));
    let jws = sign::sign_ml_dsa_44(b"{}", KID, &seed).unwrap();
    let forged = rewrite_alg(&jws, "ML-DSA-65");

    // The resolved key is ML-DSA-44: the forged ML-DSA-65 header is refused.
    assert!(matches!(
        verify_ml_dsa_bound(&forged, KID, MlDsaParameterSet::MlDsa44, &k44.public_bytes),
        Err(DIDCommError::UnsupportedAlgorithm(_))
    ));
    // A caller wrongly claiming the 44 key is ML-DSA-65 is refused on length.
    assert!(matches!(
        verify_ml_dsa_bound(&forged, KID, MlDsaParameterSet::MlDsa65, &k44.public_bytes),
        Err(DIDCommError::Verification(_))
    ));
}

fn protected_alg(jws: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(jws).unwrap();
    let protected = value["signatures"][0]["protected"].as_str().unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&Base64UrlUnpadded::decode_vec(protected).unwrap()).unwrap();
    header["alg"].as_str().unwrap().to_string()
}

fn rewrite_alg(jws: &str, alg: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(jws).unwrap();
    let protected = value["signatures"][0]["protected"].as_str().unwrap();
    let mut header: serde_json::Value =
        serde_json::from_slice(&Base64UrlUnpadded::decode_vec(protected).unwrap()).unwrap();
    header["alg"] = serde_json::json!(alg);
    value["signatures"][0]["protected"] = serde_json::json!(Base64UrlUnpadded::encode_string(
        header.to_string().as_bytes()
    ));
    value.to_string()
}

#[test]
fn the_ml_dsa_verifier_refuses_a_classical_signature() {
    const KID: &str = "did:example:alice#ed";
    let jws = sign::sign_ed25519(b"{}", KID, &[7u8; 32]).unwrap();
    let ml = affinidi_crypto::ml_dsa::generate_ml_dsa_65(None);
    let Err(err) = verify_ml_dsa_65_bound(&jws, KID, &ml.public_bytes) else {
        panic!("accepted an EdDSA signature as ML-DSA-65")
    };
    assert!(
        matches!(err, DIDCommError::UnsupportedAlgorithm(_)),
        "{err:?}"
    );
}

const BOB_PQ_1024: &str = "did:example:bob#key-mlkem1024";

struct Party1024 {
    ka: PrivateKeyAgreement,
    pq: MlKem1024PrivateKey,
}

fn party_1024() -> Party1024 {
    Party1024 {
        ka: PrivateKeyAgreement::generate(Curve::X25519),
        pq: MlKem1024PrivateKey::generate(),
    }
}

fn bob_1024_authcrypt(alice: &Party1024, bob: &Party1024, msg: &[u8]) -> String {
    let (bp, bq) = (bob.ka.public_key(), bob.pq.public_key());
    encrypt::authcrypt_pq_for(
        msg,
        ALICE,
        &alice.ka,
        &[PqRecipient {
            kid: BOB,
            public: &bp,
            pq_kid: BOB_PQ_1024,
            pq_public: &bq,
        }],
    )
    .unwrap()
}

#[test]
fn mlkem1024_authcrypt_round_trip() {
    let alice = party_1024();
    let bob = party_1024();
    let jwe = bob_1024_authcrypt(&alice, &bob, b"cnsa hello");

    assert_eq!(header(&jwe).alg, ALG_AUTHCRYPT_PQ_1024);
    assert_eq!(authcrypt_sender_kid(&jwe).unwrap().as_deref(), Some(ALICE));
    assert_eq!(
        recipient_pq_kid(&jwe, BOB).unwrap().as_deref(),
        Some(BOB_PQ_1024)
    );
    let v: serde_json::Value = serde_json::from_str(&jwe).unwrap();
    let ek = v["recipients"][0]["header"]["ek"].as_str().unwrap();
    assert_eq!(Base64UrlUnpadded::decode_vec(ek).unwrap().len(), 1568);

    let alice_pub = alice.ka.public_key();
    let out = decrypt_bound_pq_for(
        &jwe,
        BOB,
        &bob.ka,
        &bob.pq,
        Some(SenderKey::new(ALICE, &alice_pub)),
    )
    .unwrap();
    assert_eq!(out.plaintext, b"cnsa hello");
    assert!(out.authenticated);
    assert!(out.is_post_quantum());
    assert_eq!(out.sender_kid.as_deref(), Some(ALICE));

    // A run-time-typed key decrypts it too.
    let any = MlKemPrivateKey::from(bob.pq.clone());
    let out = decrypt_bound_pq_for(
        &jwe,
        BOB,
        &bob.ka,
        &any,
        Some(SenderKey::new(ALICE, &alice_pub)),
    )
    .unwrap();
    assert_eq!(out.plaintext, b"cnsa hello");
}

#[test]
fn mlkem1024_anoncrypt_round_trip_multi_recipient() {
    let bob = party_1024();
    let carol = party_1024();
    let (bp, bq) = (bob.ka.public_key(), bob.pq.public_key());
    let (cp, cq) = (carol.ka.public_key(), carol.pq.public_key());
    let jwe = encrypt::anoncrypt_pq_for(
        b"to both",
        &[
            PqRecipient {
                kid: BOB,
                public: &bp,
                pq_kid: BOB_PQ_1024,
                pq_public: &bq,
            },
            PqRecipient {
                kid: "did:example:carol#x",
                public: &cp,
                pq_kid: "did:example:carol#pq",
                pq_public: &cq,
            },
        ],
    )
    .unwrap();
    assert_eq!(header(&jwe).alg, ALG_ANONCRYPT_PQ_1024);
    assert_eq!(authcrypt_sender_kid(&jwe).unwrap(), None);
    for (kid, p) in [(BOB, &bob), ("did:example:carol#x", &carol)] {
        let out = decrypt_bound_pq_for(&jwe, kid, &p.ka, &p.pq, None).unwrap();
        assert_eq!(out.plaintext, b"to both");
        assert!(!out.authenticated);
        assert!(out.is_post_quantum());
    }
}

#[test]
fn mixed_768_and_1024_recipients_are_refused() {
    let bob = party();
    let carol = party_1024();
    let (bp, cp) = (bob.ka.public_key(), carol.ka.public_key());
    let bq = MlKemPublicKey::from(bob.pq.public_key());
    let cq = MlKemPublicKey::from(carol.pq.public_key());
    let recipients = [
        PqRecipient {
            kid: BOB,
            public: &bp,
            pq_kid: BOB_PQ,
            pq_public: &bq,
        },
        PqRecipient {
            kid: "did:example:carol#x",
            public: &cp,
            pq_kid: "did:example:carol#pq",
            pq_public: &cq,
        },
    ];
    let Err(err) = encrypt::anoncrypt_pq_for(b"mixed", &recipients) else {
        panic!("mixed ML-KEM sets encrypted")
    };
    assert!(matches!(err, DIDCommError::KeyAgreement(_)), "{err:?}");

    // One set through the run-time-typed key picks that set's alg.
    let jwe = encrypt::anoncrypt_pq_for(b"one", &recipients[1..]).unwrap();
    assert_eq!(header(&jwe).alg, ALG_ANONCRYPT_PQ_1024);
}

#[test]
fn a_1024_alg_never_opens_with_a_768_key_and_back() {
    let alice = party_1024();
    let bob = party_1024();
    let alice_pub = alice.ka.public_key();
    let jwe = bob_1024_authcrypt(&alice, &bob, b"x");
    let k768 = MlKem768PrivateKey::generate();
    let Err(err) = decrypt_bound_pq_for(
        &jwe,
        BOB,
        &bob.ka,
        &k768,
        Some(SenderKey::new(ALICE, &alice_pub)),
    ) else {
        panic!("1024 envelope opened with a 768 key")
    };
    assert!(matches!(err, DIDCommError::KeyAgreement(_)), "{err:?}");

    let b768 = party();
    let jwe768 = bob_pq_anoncrypt(&b768);
    assert!(decrypt_bound_pq_for(&jwe768, BOB, &b768.ka, &bob.pq, None).is_err());
}

#[test]
fn rewriting_the_1024_alg_to_768_is_refused() {
    let alice = party_1024();
    let bob = party_1024();
    let alice_pub = alice.ka.public_key();
    let jwe = bob_1024_authcrypt(&alice, &bob, b"x");
    let mut v: serde_json::Value = serde_json::from_str(&jwe).unwrap();
    let mut h: serde_json::Value = serde_json::from_slice(
        &Base64UrlUnpadded::decode_vec(v["protected"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    h["alg"] = ALG_AUTHCRYPT_PQ.into();
    v["protected"] = Base64UrlUnpadded::encode_string(h.to_string().as_bytes()).into();
    let downgraded = v.to_string();
    assert!(
        decrypt_bound_pq_for(
            &downgraded,
            BOB,
            &bob.ka,
            &bob.pq,
            Some(SenderKey::new(ALICE, &alice_pub)),
        )
        .is_err()
    );
}

#[test]
fn mlkem1024_tampered_ciphertext_or_wrong_key_is_refused() {
    let alice = party_1024();
    let bob = party_1024();
    let alice_pub = alice.ka.public_key();
    let sender = Some(SenderKey::new(ALICE, &alice_pub));
    let jwe = bob_1024_authcrypt(&alice, &bob, b"x");

    let flipped = tamper_recipient(&jwe, |h| {
        let mut ct = Base64UrlUnpadded::decode_vec(h["ek"].as_str().unwrap()).unwrap();
        ct[10] ^= 1;
        h["ek"] = Base64UrlUnpadded::encode_string(&ct).into();
    });
    assert!(decrypt_bound_pq_for(&flipped, BOB, &bob.ka, &bob.pq, sender).is_err());
    let mallory = MlKem1024PrivateKey::generate();
    assert!(decrypt_bound_pq_for(&jwe, BOB, &bob.ka, &mallory, sender).is_err());
    assert!(decrypt_bound(&jwe, BOB, &bob.ka, sender).is_err());
}

#[test]
fn mlkem1024_envelope_size_for_one_recipient() {
    // ~1 KiB plaintext, as in `examples/pq_sizes.rs`.
    let msg = vec![b'x'; 1024];
    let alice = party_1024();
    let bob = party_1024();
    let jwe1024 = bob_1024_authcrypt(&alice, &bob, &msg);

    let b768 = party();
    let (bp, bq) = (b768.ka.public_key(), b768.pq.public_key());
    let jwe768 = encrypt::authcrypt_pq_for(
        &msg,
        ALICE,
        &alice.ka,
        &[PqRecipient {
            kid: BOB,
            public: &bp,
            pq_kid: BOB_PQ_1024,
            pq_public: &bq,
        }],
    )
    .unwrap();
    // The ML-KEM ciphertext grows by 480 bytes (1088 -> 1568), 640 in base64url.
    let growth = jwe1024.len() - jwe768.len();
    assert!((640..=644).contains(&growth), "{growth}");
    println!(
        "ML-KEM-1024 authcrypt, 1 recipient: {} bytes",
        jwe1024.len()
    );
}
