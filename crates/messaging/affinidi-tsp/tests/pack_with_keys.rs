//! `pack_with_keys` across every signing scheme and KEM, opened by
//! `unpack_trying` with the verifying key `signature_scheme` points at.

use affinidi_tsp::PrivateVid;
use affinidi_tsp::message::MessageType;
use affinidi_tsp::message::direct::{
    DecryptionKey, EncryptionKey, OpenedWith, SignatureScheme, SigningKey, VerifyingKey,
    pack_with_keys, signature_scheme, unpack_trying,
};

const ALICE: &str = "did:web:alice.example";
const BOB: &str = "did:web:bob.example";

#[test]
fn ed25519_over_x25519_opens_and_names_its_scheme() {
    let alice = PrivateVid::generate(ALICE);
    let bob = PrivateVid::generate(BOB);
    let packed = pack_with_keys(
        b"hello",
        MessageType::Direct,
        ALICE,
        BOB,
        SigningKey::Ed25519(&alice.signing_key),
        EncryptionKey::X25519(&bob.encryption_key),
    )
    .unwrap();
    assert_eq!(
        signature_scheme(&packed.bytes).unwrap(),
        SignatureScheme::Ed25519
    );
    let (msg, opened) = unpack_trying(
        &packed.bytes,
        &[DecryptionKey::X25519(&bob.decryption_key)],
        VerifyingKey::Ed25519(&alice.verifying_key),
        false,
    )
    .unwrap();
    assert_eq!(msg.payload, b"hello");
    assert_eq!(opened, OpenedWith::X25519 { index: 0 });
}

#[test]
fn a_malformed_frame_has_no_signature_scheme() {
    assert!(signature_scheme(b"not a tsp message at all, not even close").is_err());
}

#[cfg(feature = "pq")]
mod pq {
    use super::*;
    use affinidi_tsp::crypto::{hpke_pq, ml_dsa};
    use affinidi_tsp::error::TspError;

    const ALICE_SEED: [u8; 32] = [11; 32];
    const BOB_KEM_SEED: [u8; 32] = [22; 32];

    fn bob_hybrid_pk() -> Box<[u8; hpke_pq::PK_LEN]> {
        hpke_pq::public_key_from_private(&BOB_KEM_SEED).unwrap()
    }

    #[test]
    fn ml_dsa_from_a_seed_over_the_hybrid_opens_under_pq() {
        let pk = bob_hybrid_pk();
        let packed = pack_with_keys(
            b"pq",
            MessageType::Direct,
            ALICE,
            BOB,
            SigningKey::MlDsa65Seed(&ALICE_SEED),
            EncryptionKey::MlKem768X25519(&pk),
        )
        .unwrap();
        assert_eq!(
            signature_scheme(&packed.bytes).unwrap(),
            SignatureScheme::MlDsa65
        );
        let vk = ml_dsa::public_key_from_seed(&ALICE_SEED);
        let (msg, opened) = unpack_trying(
            &packed.bytes,
            &[DecryptionKey::MlKem768X25519(&BOB_KEM_SEED)],
            VerifyingKey::MlDsa65(&vk),
            true,
        )
        .unwrap();
        assert_eq!(msg.payload, b"pq");
        assert!(opened.is_post_quantum());
    }

    #[test]
    fn ml_dsa_over_x25519_opens_but_not_under_pq() {
        let bob = PrivateVid::generate(BOB);
        let packed = pack_with_keys(
            b"mixed",
            MessageType::Direct,
            ALICE,
            BOB,
            SigningKey::MlDsa65Seed(&ALICE_SEED),
            EncryptionKey::X25519(&bob.encryption_key),
        )
        .unwrap();
        let vk = ml_dsa::public_key_from_seed(&ALICE_SEED);
        let (msg, _) = unpack_trying(
            &packed.bytes,
            &[DecryptionKey::X25519(&bob.decryption_key)],
            VerifyingKey::MlDsa65(&vk),
            false,
        )
        .unwrap();
        assert_eq!(msg.payload, b"mixed");
        let err = unpack_trying(
            &packed.bytes,
            &[DecryptionKey::X25519(&bob.decryption_key)],
            VerifyingKey::MlDsa65(&vk),
            true,
        )
        .unwrap_err();
        assert!(matches!(err, TspError::PqRequired(_)), "{err}");
    }

    #[test]
    fn ed25519_over_the_hybrid_opens_but_not_under_pq() {
        let alice = PrivateVid::generate(ALICE);
        let pk = bob_hybrid_pk();
        let packed = pack_with_keys(
            b"mixed",
            MessageType::Direct,
            ALICE,
            BOB,
            SigningKey::Ed25519(&alice.signing_key),
            EncryptionKey::MlKem768X25519(&pk),
        )
        .unwrap();
        let (msg, opened) = unpack_trying(
            &packed.bytes,
            &[DecryptionKey::MlKem768X25519(&BOB_KEM_SEED)],
            VerifyingKey::Ed25519(&alice.verifying_key),
            false,
        )
        .unwrap();
        assert_eq!(msg.payload, b"mixed");
        assert!(opened.is_post_quantum());
        assert!(matches!(
            unpack_trying(
                &packed.bytes,
                &[DecryptionKey::MlKem768X25519(&BOB_KEM_SEED)],
                VerifyingKey::Ed25519(&alice.verifying_key),
                true,
            ),
            Err(TspError::PqRequired(_))
        ));
    }

    /// A message signed with the seed verifies against the expanded key's
    /// signature scheme too: the two forms are one key.
    #[test]
    fn the_seed_and_expanded_forms_are_one_key() {
        let data = b"same key";
        let sig = ml_dsa::sign_with_seed(data, &ALICE_SEED).unwrap();
        let vk = ml_dsa::public_key_from_seed(&ALICE_SEED);
        ml_dsa::verify(data, &sig, &vk).unwrap();
        let other = ml_dsa::public_key_from_seed(&[12; 32]);
        assert!(ml_dsa::verify(data, &sig, &other).is_err());
    }
}
