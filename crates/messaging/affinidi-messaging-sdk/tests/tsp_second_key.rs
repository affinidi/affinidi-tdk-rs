//! A TSP sender whose DID document lists two signing keys, as it does while it
//! replaces one, is read whichever of the two signed.
#![cfg(feature = "tsp")]

use std::sync::Arc;

use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose};
use affinidi_messaging_sdk::{ATM, config::ATMConfig, profiles::ATMProfile};
use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};
use affinidi_tsp::message::{MessageType, direct};

/// A did:peer:2 that lists `signing` in this order, and then `key_agreement`.
fn peer(signing: &[&Secret], key_agreement: &Secret) -> String {
    let key = |purpose, secret: &Secret| {
        PeerCreateKey::from_multibase(purpose, secret.get_public_keymultibase().unwrap())
    };
    let mut keys: Vec<_> = signing
        .iter()
        .map(|secret| key(PeerKeyPurpose::Verification, secret))
        .collect();
    keys.push(key(PeerKeyPurpose::Encryption, key_agreement));
    DID::generate_peer(&keys, None).unwrap().0.to_string()
}

fn bytes(key: &[u8]) -> [u8; 32] {
    key.try_into().unwrap()
}

#[tokio::test]
async fn a_message_signed_with_the_second_listed_key_is_read() {
    let ed25519 = || Secret::generate_ed25519(None, None);
    let x25519 = || Secret::generate_x25519(None, None).unwrap();

    let (old, new, unlisted) = (ed25519(), ed25519(), ed25519());
    let sender = peer(&[&old, &new], &x25519());

    let (mut authentication, mut key_agreement) = (ed25519(), x25519());
    let encryption_key = bytes(key_agreement.get_public_bytes());
    let recipient = peer(&[&authentication], &key_agreement);
    authentication.id = format!("{recipient}#key-1");
    key_agreement.id = format!("{recipient}#key-2");

    let tdk_config = TDKConfig::builder()
        .with_load_environment(false)
        .build()
        .unwrap();
    let tdk = Arc::new(TDKSharedState::new(tdk_config).await.unwrap());
    tdk.secrets_resolver().insert(authentication).await;
    tdk.secrets_resolver().insert(key_agreement).await;
    let config = ATMConfig::builder()
        .with_tsp_relationship_gating(false)
        .build()
        .unwrap();
    let atm = ATM::new(config, tdk).await.unwrap();
    // A profile needs a mediator that resolves; nothing is sent to it.
    let mediator = peer(&[&ed25519()], &x25519());
    let profile = ATMProfile::new(&atm, None, recipient.clone(), Some(mediator))
        .await
        .unwrap();
    let profile = atm.profile_add(&profile, false).await.unwrap();

    let signed_by = |key: &Secret| {
        direct::pack(
            b"hello",
            MessageType::Direct,
            &sender,
            &recipient,
            &bytes(key.get_private_bytes()),
            &encryption_key,
        )
        .unwrap()
        .bytes
    };
    for key in [&old, &new] {
        let (payload, from) = atm
            .tsp()
            .unpack_bytes(&profile, &signed_by(key))
            .await
            .unwrap();
        assert_eq!((payload.as_slice(), &from), (b"hello".as_slice(), &sender));
    }
    atm.tsp()
        .unpack_bytes(&profile, &signed_by(&unlisted))
        .await
        .expect_err("a key the document does not list is refused");
}
