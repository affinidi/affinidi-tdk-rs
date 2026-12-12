//! Opt-in hybrid post-quantum DIDComm through the SDK.
//!
//! Each party is a did:webvh served on loopback whose document lists an X25519
//! key and, when it opts in, an ML-KEM-768 and/or ML-KEM-1024 key in `keyAgreement` plus the
//! `didcomm/v2;env=pq-hybrid` accept profile on its DIDCommMessaging service.
//! `pack_encrypted` uses the hybrid envelope only when the documents opt in
//! (both for authcrypt, the recipient for anoncrypt) and standard DIDComm v2.1
//! otherwise; `unpack` reports which one it opened.
#![cfg(feature = "post-quantum")]

use std::sync::Arc;

use affinidi_did_resolver_cache_sdk::{
    DIDCacheClient, config::DIDCacheConfigBuilder, network_resolvers::HostPolicy,
};
use affinidi_messaging_didcomm::jwe::envelope::{
    ALG_ANONCRYPT_PQ, ALG_ANONCRYPT_PQ_1024, ALG_AUTHCRYPT_PQ, ALG_AUTHCRYPT_PQ_1024, Jwe,
    ProtectedHeader,
};
use affinidi_messaging_didcomm::jws::sign;
use affinidi_messaging_didcomm::message::Message;
use affinidi_messaging_sdk::ATM;
use affinidi_messaging_sdk::config::{ATMConfig, UnpackPolicy};
use affinidi_messaging_sdk::messages::wrapping::MessageWrappingType;
use affinidi_secrets_resolver::SecretsResolver;
use affinidi_secrets_resolver::secrets::Secret;
use affinidi_tdk_common::TDKSharedState;
use affinidi_tdk_common::config::TDKConfig;
use didwebvh_rs::{DIDWebVHState, Multibase, log_entry::LogEntryMethods, parameters::Parameters};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

/// Serves `body` as `did.jsonl` to every request on a loopback port.
async fn serve(listener: TcpListener, body: String) {
    while let Ok((mut stream, _)) = listener.accept().await {
        let body = body.clone();
        tokio::spawn(async move {
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/jsonl\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}

/// How far a party opts in to hybrid post-quantum DIDComm.
#[derive(Clone, Copy)]
enum OptIn {
    /// ML-KEM-768 key and the pq-hybrid accept profile.
    Full,
    /// ML-KEM-1024 key and the pq-hybrid accept profile.
    Full1024,
    /// ML-KEM-768 and ML-KEM-1024 keys and the pq-hybrid accept profile.
    FullBoth,
    /// ML-KEM-768 key but no accept profile: not opted in.
    KeyOnly,
    /// Neither: a classical DIDComm v2.1 party.
    None,
}

struct Party {
    did: String,
    atm: ATM,
    /// ML-DSA-65 signing key (`#key-sig`, in `authentication`).
    signing: Secret,
    /// ML-DSA-44 signing key (`#key-sig-44`, in `authentication`).
    signing_44: Secret,
    /// ML-DSA-87 signing key (`#key-sig-87`, a Multikey, and `#key-sig-87-jwk`,
    /// the same key as an RFC 9964 AKP `publicKeyJwk`; both in
    /// `authentication`).
    signing_87: Secret,
}

/// A did:webvh party on loopback, with its secrets loaded into its own ATM.
async fn party(opt_in: OptIn) -> Party {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut update_key = Secret::generate_ed25519(None, None);
    let update_pk = update_key.get_public_keymultibase().unwrap();
    update_key.id = format!("did:key:{update_pk}#{update_pk}");
    let mut x25519 = Secret::generate_x25519(None, None).unwrap();
    let mut mlkem = match opt_in {
        OptIn::Full | OptIn::KeyOnly => vec![(Secret::generate_ml_kem_768(None, None), "key-pq")],
        OptIn::Full1024 => vec![(Secret::generate_ml_kem_1024(None, None), "key-pq1024")],
        OptIn::FullBoth => vec![
            (Secret::generate_ml_kem_768(None, None), "key-pq"),
            (Secret::generate_ml_kem_1024(None, None), "key-pq1024"),
        ],
        OptIn::None => vec![],
    };
    let signing = Secret::generate_ml_dsa_65(None, None);
    let signing_44 = Secret::generate_ml_dsa_44(None, None);
    let signing_87 = Secret::generate_ml_dsa_87(None, None);
    let mut public_87_jwk = serde_json::to_value(signing_87.to_ml_dsa_jwk().unwrap()).unwrap();
    let public_87_jwk_object = public_87_jwk.as_object_mut().unwrap();
    public_87_jwk_object.remove("priv");
    public_87_jwk_object.remove("kid");

    let template = format!("did:webvh:{{SCID}}:localhost%3A{port}");
    let mut methods = vec![
        json!({
            "id": format!("{template}#key-1"),
            "type": "Multikey",
            "publicKeyMultibase": x25519.get_public_keymultibase().unwrap(),
            "controller": template
        }),
        json!({
            "id": format!("{template}#key-sig"),
            "type": "Multikey",
            "publicKeyMultibase": signing.get_public_keymultibase().unwrap(),
            "controller": template
        }),
        json!({
            "id": format!("{template}#key-sig-44"),
            "type": "Multikey",
            "publicKeyMultibase": signing_44.get_public_keymultibase().unwrap(),
            "controller": template
        }),
        json!({
            "id": format!("{template}#key-sig-87"),
            "type": "Multikey",
            "publicKeyMultibase": signing_87.get_public_keymultibase().unwrap(),
            "controller": template
        }),
        json!({
            "id": format!("{template}#key-sig-87-jwk"),
            "type": "JsonWebKey2020",
            "publicKeyJwk": public_87_jwk,
            "controller": template
        }),
    ];
    let mut key_agreement = vec![json!(format!("{template}#key-1"))];
    for (key, fragment) in &mlkem {
        methods.push(json!({
            "id": format!("{template}#{fragment}"),
            "type": "Multikey",
            "publicKeyMultibase": key.get_public_keymultibase().unwrap(),
            "controller": template
        }));
        key_agreement.push(json!(format!("{template}#{fragment}")));
    }
    let accept = match opt_in {
        OptIn::Full | OptIn::Full1024 | OptIn::FullBoth => {
            json!(["didcomm/v2;env=pq-hybrid", "didcomm/v2"])
        }
        _ => json!(["didcomm/v2"]),
    };
    let doc = json!({
        "id": template,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": methods,
        "keyAgreement": key_agreement,
        "authentication": [
            format!("{template}#key-sig"),
            format!("{template}#key-sig-44"),
            format!("{template}#key-sig-87"),
            format!("{template}#key-sig-87-jwk"),
        ],
        "service": [{
            "id": format!("{template}#didcomm"),
            "type": "DIDCommMessaging",
            "serviceEndpoint": { "uri": "https://example.com/didcomm", "accept": accept }
        }],
    });
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(update_pk)])),
        portable: Some(false),
        ..Default::default()
    };
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(None, &doc, &params, &update_key)
        .await
        .unwrap();
    let jsonl = state
        .log_entries()
        .iter()
        .map(|entry| serde_json::to_string(&entry.log_entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    tokio::spawn(serve(listener, jsonl));

    let did = state.log_entries()[0].log_entry.get_did_document().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    x25519.id = format!("{did}#key-1");
    for (key, fragment) in &mut mlkem {
        key.id = format!("{did}#{fragment}");
    }

    let resolver = DIDCacheClient::new(
        DIDCacheConfigBuilder::default()
            .with_host_policy(HostPolicy::AllowPrivate)
            .build(),
    )
    .await
    .unwrap();
    let tdk_config = TDKConfig::builder()
        .with_load_environment(false)
        .with_did_resolver(resolver)
        .build()
        .unwrap();
    let tdk = Arc::new(TDKSharedState::new(tdk_config).await.unwrap());
    tdk.secrets_resolver().insert(x25519).await;
    for (key, _) in mlkem {
        tdk.secrets_resolver().insert(key).await;
    }
    // Accept anonymous and signed-only envelopes too, so anoncrypt and
    // ML-DSA-65 signatures can be exercised.
    let mut policy = UnpackPolicy::default();
    policy.expected.extend([
        MessageWrappingType::AnoncryptPlaintext,
        MessageWrappingType::SignedPlaintext,
    ]);
    let config = ATMConfig::builder()
        .with_unpack_policy(policy)
        .build()
        .unwrap();
    let atm = ATM::new(config, tdk).await.unwrap();
    Party {
        did,
        atm,
        signing,
        signing_44,
        signing_87,
    }
}

fn alg(packed: &str) -> String {
    let jwe: Jwe = serde_json::from_str(packed).unwrap();
    ProtectedHeader::from_base64url(&jwe.protected).unwrap().alg
}

async fn send(from: &Party, to: &Party, authcrypt: bool) -> (String, bool, bool) {
    let mut message = Message::build("m-1", "example/v1", json!({"k": 1}));
    if authcrypt {
        message = message.from(from.did.clone());
    }
    let message = message.to(to.did.clone()).finalize();
    let (packed, _) = from
        .atm
        .pack_encrypted(
            &message,
            &to.did,
            authcrypt.then_some(from.did.as_str()),
            None,
        )
        .await
        .expect("packs");
    let (received, meta) = to.atm.unpack(&packed).await.expect("unpacks");
    assert_eq!(received.body, json!({"k": 1}));
    (alg(&packed), meta.authenticated, meta.post_quantum)
}

#[tokio::test]
async fn authcrypt_is_hybrid_when_both_documents_opt_in() {
    let (alice, bob) = (party(OptIn::Full).await, party(OptIn::Full).await);
    let (alg, authenticated, pq) = send(&alice, &bob, true).await;
    assert_eq!(alg, ALG_AUTHCRYPT_PQ);
    assert!(authenticated);
    assert!(pq);
}

#[tokio::test]
async fn anoncrypt_is_hybrid_when_the_recipient_opts_in() {
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::Full).await);
    let (alg, authenticated, pq) = send(&alice, &bob, false).await;
    assert_eq!(alg, ALG_ANONCRYPT_PQ);
    assert!(!authenticated);
    assert!(pq);
}

#[tokio::test]
async fn authcrypt_stays_classical_unless_the_sender_also_opts_in() {
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::Full).await);
    let (alg, authenticated, pq) = send(&alice, &bob, true).await;
    assert_eq!(alg, "ECDH-1PU+A256KW");
    assert!(authenticated);
    assert!(!pq);
}

#[tokio::test]
async fn ml_kem_1024_is_used_when_the_recipient_publishes_it() {
    let (alice, bob) = (party(OptIn::Full).await, party(OptIn::Full1024).await);
    assert_eq!(
        send(&alice, &bob, true).await,
        (ALG_AUTHCRYPT_PQ_1024.to_string(), true, true)
    );
    assert_eq!(
        send(&alice, &bob, false).await,
        (ALG_ANONCRYPT_PQ_1024.to_string(), false, true)
    );
    // Back to a 768-only recipient, from a 1024-only sender.
    assert_eq!(
        send(&bob, &alice, true).await,
        (ALG_AUTHCRYPT_PQ.to_string(), true, true)
    );
}

#[tokio::test]
async fn ml_kem_1024_is_preferred_over_768() {
    let (alice, bob) = (party(OptIn::Full).await, party(OptIn::FullBoth).await);
    assert_eq!(send(&alice, &bob, true).await.0, ALG_AUTHCRYPT_PQ_1024);
    assert_eq!(send(&alice, &bob, false).await.0, ALG_ANONCRYPT_PQ_1024);
}

#[tokio::test]
async fn a_classical_peer_stays_classical_against_a_1024_party() {
    let (alice, bob) = (party(OptIn::Full1024).await, party(OptIn::None).await);
    assert_eq!(
        send(&alice, &bob, true).await,
        ("ECDH-1PU+A256KW".to_string(), true, false)
    );
    assert_eq!(
        send(&bob, &alice, true).await,
        ("ECDH-1PU+A256KW".to_string(), true, false)
    );
}

#[tokio::test]
async fn an_ml_kem_key_without_the_accept_profile_is_not_an_opt_in() {
    let (alice, bob) = (party(OptIn::Full).await, party(OptIn::KeyOnly).await);
    let (alg, _, pq) = send(&alice, &bob, true).await;
    assert_eq!(alg, "ECDH-1PU+A256KW");
    assert!(!pq);
    let (alg, _, pq) = send(&alice, &bob, false).await;
    assert_eq!(alg, "ECDH-ES+A256KW");
    assert!(!pq);
}

#[tokio::test]
async fn an_ml_dsa_65_signed_message_verifies_against_the_signer_document() {
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::None).await);
    let kid = format!("{}#key-sig", alice.did);
    let message = Message::build("m-2", "example/v1", json!({"k": 2}))
        .from(alice.did.clone())
        .to(bob.did.clone())
        .finalize();
    let seed: [u8; 32] = alice.signing.get_private_bytes().try_into().unwrap();
    let jws = sign::sign_ml_dsa_65(&message.to_json().unwrap(), &kid, &seed).unwrap();

    let (received, meta) = bob.atm.unpack(&jws).await.expect("verifies");
    assert_eq!(received.body, json!({"k": 2}));
    assert!(meta.non_repudiation);
    assert_eq!(meta.signers, vec![kid.clone()]);

    // Signed by another ML-DSA-65 key under alice's kid: refused.
    let mallory = Secret::generate_ml_dsa_65(None, None);
    let seed: [u8; 32] = mallory.get_private_bytes().try_into().unwrap();
    let forged = sign::sign_ml_dsa_65(&message.to_json().unwrap(), &kid, &seed).unwrap();
    assert!(bob.atm.unpack(&forged).await.is_err());
}

fn seed_of(secret: &Secret) -> [u8; 32] {
    secret.get_private_bytes().try_into().unwrap()
}

/// ML-DSA-44 and ML-DSA-87 signers verify against the signer's document, the
/// ML-DSA-87 key both as a Multikey and as an AKP `publicKeyJwk`.
#[tokio::test]
async fn ml_dsa_44_and_87_signed_messages_verify_against_the_signer_document() {
    use affinidi_messaging_didcomm::jws::verify::MlDsaParameterSet;
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::None).await);
    let message = Message::build("m-3", "example/v1", json!({"k": 3}))
        .from(alice.did.clone())
        .to(bob.did.clone())
        .finalize();
    let payload = message.to_json().unwrap();
    for (fragment, set, secret) in [
        ("key-sig-44", MlDsaParameterSet::MlDsa44, &alice.signing_44),
        ("key-sig-87", MlDsaParameterSet::MlDsa87, &alice.signing_87),
        (
            "key-sig-87-jwk",
            MlDsaParameterSet::MlDsa87,
            &alice.signing_87,
        ),
    ] {
        let kid = format!("{}#{fragment}", alice.did);
        let jws = sign::sign_ml_dsa(&payload, &kid, set, &seed_of(secret)).unwrap();
        let (received, meta) = bob
            .atm
            .unpack(&jws)
            .await
            .unwrap_or_else(|e| panic!("{fragment}: {e}"));
        assert_eq!(received.body, json!({"k": 3}));
        assert!(meta.non_repudiation);
        assert_eq!(meta.signers, vec![kid.clone()]);
    }
}

/// The signer's resolved key fixes the parameter set: a JWS whose `alg`
/// names another set than the key under its `kid` is refused, even when the
/// signature is valid for the set the header names.
#[tokio::test]
async fn an_ml_dsa_signature_of_another_parameter_set_than_the_key_is_refused() {
    use affinidi_messaging_didcomm::jws::verify::MlDsaParameterSet;
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::None).await);
    let message = Message::build("m-4", "example/v1", json!({"k": 4}))
        .from(alice.did.clone())
        .to(bob.did.clone())
        .finalize();
    let payload = message.to_json().unwrap();
    // (kid's key, set and key the JWS is actually signed with)
    for (fragment, set, secret) in [
        ("key-sig", MlDsaParameterSet::MlDsa44, &alice.signing_44),
        ("key-sig", MlDsaParameterSet::MlDsa87, &alice.signing_87),
        ("key-sig-44", MlDsaParameterSet::MlDsa65, &alice.signing),
        ("key-sig-87", MlDsaParameterSet::MlDsa65, &alice.signing),
        (
            "key-sig-87-jwk",
            MlDsaParameterSet::MlDsa44,
            &alice.signing_44,
        ),
    ] {
        let kid = format!("{}#{fragment}", alice.did);
        let jws = sign::sign_ml_dsa(&payload, &kid, set, &seed_of(secret)).unwrap();
        let Err(err) = bob.atm.unpack(&jws).await else {
            panic!("{set} JWS accepted under {fragment}");
        };
        assert!(
            err.to_string().contains("the resolved key's parameter set"),
            "{set} JWS under {fragment} refused for the wrong reason: {err}"
        );
    }
}
