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
    ALG_ANONCRYPT_PQ, ALG_ANONCRYPT_PQ_1024, ALG_AUTHCRYPT_PQ, ALG_AUTHCRYPT_PQ_1024,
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
    /// HPKE-10-KE key and the pq-hpke accept profile.
    Hpke,
    /// HPKE-10-KE key and both the pq-hpke and pq-hybrid profiles, with an ML-KEM-768 key.
    HpkeAndHybrid,
    /// HPKE-10-KE key but no accept profile: not opted in.
    HpkeKeyOnly,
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
        OptIn::Full | OptIn::KeyOnly | OptIn::HpkeAndHybrid => {
            vec![(Secret::generate_ml_kem_768(None, None), "key-pq")]
        }
        OptIn::Full1024 => vec![(Secret::generate_ml_kem_1024(None, None), "key-pq1024")],
        OptIn::FullBoth => vec![
            (Secret::generate_ml_kem_768(None, None), "key-pq"),
            (Secret::generate_ml_kem_1024(None, None), "key-pq1024"),
        ],
        OptIn::None | OptIn::Hpke | OptIn::HpkeKeyOnly => vec![],
    };
    let hpke = matches!(
        opt_in,
        OptIn::Hpke | OptIn::HpkeAndHybrid | OptIn::HpkeKeyOnly
    )
    .then(|| Secret::generate_hpke_10_ke(None, None));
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
    if let Some(key) = &hpke {
        let public =
            affinidi_crypto::hpke_10_ke::public_jwk(&key.to_hpke_10_ke_key().unwrap().public_key());
        methods.push(json!({
            "id": format!("{template}#key-hpke"),
            "type": "JsonWebKey2020",
            "publicKeyJwk": public,
            "controller": template
        }));
        key_agreement.push(json!(format!("{template}#key-hpke")));
    }
    let accept = match opt_in {
        OptIn::Full | OptIn::Full1024 | OptIn::FullBoth => {
            json!(["didcomm/v2;env=pq-hybrid", "didcomm/v2"])
        }
        OptIn::Hpke => json!(["didcomm/v2;env=pq-hpke", "didcomm/v2"]),
        OptIn::HpkeAndHybrid => {
            json!([
                "didcomm/v2;env=pq-hybrid",
                "didcomm/v2;env=pq-hpke",
                "didcomm/v2"
            ])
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
    if let Some(mut key) = hpke {
        key.id = format!("{did}#key-hpke");
        tdk.secrets_resolver().insert(key).await;
    }
    // Accept anonymous and signed-only envelopes too, so anoncrypt and
    // ML-DSA-65 signatures can be exercised.
    let mut policy = UnpackPolicy::default();
    policy.expected.extend([
        MessageWrappingType::AnoncryptPlaintext,
        MessageWrappingType::AnoncryptSignPlaintext,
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
    affinidi_messaging_didcomm::jwe::decrypt::jwe_alg(packed).unwrap()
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

const ALG_HPKE: &str = "HPKE-10-KE";

#[tokio::test]
async fn anoncrypt_is_hpke_10_ke_when_the_recipient_advertises_it() {
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::Hpke).await);
    let (alg, authenticated, pq) = send(&alice, &bob, false).await;
    assert_eq!(alg, ALG_HPKE);
    assert!(!authenticated);
    assert!(pq);
}

#[tokio::test]
async fn hpke_10_ke_is_preferred_over_the_hybrid_envelope() {
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::HpkeAndHybrid).await);
    assert_eq!(send(&alice, &bob, false).await.0, ALG_HPKE);
}

#[tokio::test]
async fn authcrypt_never_uses_hpke_10_ke() {
    let (alice, bob) = (party(OptIn::Hpke).await, party(OptIn::Hpke).await);
    let (alg, authenticated, pq) = send(&alice, &bob, true).await;
    assert_eq!(alg, "ECDH-1PU+A256KW");
    assert!(authenticated);
    assert!(!pq);
}

#[tokio::test]
async fn an_hpke_key_without_the_accept_profile_keeps_the_old_envelope() {
    let (alice, bob) = (party(OptIn::Hpke).await, party(OptIn::HpkeKeyOnly).await);
    let (alg, _, pq) = send(&alice, &bob, false).await;
    assert_eq!(alg, "ECDH-ES+A256KW");
    assert!(!pq);
    // A hybrid-only recipient still gets the hybrid envelope.
    let carol = party(OptIn::Full).await;
    assert_eq!(send(&alice, &carol, false).await.0, ALG_ANONCRYPT_PQ);
}

#[tokio::test]
async fn a_signed_hpke_10_ke_message_verifies_the_inner_signature() {
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::Hpke).await);
    let kid = format!("{}#key-sig-87", alice.did);
    let mut signing = alice.signing_87.clone();
    signing.id = kid.clone();
    alice.atm.get_tdk().secrets_resolver().insert(signing).await;
    let message = Message::build("m-1", "example/v1", json!({"k": 1}))
        .from(alice.did.clone())
        .to(bob.did.clone())
        .finalize();
    let (packed, _) = alice
        .atm
        .pack_encrypted(&message, &bob.did, None, Some(&kid))
        .await
        .expect("packs");
    assert_eq!(alg(&packed), ALG_HPKE);
    let (_, meta) = bob.atm.unpack(&packed).await.expect("unpacks");
    // Anonymous at the JWE layer; the sender is known only from the signature.
    assert!(!meta.authenticated);
    assert!(meta.non_repudiation);
    assert!(meta.post_quantum);
}

async fn hpke_envelope(bob: &Party) -> String {
    let alice = party(OptIn::None).await;
    let message = Message::build("m-1", "example/v1", json!({"k": 1}))
        .to(bob.did.clone())
        .finalize();
    let (packed, _) = alice
        .atm
        .pack_encrypted(&message, &bob.did, None, None)
        .await
        .expect("packs");
    assert_eq!(alg(&packed), ALG_HPKE);
    packed
}

#[tokio::test]
async fn a_tampered_hpke_10_ke_envelope_is_refused() {
    let bob = party(OptIn::Hpke).await;
    let packed = hpke_envelope(&bob).await;
    for field in ["ciphertext", "tag"] {
        let mut value: serde_json::Value = serde_json::from_str(&packed).unwrap();
        let text = value[field].as_str().unwrap().to_string();
        let flipped = if text.starts_with('A') { 'B' } else { 'A' };
        value[field] = json!(format!("{flipped}{}", &text[1..]));
        assert!(bob.atm.unpack(&value.to_string()).await.is_err(), "{field}");
    }
    let mut value: serde_json::Value = serde_json::from_str(&packed).unwrap();
    let ek = value["recipients"][0]["header"]["ek"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = if ek.starts_with('A') { 'B' } else { 'A' };
    value["recipients"][0]["header"]["ek"] = json!(format!("{flipped}{}", &ek[1..]));
    assert!(bob.atm.unpack(&value.to_string()).await.is_err());
}

#[tokio::test]
async fn an_hpke_10_ke_envelope_for_another_key_is_refused() {
    let (bob, carol) = (party(OptIn::Hpke).await, party(OptIn::Hpke).await);
    let packed = hpke_envelope(&bob).await;
    // Carol holds no secret for Bob's kid.
    assert!(carol.atm.unpack(&packed).await.is_err());
    // Carol holds a secret under Bob's kid, but it is another key.
    let value: serde_json::Value = serde_json::from_str(&packed).unwrap();
    let kid = value["recipients"][0]["header"]["kid"]
        .as_str()
        .unwrap()
        .to_string();
    let mut wrong = Secret::generate_hpke_10_ke(None, None);
    wrong.id = kid;
    carol.atm.get_tdk().secrets_resolver().insert(wrong).await;
    assert!(carol.atm.unpack(&packed).await.is_err());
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
    let alice = party(OptIn::None).await;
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
        // A receiver of its own: one receiver fetches the signer's document
        // again once a minute at most, and until then only keeps the message.
        let bob = party(OptIn::None).await;
        let message = Message::build("m-4", "example/v1", json!({"k": 4}))
            .from(alice.did.clone())
            .to(bob.did.clone())
            .finalize();
        let payload = message.to_json().unwrap();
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

/// `pack_encrypted` with `sign_by` signs with the sender's ML-DSA-87 key
/// before encrypting; the recipient verifies it against the sender's document.
async fn send_signed_ml_dsa_87(from: &Party, to: &Party) -> (String, bool) {
    let kid = format!("{}#key-sig-87", from.did);
    let mut signing = from.signing_87.clone();
    signing.id = kid.clone();
    from.atm.get_tdk().secrets_resolver().insert(signing).await;

    let message = Message::build("m-5", "example/v1", json!({"k": 5}))
        .from(from.did.clone())
        .to(to.did.clone())
        .finalize();
    let (packed, pack_meta) = from
        .atm
        .pack_encrypted(&message, &to.did, Some(&from.did), Some(&from.did))
        .await
        .expect("packs");
    // The only signing secret held is the ML-DSA-87 key.
    assert_eq!(pack_meta.sign_by_kid.as_deref(), Some(kid.as_str()));

    let (received, meta) = to.atm.unpack(&packed).await.expect("unpacks");
    assert_eq!(received.body, json!({"k": 5}));
    assert_eq!(meta.wrapping, MessageWrappingType::AuthcryptSignPlaintext);
    assert!(meta.authenticated);
    assert!(meta.non_repudiation);
    assert_eq!(meta.signers, vec![kid.clone()]);
    assert_eq!(meta.sign_from, Some(kid));
    (alg(&packed), meta.post_quantum)
}

#[tokio::test]
async fn ml_dsa_87_sign_then_classical_authcrypt_round_trips() {
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::None).await);
    let (alg, pq) = send_signed_ml_dsa_87(&alice, &bob).await;
    assert_eq!(alg, "ECDH-1PU+A256KW");
    assert!(!pq);
}

#[tokio::test]
async fn ml_dsa_87_sign_then_hybrid_authcrypt_round_trips() {
    let (alice, bob) = (party(OptIn::Full).await, party(OptIn::Full).await);
    let (alg, pq) = send_signed_ml_dsa_87(&alice, &bob).await;
    assert_eq!(alg, ALG_AUTHCRYPT_PQ);
    assert!(pq);
}

/// The JWS inside the envelope carries `alg: ML-DSA-87`.
#[tokio::test]
async fn ml_dsa_87_signed_jws_names_its_alg() {
    use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
    use affinidi_messaging_didcomm::jwe::decrypt::decrypt_bound;
    let (alice, bob) = (party(OptIn::None).await, party(OptIn::None).await);
    let kid = format!("{}#key-sig-87", alice.did);
    let mut signing = alice.signing_87.clone();
    signing.id = kid.clone();
    alice.atm.get_tdk().secrets_resolver().insert(signing).await;
    let message = Message::build("m-6", "example/v1", json!({"k": 6}))
        .from(alice.did.clone())
        .to(bob.did.clone())
        .finalize();
    // Anoncrypt, so the recipient key alone opens it.
    let (packed, _) = alice
        .atm
        .pack_encrypted(&message, &bob.did, None, Some(&kid))
        .await
        .expect("packs");
    let bob_kid = format!("{}#key-1", bob.did);
    let bob_x25519 = bob
        .atm
        .get_tdk()
        .secrets_resolver()
        .get_secret(&bob_kid)
        .await
        .unwrap();
    let private =
        PrivateKeyAgreement::from_raw_bytes(Curve::X25519, bob_x25519.get_private_bytes()).unwrap();
    let jws = decrypt_bound(&packed, &bob_kid, &private, None)
        .unwrap()
        .plaintext;
    let jws: serde_json::Value = serde_json::from_slice(&jws).unwrap();
    let protected = jws["signatures"][0]["protected"].as_str().unwrap();
    let header: serde_json::Value = serde_json::from_slice(
        &base64::Engine::decode(&base64::prelude::BASE64_URL_SAFE_NO_PAD, protected).unwrap(),
    )
    .unwrap();
    assert_eq!(header["alg"], sign::ALG_ML_DSA_87);
    assert_eq!(header["kid"], kid);
}
