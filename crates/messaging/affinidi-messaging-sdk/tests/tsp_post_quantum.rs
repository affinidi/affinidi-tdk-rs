//! Hybrid post-quantum TSP through the SDK.
//!
//! Each party is a did:webvh served on loopback whose document lists an
//! Ed25519 key under `authentication`, an X25519 key under `keyAgreement` and a
//! `TSPTransport` service, and, as it opts in, an ML-DSA-65 key under
//! `authentication`, an `MLKEM768-X25519` key under `keyAgreement` (named as the
//! service's `encryptionKey`) and a declared `cryptoPosture`.
//!
//! `TspOps::pack` seals to the key the recipient's document says to seal to,
//! signs with ML-DSA-65 for a `hybrid` or `pq` recipient, and refuses rather
//! than sending classically whenever either side's posture is `pq`; the
//! receiver opens whatever is sealed to a key it holds, hybrid first.
#![cfg(all(feature = "tsp", feature = "post-quantum"))]

use std::sync::Arc;

use affinidi_did_resolver_cache_sdk::{
    DIDCacheClient, config::DIDCacheConfigBuilder, network_resolvers::HostPolicy,
};
use affinidi_messaging_sdk::ATM;
use affinidi_messaging_sdk::config::ATMConfig;
use affinidi_messaging_sdk::errors::ATMError;
use affinidi_messaging_sdk::profiles::ATMProfile;
use affinidi_secrets_resolver::SecretsResolver;
use affinidi_secrets_resolver::secrets::Secret;
use affinidi_tdk_common::TDKSharedState;
use affinidi_tdk_common::config::TDKConfig;
use affinidi_tsp::message::direct::{self, DecryptionKey, SignatureScheme};
use didwebvh_rs::{DIDWebVHState, Multibase, log_entry::LogEntryMethods, parameters::Parameters};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

/// A mediator the profiles name; resolved locally and never contacted.
const MEDIATOR: &str = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";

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

/// What a party's document publishes beyond Ed25519 and X25519.
#[derive(Clone, Copy, Default)]
struct Spec {
    /// An ML-DSA-65 key under `authentication`.
    ml_dsa: bool,
    /// An `MLKEM768-X25519` key under `keyAgreement`, named by the
    /// `TSPTransport` service.
    hybrid: bool,
    /// A declared `cryptoPosture`.
    posture: Option<&'static str>,
}

const CLASSICAL: Spec = Spec {
    ml_dsa: false,
    hybrid: false,
    posture: None,
};
/// Publishes the hybrid key, declares nothing.
const HYBRID_KEY_ONLY: Spec = Spec {
    ml_dsa: false,
    hybrid: true,
    posture: None,
};
const HYBRID: Spec = Spec {
    ml_dsa: true,
    hybrid: true,
    posture: Some("hybrid"),
};
const PQ: Spec = Spec {
    ml_dsa: true,
    hybrid: true,
    posture: Some("pq"),
};

struct Party {
    did: String,
    atm: ATM,
    profile: Arc<ATMProfile>,
    x25519: Secret,
    hybrid: Option<Secret>,
    ml_dsa: Option<Secret>,
}

impl Party {
    fn hybrid_seed(&self) -> [u8; 32] {
        self.hybrid
            .as_ref()
            .expect("publishes a hybrid key")
            .get_private_bytes()
            .try_into()
            .unwrap()
    }

    fn x25519_private(&self) -> [u8; 32] {
        self.x25519.get_private_bytes().try_into().unwrap()
    }
}

async fn party(spec: Spec) -> Party {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut update_key = Secret::generate_ed25519(None, None);
    let update_pk = update_key.get_public_keymultibase().unwrap();
    update_key.id = format!("did:key:{update_pk}#{update_pk}");

    let mut ed25519 = Secret::generate_ed25519(None, None);
    let mut x25519 = Secret::generate_x25519(None, None).unwrap();
    let mut ml_dsa = spec.ml_dsa.then(|| Secret::generate_ml_dsa_65(None, None));
    let mut hybrid = spec
        .hybrid
        .then(|| Secret::generate_mlkem768_x25519(None, None));

    let template = format!("did:webvh:{{SCID}}:localhost%3A{port}");
    let method = |fragment: &str, secret: &Secret| {
        json!({
            "id": format!("{template}#{fragment}"),
            "type": "Multikey",
            "publicKeyMultibase": secret.get_public_keymultibase().unwrap(),
            "controller": template
        })
    };
    let mut methods = vec![method("key-ed", &ed25519), method("key-x", &x25519)];
    let mut authentication = vec![json!(format!("{template}#key-ed"))];
    let mut key_agreement = vec![json!(format!("{template}#key-x"))];
    if let Some(key) = &ml_dsa {
        methods.push(method("key-sig", key));
        authentication.push(json!(format!("{template}#key-sig")));
    }
    let mut service = json!({
        "id": format!("{template}#tsp"),
        "type": "TSPTransport",
        "serviceEndpoint": "https://example.com/tsp",
    });
    if let Some(key) = &hybrid {
        methods.push(method("key-hybrid", key));
        key_agreement.push(json!(format!("{template}#key-hybrid")));
        service["encryptionKey"] = json!("#key-hybrid");
    }
    let mut doc = json!({
        "id": template,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": methods,
        "authentication": authentication,
        "keyAgreement": key_agreement,
        "service": [service],
    });
    if let Some(posture) = spec.posture {
        doc["cryptoPosture"] = json!(posture);
        doc["keyRoles"] = json!({});
    }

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
    ed25519.id = format!("{did}#key-ed");
    x25519.id = format!("{did}#key-x");
    if let Some(key) = &mut ml_dsa {
        key.id = format!("{did}#key-sig");
    }
    if let Some(key) = &mut hybrid {
        key.id = format!("{did}#key-hybrid");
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
    tdk.secrets_resolver().insert(ed25519).await;
    tdk.secrets_resolver().insert(x25519.clone()).await;
    for key in ml_dsa.iter().chain(hybrid.iter()) {
        tdk.secrets_resolver().insert(key.clone()).await;
    }
    // Opening a message is what is under test here, not the §7.2.2
    // relationship gate.
    let config = ATMConfig::builder()
        .with_tsp_relationship_gating(false)
        .build()
        .unwrap();
    let atm = ATM::new(config, tdk).await.unwrap();
    let profile = Arc::new(
        ATMProfile::new(&atm, None, did.clone(), Some(MEDIATOR.to_string()))
            .await
            .unwrap(),
    );
    Party {
        did,
        atm,
        profile,
        x25519,
        hybrid,
        ml_dsa,
    }
}

/// Pack `from` → `to`, open it as `to`, and report the scheme that signed it
/// and whether the hybrid KEM sealed it.
async fn round_trip(from: &Party, to: &Party) -> (SignatureScheme, bool) {
    let wire = from
        .atm
        .tsp()
        .pack(&from.profile, &to.did, b"hello")
        .await
        .expect("packs");
    let (payload, sender) = to
        .atm
        .tsp()
        .unpack_bytes(&to.profile, &wire)
        .await
        .expect("unpacks");
    assert_eq!(payload, b"hello");
    assert_eq!(sender, from.did);

    // Which of the recipient's keys opens it says which KEM sealed it.
    let scheme = direct::signature_scheme(&wire).unwrap();
    let ml_dsa_public;
    let ed25519_public;
    let verifying = match scheme {
        SignatureScheme::MlDsa65 => {
            ml_dsa_public = <Box<[u8; 1952]>>::try_from(
                from.ml_dsa
                    .as_ref()
                    .unwrap()
                    .get_public_bytes()
                    .to_vec()
                    .into_boxed_slice(),
            )
            .unwrap();
            direct::VerifyingKey::MlDsa65(&ml_dsa_public)
        }
        _ => {
            ed25519_public = ed25519_of(from).await;
            direct::VerifyingKey::Ed25519(&ed25519_public)
        }
    };
    let hybrid = to.hybrid.as_ref().map(|_| to.hybrid_seed());
    let x25519 = to.x25519_private();
    let mut keys = Vec::new();
    if let Some(seed) = &hybrid {
        keys.push(DecryptionKey::MlKem768X25519(seed));
    }
    keys.push(DecryptionKey::X25519(&x25519));
    let (_, opened) = direct::unpack_trying(&wire, &keys, verifying, false).unwrap();
    (scheme, opened.is_post_quantum())
}

/// `party`'s Ed25519 public key, from its resolved document.
async fn ed25519_of(party: &Party) -> [u8; 32] {
    affinidi_tsp::DidVidResolver::new(party.atm.get_tdk().did_resolver().clone())
        .vid_keys(&party.did)
        .await
        .unwrap()
        .ed25519
        .unwrap()
}

#[tokio::test]
async fn classical_to_classical_is_unchanged() {
    let alice = party(CLASSICAL).await;
    let bob = party(CLASSICAL).await;
    assert_eq!(
        round_trip(&alice, &bob).await,
        (SignatureScheme::Ed25519, false)
    );
}

/// Sealing to the hybrid needs nothing from the sender: a classical sender
/// seals to a recipient's published `MLKEM768-X25519` key, and signs Ed25519.
#[tokio::test]
async fn a_classical_sender_seals_to_a_published_hybrid_key() {
    let alice = party(CLASSICAL).await;
    let bob = party(HYBRID_KEY_ONLY).await;
    assert_eq!(
        round_trip(&alice, &bob).await,
        (SignatureScheme::Ed25519, true)
    );
}

#[tokio::test]
async fn hybrid_to_hybrid_is_ml_dsa_and_the_hybrid_kem() {
    let alice = party(HYBRID).await;
    let bob = party(HYBRID).await;
    assert_eq!(
        round_trip(&alice, &bob).await,
        (SignatureScheme::MlDsa65, true)
    );
}

#[tokio::test]
async fn pq_to_pq_round_trips() {
    let alice = party(PQ).await;
    let bob = party(PQ).await;
    assert_eq!(
        round_trip(&alice, &bob).await,
        (SignatureScheme::MlDsa65, true)
    );
}

/// A hybrid recipient still opens a classical sender's message.
#[tokio::test]
async fn a_hybrid_recipient_opens_classical_messages_from_a_classical_sender() {
    let alice = party(CLASSICAL).await;
    let bob = party(HYBRID).await;
    // Bob names his hybrid key, so even Alice seals to it.
    assert_eq!(
        round_trip(&alice, &bob).await,
        (SignatureScheme::Ed25519, true)
    );
}

fn refused(result: Result<Vec<u8>, ATMError>) -> String {
    match result {
        Err(ATMError::MsgSendError(message)) => message,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A `pq` recipient refuses an Ed25519 signature, so a sender with no
/// ML-DSA-65 key is refused rather than sending one.
#[tokio::test]
async fn a_pq_recipient_is_not_sent_an_ed25519_signature() {
    let alice = party(HYBRID_KEY_ONLY).await;
    let bob = party(PQ).await;
    let message = refused(alice.atm.tsp().pack(&alice.profile, &bob.did, b"x").await);
    assert!(message.contains("ML-DSA-65"), "{message}");
}

/// A `pq` sender never seals to X25519, even for a classical recipient.
#[tokio::test]
async fn a_pq_sender_does_not_seal_to_x25519() {
    let alice = party(PQ).await;
    let bob = party(CLASSICAL).await;
    let message = refused(alice.atm.tsp().pack(&alice.profile, &bob.did, b"x").await);
    assert!(message.contains("MLKEM768-X25519"), "{message}");
}

/// A `pq` receiver refuses a message sealed to its X25519 key and signed
/// Ed25519 — what a sender that ignored its posture would build.
#[tokio::test]
async fn a_pq_receiver_refuses_a_classical_message() {
    let alice = party(CLASSICAL).await;
    let bob = party(PQ).await;
    let alice_sk: [u8; 32] = alice
        .atm
        .get_tdk()
        .secrets_resolver()
        .get_secret(&format!("{}#key-ed", alice.did))
        .await
        .unwrap()
        .get_private_bytes()
        .try_into()
        .unwrap();
    let bob_x25519: [u8; 32] = bob.x25519.get_public_bytes().try_into().unwrap();
    let wire = direct::pack(
        b"x",
        affinidi_tsp::MessageType::Direct,
        &alice.did,
        &bob.did,
        &alice_sk,
        &bob_x25519,
    )
    .unwrap()
    .bytes;
    let err = bob
        .atm
        .tsp()
        .unpack_bytes(&bob.profile, &wire)
        .await
        .expect_err("refused");
    assert!(err.to_string().contains("post-quantum"), "{err}");
}

/// A padding message can only be sealed to X25519, so it is refused for a
/// recipient that publishes a hybrid key to seal to, not sent classically.
#[tokio::test]
async fn a_classical_only_message_is_refused_rather_than_downgraded() {
    let alice = party(CLASSICAL).await;
    let bob = party(HYBRID_KEY_ONLY).await;
    let err = alice
        .atm
        .tsp()
        .send_padding(&alice.profile, &bob.did, &affinidi_tsp::Padding::None)
        .await
        .expect_err("refused");
    assert!(
        matches!(&err, ATMError::MsgSendError(m) if m.contains("refusing rather than sending it classically")),
        "{err:?}"
    );
}
