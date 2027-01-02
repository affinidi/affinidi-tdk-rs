//! TSP through a key rotation: a receiver opens what is sealed to any X25519
//! or `MLKEM768-X25519` key its DID document lists, or that its caller names
//! with `ATM::profile_set_tsp_decryption_kids`, and still signs and seals
//! outbound with the keys its document lists first.
//!
//! A rotation leaves the receiver holding more than one key at a time:
//!
//! - the retiring key stays first in the document while senders already seal
//!   to the new key listed after it (the overlap);
//! - a key the document has dropped is still held, to decrypt only, until its
//!   hold ends;
//! - a key is held before the update that publishes it (staged).
//!
//! And the other side of a rotation: a receiver holding the sender's document
//! from before it reads what the sender's new keys made, over TSP and DIDComm.
//!
//! Each party is a did:webvh served on loopback, so a rotation can publish a
//! second log entry.
#![cfg(all(feature = "tsp", feature = "post-quantum"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use affinidi_did_resolver_cache_sdk::{
    DIDCacheClient, config::DIDCacheConfigBuilder, network_resolvers::HostPolicy,
};
use affinidi_messaging_sdk::ATM;
use affinidi_messaging_sdk::config::{ATMConfig, UnpackPolicy};
use affinidi_messaging_sdk::errors::ATMError;
use affinidi_messaging_sdk::messages::wrapping::MessageWrappingType;
use affinidi_messaging_sdk::profiles::ATMProfile;
use affinidi_secrets_resolver::SecretsResolver;
use affinidi_secrets_resolver::secrets::Secret;
use affinidi_tdk_common::TDKSharedState;
use affinidi_tdk_common::config::TDKConfig;
use affinidi_tsp::MessageType;
use affinidi_tsp::message::direct::{self, DecryptionKey, EncryptionKey, SigningKey};
use didwebvh_rs::{DIDWebVHState, Multibase, log_entry::LogEntryMethods, parameters::Parameters};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

/// A mediator the profiles name; resolved locally and never contacted.
const MEDIATOR: &str = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";

/// Serves the current `body` as `did.jsonl` to every request on a loopback
/// port, so a test can publish a new log entry by replacing it.
async fn serve(listener: TcpListener, body: Arc<Mutex<String>>, fetches: Arc<AtomicUsize>) {
    while let Ok((mut stream, _)) = listener.accept().await {
        fetches.fetch_add(1, Ordering::SeqCst);
        let body = body.lock().unwrap().clone();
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

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Ed25519,
    X25519,
    Hybrid,
}

fn generate(kind: Kind) -> Secret {
    match kind {
        Kind::Ed25519 => Secret::generate_ed25519(None, None),
        Kind::X25519 => Secret::generate_x25519(None, None).unwrap(),
        Kind::Hybrid => Secret::generate_mlkem768_x25519(None, None),
    }
}

/// A party's keys: those its document lists, in order, and those it holds
/// without listing them (in the secrets resolver, but not named for receive
/// until a test names them).
struct Layout {
    listed: &'static [(&'static str, Kind)],
    held_only: &'static [(&'static str, Kind)],
    /// The key its `TSPTransport` service names for senders to seal to.
    encryption_key: Option<&'static str>,
}

struct Party {
    did: String,
    atm: ATM,
    profile: Arc<ATMProfile>,
    /// Every key generated for the party, listed or not, by fragment.
    keys: Vec<(&'static str, Kind, Secret)>,
    state: DIDWebVHState,
    update_key: Secret,
    body: Arc<Mutex<String>>,
    /// Requests its DID's host has served.
    fetches: Arc<AtomicUsize>,
}

/// The DID document `id` publishes for `listed`.
fn document(
    id: &str,
    listed: &[(&str, Kind, &Secret)],
    encryption_key: Option<&str>,
) -> serde_json::Value {
    let mut methods = Vec::new();
    let mut authentication = Vec::new();
    let mut key_agreement = Vec::new();
    for (fragment, kind, secret) in listed {
        methods.push(json!({
            "id": format!("{id}#{fragment}"),
            "type": "Multikey",
            "publicKeyMultibase": secret.get_public_keymultibase().unwrap(),
            "controller": id
        }));
        let reference = json!(format!("{id}#{fragment}"));
        match kind {
            Kind::Ed25519 => authentication.push(reference),
            Kind::X25519 | Kind::Hybrid => key_agreement.push(reference),
        }
    }
    let mut service = json!({
        "id": format!("{id}#tsp"),
        "type": "TSPTransport",
        "serviceEndpoint": "https://example.com/tsp",
    });
    if let Some(fragment) = encryption_key {
        service["encryptionKey"] = json!(format!("#{fragment}"));
    }
    json!({
        "id": id,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": methods,
        "authentication": authentication,
        "keyAgreement": key_agreement,
        "service": [service],
    })
}

fn jsonl(state: &DIDWebVHState) -> String {
    state
        .log_entries()
        .iter()
        .map(|entry| serde_json::to_string(&entry.log_entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

async fn party(layout: Layout) -> Party {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut update_key = Secret::generate_ed25519(None, None);
    let update_pk = update_key.get_public_keymultibase().unwrap();
    update_key.id = format!("did:key:{update_pk}#{update_pk}");

    let mut keys: Vec<(&'static str, Kind, Secret)> = layout
        .listed
        .iter()
        .chain(layout.held_only)
        .map(|(fragment, kind)| (*fragment, *kind, generate(*kind)))
        .collect();
    let template = format!("did:webvh:{{SCID}}:localhost%3A{port}");
    let listed: Vec<_> = keys[..layout.listed.len()]
        .iter()
        .map(|(fragment, kind, secret)| (*fragment, *kind, secret))
        .collect();
    let doc = document(&template, &listed, layout.encryption_key);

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
    let body = Arc::new(Mutex::new(jsonl(&state)));
    let fetches = Arc::new(AtomicUsize::new(0));
    tokio::spawn(serve(listener, body.clone(), fetches.clone()));

    let did = state.log_entries()[0].log_entry.get_did_document().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    for (fragment, _, secret) in &mut keys {
        secret.id = format!("{did}#{fragment}");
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
    for (_, _, secret) in &keys {
        tdk.secrets_resolver().insert(secret.clone()).await;
    }
    // Opening a message is what is under test here, not the §7.2.2
    // relationship gate.
    let config = ATMConfig::builder()
        .with_tsp_relationship_gating(false)
        .with_unpack_policy(UnpackPolicy {
            expected: vec![
                MessageWrappingType::AuthcryptPlaintext,
                MessageWrappingType::SignedPlaintext,
            ],
            ..Default::default()
        })
        .build()
        .unwrap();
    let atm = ATM::new(config, tdk).await.unwrap();
    // Registered: naming decryption keys needs a registered profile.
    let profile = atm
        .profile_add(
            &ATMProfile::new(&atm, None, did.clone(), Some(MEDIATOR.to_string()))
                .await
                .unwrap(),
            false,
        )
        .await
        .unwrap();
    Party {
        did,
        atm,
        profile,
        keys,
        state,
        update_key,
        body,
        fetches,
    }
}

impl Party {
    fn key(&self, fragment: &str) -> &Secret {
        &self
            .keys
            .iter()
            .find(|(f, _, _)| *f == fragment)
            .unwrap_or_else(|| panic!("no key {fragment}"))
            .2
    }

    fn private(&self, fragment: &str) -> [u8; 32] {
        self.key(fragment).get_private_bytes().try_into().unwrap()
    }

    fn public_32(&self, fragment: &str) -> [u8; 32] {
        self.key(fragment).get_public_bytes().try_into().unwrap()
    }

    fn public_hybrid(&self, fragment: &str) -> Box<[u8; 1216]> {
        self.key(fragment)
            .get_public_bytes()
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .unwrap()
    }

    /// Name `fragments` as this party's extra TSP decryption keys.
    async fn name(&self, fragments: &[&str]) {
        self.atm
            .profile_set_tsp_decryption_kids(
                &self.profile,
                fragments
                    .iter()
                    .map(|fragment| format!("{}#{fragment}", self.did))
                    .collect(),
            )
            .await
            .expect("names keys of its own DID");
    }

    /// Open `wire` as this party, through the SDK's receive path.
    async fn open(&self, wire: &[u8]) -> Result<(Vec<u8>, String), ATMError> {
        self.atm.tsp().unpack_bytes(&self.profile, wire).await
    }

    /// Publish a second log entry listing `listed` (fragments of keys this
    /// party already holds) and naming `encryption_key`.
    async fn publish(&mut self, listed: &[&str], encryption_key: Option<&str>) {
        let keys: Vec<_> = listed
            .iter()
            .map(|fragment| {
                let (f, kind, secret) = self.keys.iter().find(|(f, _, _)| f == fragment).unwrap();
                (*f, *kind, secret)
            })
            .collect();
        let doc = document(&self.did, &keys, encryption_key);
        self.state
            .create_log_entry(None, &doc, &Parameters::default(), &self.update_key)
            .await
            .unwrap();
        *self.body.lock().unwrap() = jsonl(&self.state);
    }
}

/// `party`'s Ed25519 private key, `key-ed`.
fn ed25519_private(party: &Party) -> [u8; 32] {
    party.private("key-ed")
}

const SENDER: Layout = Layout {
    listed: &[("key-ed", Kind::Ed25519), ("key-x", Kind::X25519)],
    held_only: &[],
    encryption_key: None,
};

/// Overlap: the retiring hybrid key is still listed first while the
/// `TSPTransport` service names the new one, listed second, for senders to
/// seal to. The SDK seals to the new key, and the receiver opens it.
#[tokio::test]
async fn a_second_listed_hybrid_key_opens() {
    let alice = party(SENDER).await;
    let bob = party(Layout {
        listed: &[
            ("key-ed", Kind::Ed25519),
            ("key-x", Kind::X25519),
            ("key-hybrid-old", Kind::Hybrid),
            ("key-hybrid-new", Kind::Hybrid),
        ],
        held_only: &[],
        encryption_key: Some("key-hybrid-new"),
    })
    .await;

    let wire = alice
        .atm
        .tsp()
        .pack(&alice.profile, &bob.did, b"overlap")
        .await
        .expect("packs");

    // Sealed to the second listed hybrid key, which the first does not open.
    let alice_ed: [u8; 32] = alice.key("key-ed").get_public_bytes().try_into().unwrap();
    let old = bob.private("key-hybrid-old");
    let new = bob.private("key-hybrid-new");
    assert!(
        direct::unpack_trying(
            &wire,
            &[DecryptionKey::MlKem768X25519(&old)],
            direct::VerifyingKey::Ed25519(&alice_ed),
            false,
        )
        .is_err()
    );
    let (_, opened) = direct::unpack_trying(
        &wire,
        &[DecryptionKey::MlKem768X25519(&new)],
        direct::VerifyingKey::Ed25519(&alice_ed),
        false,
    )
    .expect("sealed to the new key");
    assert!(opened.is_post_quantum());

    let (payload, sender) = bob.open(&wire).await.expect("opens with the second key");
    assert_eq!(payload, b"overlap");
    assert_eq!(sender, alice.did);
}

/// A retiring key the document no longer lists is still held, to decrypt
/// only, until its hold ends: a message a sender sealed to it from the
/// document it saw before the change opens once the key is named. Held but
/// not named, it is not tried; taken off the list, or its secret removed, the
/// hold is over and the same message no longer opens.
#[tokio::test]
async fn a_named_retiring_key_absent_from_the_document_opens() {
    let alice = party(SENDER).await;
    let bob = party(Layout {
        listed: &[
            ("key-ed", Kind::Ed25519),
            ("key-x", Kind::X25519),
            ("key-hybrid-new", Kind::Hybrid),
        ],
        held_only: &[("key-hybrid-retiring", Kind::Hybrid)],
        encryption_key: Some("key-hybrid-new"),
    })
    .await;

    let retiring = bob.public_hybrid("key-hybrid-retiring");
    let wire = direct::pack_with_keys(
        b"sealed before the change",
        MessageType::Direct,
        &alice.did,
        &bob.did,
        SigningKey::Ed25519(&ed25519_private(&alice)),
        EncryptionKey::MlKem768X25519(&retiring),
    )
    .unwrap()
    .bytes;

    bob.open(&wire)
        .await
        .expect_err("a key held but neither listed nor named is not tried");

    bob.name(&["key-hybrid-retiring"]).await;
    let (payload, _) = bob.open(&wire).await.expect("opens with the named key");
    assert_eq!(payload, b"sealed before the change");

    // The hold ends: taken off the list.
    bob.name(&[]).await;
    bob.open(&wire)
        .await
        .expect_err("a key taken off the list is no longer tried");

    // Or named still, but its secret removed.
    bob.name(&["key-hybrid-retiring"]).await;
    bob.atm
        .get_tdk()
        .secrets_resolver()
        .remove_secret(&format!("{}#key-hybrid-retiring", bob.did))
        .await;
    bob.open(&wire)
        .await
        .expect_err("a named key whose secret is gone is skipped");
}

/// A key staged ahead of the update that publishes it: once named, the first
/// message a sender seals to it opens. A named id with no secret, or naming a
/// signing key, is skipped without failing the receive.
#[tokio::test]
async fn a_named_staged_key_opens_before_it_is_published() {
    let alice = party(SENDER).await;
    let bob = party(Layout {
        listed: &[("key-ed", Kind::Ed25519), ("key-x", Kind::X25519)],
        held_only: &[("key-x-staged", Kind::X25519)],
        encryption_key: None,
    })
    .await;
    bob.name(&["key-missing", "key-ed", "key-x-staged"]).await;

    let wire = direct::pack(
        b"to the staged key",
        MessageType::Direct,
        &alice.did,
        &bob.did,
        &ed25519_private(&alice),
        &bob.public_32("key-x-staged"),
    )
    .unwrap()
    .bytes;
    let (payload, _) = bob.open(&wire).await.expect("opens with the staged key");
    assert_eq!(payload, b"to the staged key");

    // The listed key still opens what is sealed to it.
    let wire = direct::pack(
        b"to the listed key",
        MessageType::Direct,
        &alice.did,
        &bob.did,
        &ed25519_private(&alice),
        &bob.public_32("key-x"),
    )
    .unwrap()
    .bytes;
    bob.open(&wire).await.expect("opens with the listed key");
}

/// Classical overlap: two X25519 keys listed, the retiring one first, the
/// service naming the new one. The SDK seals to the new key and the receiver
/// opens it.
#[tokio::test]
async fn an_x25519_key_during_an_overlap_opens() {
    let alice = party(SENDER).await;
    let bob = party(Layout {
        listed: &[
            ("key-ed", Kind::Ed25519),
            ("key-x-old", Kind::X25519),
            ("key-x-new", Kind::X25519),
        ],
        held_only: &[],
        encryption_key: Some("key-x-new"),
    })
    .await;

    let wire = alice
        .atm
        .tsp()
        .pack(&alice.profile, &bob.did, b"classical overlap")
        .await
        .expect("packs");
    let alice_ed: [u8; 32] = alice.key("key-ed").get_public_bytes().try_into().unwrap();
    assert!(direct::unpack(&wire, &bob.private("key-x-old"), &alice_ed).is_err());
    direct::unpack(&wire, &bob.private("key-x-new"), &alice_ed).expect("sealed to the new key");

    let (payload, _) = bob.open(&wire).await.expect("opens with the second key");
    assert_eq!(payload, b"classical overlap");
}

/// Outbound is chosen exactly as before: the first Ed25519 key the document
/// lists signs, and the message is sealed to the key the recipient's document
/// names, however many other keys the sender holds, listed or not.
#[tokio::test]
async fn outbound_key_choice_is_unchanged() {
    let alice = party(Layout {
        listed: &[
            ("key-ed", Kind::Ed25519),
            ("key-ed-second", Kind::Ed25519),
            ("key-x", Kind::X25519),
            ("key-x-second", Kind::X25519),
        ],
        held_only: &[
            ("key-ed-staged", Kind::Ed25519),
            ("key-x-staged", Kind::X25519),
            ("key-hybrid-staged", Kind::Hybrid),
        ],
        encryption_key: None,
    })
    .await;
    let bob = party(SENDER).await;

    let wire = alice
        .atm
        .tsp()
        .pack(&alice.profile, &bob.did, b"outbound")
        .await
        .expect("packs");
    assert_eq!(
        direct::signature_scheme(&wire).unwrap(),
        direct::SignatureScheme::Ed25519
    );
    let bob_x = bob.private("key-x");
    let first: [u8; 32] = alice.key("key-ed").get_public_bytes().try_into().unwrap();
    for other in ["key-ed-second", "key-ed-staged"] {
        let key: [u8; 32] = alice.key(other).get_public_bytes().try_into().unwrap();
        assert!(
            direct::unpack(&wire, &bob_x, &key).is_err(),
            "signed by {other}"
        );
    }
    direct::unpack(&wire, &bob_x, &first).expect("signed by the first listed Ed25519 key");
    let (payload, _) = bob.open(&wire).await.expect("bob opens it");
    assert_eq!(payload, b"outbound");
}

/// A rotation that replaces the signing key: the new secret is inserted, the
/// new entry published, and the profile's cached own document still names
/// the old key until `profile_keys_changed` drops it. After that the new key
/// signs, without a restart.
#[tokio::test]
async fn a_rotation_is_picked_up_after_profile_keys_changed() {
    let mut alice = party(Layout {
        listed: &[("key-ed", Kind::Ed25519), ("key-x", Kind::X25519)],
        held_only: &[("key-ed-next", Kind::Ed25519)],
        encryption_key: None,
    })
    .await;
    let bob = party(SENDER).await;
    let bob_x = bob.private("key-x");
    let old: [u8; 32] = alice.key("key-ed").get_public_bytes().try_into().unwrap();
    let next: [u8; 32] = alice
        .key("key-ed-next")
        .get_public_bytes()
        .try_into()
        .unwrap();

    // Caches Alice's own document.
    let wire = alice
        .atm
        .tsp()
        .pack(&alice.profile, &bob.did, b"before")
        .await
        .unwrap();
    direct::unpack(&wire, &bob_x, &old).expect("signed by the listed key");

    alice.publish(&["key-ed-next", "key-x"], None).await;

    let wire = alice
        .atm
        .tsp()
        .pack(&alice.profile, &bob.did, b"stale")
        .await
        .unwrap();
    direct::unpack(&wire, &bob_x, &old).expect("the cached document still names the old key");

    alice.atm.profile_keys_changed(&alice.profile).await;
    let wire = alice
        .atm
        .tsp()
        .pack(&alice.profile, &bob.did, b"after")
        .await
        .unwrap();
    direct::unpack(&wire, &bob_x, &next).expect("signed by the newly published key");
    assert!(direct::unpack(&wire, &bob_x, &old).is_err());

    let doc: Value = alice
        .atm
        .get_tdk()
        .did_resolver()
        .resolve(&alice.did)
        .await
        .map(|r| serde_json::to_value(r.doc).unwrap())
        .unwrap();
    assert!(doc.to_string().contains("key-ed-next"));
}

/// Seal `payload` from `from` to `to`'s X25519 key `fragment`.
fn sealed_to_x25519(from: &Party, to: &Party, fragment: &str, payload: &[u8]) -> Vec<u8> {
    direct::pack(
        payload,
        MessageType::Direct,
        &from.did,
        &to.did,
        &ed25519_private(from),
        &to.public_32(fragment),
    )
    .unwrap()
    .bytes
}

/// Only keys of the profile's own DID may be named, matched exactly on the
/// DID: a resolver shared by several identities must never let one open
/// messages with another's key. A refused list changes nothing.
#[tokio::test]
async fn only_keys_of_the_profiles_own_did_may_be_named() {
    let alice = party(SENDER).await;
    let bob = party(SENDER).await;

    for kid in [
        format!("{}#key-x", alice.did),
        format!("{}x#key-x", bob.did),
        format!("{}#", bob.did),
        bob.did.clone(),
    ] {
        match bob
            .atm
            .profile_set_tsp_decryption_kids(
                &bob.profile,
                vec![format!("{}#key-x", bob.did), kid.clone()],
            )
            .await
        {
            Err(ATMError::ConfigError(message)) => {
                assert!(message.contains(&kid), "{message}")
            }
            other => panic!("{kid} accepted: {other:?}"),
        }
    }

    // Even with Alice's key in Bob's resolver, Bob cannot be made to open
    // what is sealed to it.
    bob.atm
        .get_tdk()
        .secrets_resolver()
        .insert(alice.key("key-x").clone())
        .await;
    let to_alice = direct::pack(
        b"for alice",
        MessageType::Direct,
        &bob.did,
        &bob.did,
        &ed25519_private(&bob),
        &alice.public_32("key-x"),
    )
    .unwrap()
    .bytes;
    bob.open(&to_alice)
        .await
        .expect_err("another identity's key is never tried");
}

/// Naming keys needs a profile with that DID registered with the ATM.
#[tokio::test]
async fn naming_keys_needs_a_registered_profile() {
    let bob = party(SENDER).await;
    let kid = format!("{}#key-x", bob.did);
    bob.atm.profile_remove(&bob.did).await.unwrap();
    assert!(matches!(
        bob.atm
            .profile_set_tsp_decryption_kids(&bob.profile, vec![kid])
            .await,
        Err(ATMError::ConfigError(_))
    ));
}

/// A resolver that answers "not held" for a listed or a named key (what a
/// gated resolver answers for a key it refuses) has that key skipped; the
/// receive goes on with the keys it does release.
#[tokio::test]
async fn a_key_the_resolver_does_not_release_is_skipped() {
    let alice = party(SENDER).await;
    let bob = party(Layout {
        listed: &[
            ("key-ed", Kind::Ed25519),
            ("key-x-refused", Kind::X25519),
            ("key-x", Kind::X25519),
        ],
        held_only: &[("key-x-named-refused", Kind::X25519)],
        encryption_key: Some("key-x"),
    })
    .await;
    bob.name(&["key-x-named-refused"]).await;
    let resolver = bob.atm.get_tdk().secrets_resolver();
    for fragment in ["key-x-refused", "key-x-named-refused"] {
        resolver
            .remove_secret(&format!("{}#{fragment}", bob.did))
            .await;
    }

    let wire = sealed_to_x25519(&alice, &bob, "key-x", b"released key");
    let (payload, _) = bob.open(&wire).await.expect("opens with the released key");
    assert_eq!(payload, b"released key");
    let wire = sealed_to_x25519(&alice, &bob, "key-x-named-refused", b"refused key");
    bob.open(&wire)
        .await
        .expect_err("a refused key is not used");
}

/// A secrets resolver that cannot answer at all fails the receive with
/// `SecretsError`: an unanswered lookup is never read as "no key held".
#[tokio::test]
async fn a_dead_secrets_resolver_fails_the_receive() {
    let alice = party(SENDER).await;
    let bob = party(SENDER).await;
    let wire = sealed_to_x25519(&alice, &bob, "key-x", b"x");
    bob.atm.get_tdk().secrets_resolver().stop().await;
    match bob.open(&wire).await {
        Err(ATMError::SecretsError(message)) => {
            assert!(
                message.contains("couldn't fetch TSP decryption key"),
                "{message}"
            )
        }
        other => panic!("expected a SecretsError, got {other:?}"),
    }
}

// ─── the sender rotated ──────────────────────────────────────────────────

/// A sender that rotates `key-ed` and `key-x` to `key-ed2` and `key-x2`.
const ROTATING: Layout = Layout {
    listed: &[("key-ed", Kind::Ed25519), ("key-x", Kind::X25519)],
    held_only: &[("key-ed2", Kind::Ed25519), ("key-x2", Kind::X25519)],
    encryption_key: None,
};

const PLAIN: Layout = Layout {
    listed: &[("key-ed", Kind::Ed25519), ("key-x", Kind::X25519)],
    held_only: &[],
    encryption_key: None,
};

fn didcomm(from: &Party, to: &Party) -> affinidi_messaging_didcomm::Message {
    affinidi_messaging_didcomm::Message::build(
        uuid::Uuid::new_v4().to_string(),
        "https://example.com/test/1.0/ping".to_string(),
        json!({}),
    )
    .from(from.did.clone())
    .to(to.did.clone())
    .finalize()
}

/// An authcrypt message from `from`'s X25519 `key`, naming `skid`.
fn authcrypt(from: &Party, key: &str, skid: &str, to: &Party) -> String {
    use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
    let private = PrivateKeyAgreement::from_raw_bytes(Curve::X25519, &from.private(key)).unwrap();
    let public = PublicKeyAgreement::from_raw_bytes(Curve::X25519, &to.public_32("key-x")).unwrap();
    affinidi_messaging_didcomm::jwe::encrypt::authcrypt(
        serde_json::to_string(&didcomm(from, to))
            .unwrap()
            .as_bytes(),
        &format!("{}#{skid}", from.did),
        &private,
        &[(format!("{}#key-x", to.did).as_str(), &public)],
    )
    .unwrap()
}

fn signed(from: &Party, key: &str, to: &Party) -> String {
    affinidi_messaging_didcomm::message::pack::pack_signed(
        &didcomm(from, to),
        &format!("{}#{key}", from.did),
        &from.private(key),
    )
    .unwrap()
}

/// A TSP message signed with `from`'s Ed25519 `key`.
fn tsp(from: &Party, key: &str, to: &Party) -> Vec<u8> {
    direct::pack(
        b"after the rotation",
        MessageType::Direct,
        &from.did,
        &to.did,
        &from.private(key),
        &to.public_32("key-x"),
    )
    .unwrap()
    .bytes
}

fn fetched(party: &Party) -> usize {
    party.fetches.load(Ordering::SeqCst)
}

/// The receiver cached the sender's document before the sender rotated. The
/// first message made with a new key has the document fetched once more and is
/// read, over each protocol.
#[tokio::test]
async fn a_message_from_a_rotated_senders_new_key_is_read() {
    for protocol in ["authcrypt", "signed", "tsp"] {
        let mut sender = party(ROTATING).await;
        let receiver = party(PLAIN).await;
        let read = |ed: &'static str, x: &'static str, sender: &Party| {
            let (jwe, jws, wire) = (
                authcrypt(sender, x, x, &receiver),
                signed(sender, ed, &receiver),
                tsp(sender, ed, &receiver),
            );
            let receiver = &receiver;
            async move {
                match protocol {
                    "authcrypt" => receiver.atm.unpack(&jwe).await.map(|_| ()),
                    "signed" => receiver.atm.unpack(&jws).await.map(|_| ()),
                    _ => receiver.open(&wire).await.map(|_| ()),
                }
            }
        };
        read("key-ed", "key-x", &sender).await.expect("before");
        let before = fetched(&sender);

        sender.publish(&["key-ed2", "key-x2"], None).await;
        read("key-ed2", "key-x2", &sender)
            .await
            .unwrap_or_else(|e| panic!("{protocol}: {e}"));
        assert_eq!(fetched(&sender), before + 1, "{protocol}: fetched once");
        read("key-ed2", "key-x2", &sender)
            .await
            .expect("cached now");
        assert_eq!(fetched(&sender), before + 1, "{protocol}: and not again");
    }
}

/// While a key is replaced, the sender's document lists the old one first and
/// the new one after it, and the sender signs with the new one. Once the old
/// one is retired, it no longer counts.
#[tokio::test]
async fn a_message_signed_with_the_second_listed_key_is_read() {
    let mut sender = party(ROTATING).await;
    let receiver = party(PLAIN).await;
    receiver
        .open(&tsp(&sender, "key-ed", &receiver))
        .await
        .expect("before");

    sender.publish(&["key-ed", "key-ed2", "key-x"], None).await;
    let before = fetched(&sender);
    for key in ["key-ed2", "key-ed2", "key-ed"] {
        receiver
            .open(&tsp(&sender, key, &receiver))
            .await
            .unwrap_or_else(|e| panic!("{key}: {e}"));
    }
    assert_eq!(fetched(&sender), before + 1, "fetched once");

    sender.publish(&["key-ed2", "key-x"], None).await;
    receiver
        .atm
        .get_tdk()
        .did_resolver()
        .refresh(&sender.did)
        .await
        .unwrap();
    receiver
        .open(&tsp(&sender, "key-ed", &receiver))
        .await
        .expect_err("retired");
    receiver
        .open(&tsp(&sender, "key-ed2", &receiver))
        .await
        .expect("the key that is left");
}

/// As above, where the new key took the old one's id.
#[tokio::test]
async fn a_key_replaced_under_its_id_is_read_after_a_fresh_fetch() {
    let mut sender = party(ROTATING).await;
    let receiver = party(PLAIN).await;
    let jwe = authcrypt(&sender, "key-x", "key-x", &receiver);
    receiver.atm.unpack(&jwe).await.expect("before");

    // Swap the two keys' material, so `#key-x` now names the new key.
    let new = sender.key("key-x2").clone();
    for (fragment, _, secret) in &mut sender.keys {
        if *fragment == "key-x" {
            let id = secret.id.clone();
            *secret = new.clone();
            secret.id = id;
        }
    }
    sender.publish(&["key-ed", "key-x"], None).await;
    let jwe = authcrypt(&sender, "key-x", "key-x", &receiver);
    receiver.atm.unpack(&jwe).await.expect("after");
}

/// Noise naming a real sender costs one fetch, and is refused for good on its
/// result. More of it is kept, without a fetch, since the sender may have
/// rotated in the meantime.
#[tokio::test]
async fn noise_naming_a_sender_causes_one_fetch() {
    let sender = party(ROTATING).await;
    let receiver = party(PLAIN).await;
    receiver
        .atm
        .unpack(&authcrypt(&sender, "key-x", "key-x", &receiver))
        .await
        .expect("a genuine message");
    let before = fetched(&sender);

    let noise = authcrypt(&sender, "key-x2", "key-x2", &receiver);
    let err = receiver.atm.unpack(&noise).await.expect_err("unlisted");
    assert!(matches!(err, ATMError::DidcommError(..)), "{err:?}");
    assert_eq!(fetched(&sender), before + 1);
    let err = receiver.atm.unpack(&noise).await.expect_err("unlisted");
    assert!(err.is_transient_unpack_failure(), "{err:?}");

    for n in 0..20 {
        let err = match n % 3 {
            0 => receiver
                .atm
                .unpack(&authcrypt(&sender, "key-x2", "key-9", &receiver))
                .await
                .map(|_| ()),
            1 => receiver
                .atm
                .unpack(&signed(&sender, "key-ed2", &receiver))
                .await
                .map(|_| ()),
            _ => receiver
                .open(&tsp(&sender, "key-ed2", &receiver))
                .await
                .map(|_| ()),
        }
        .expect_err("noise");
        assert!(matches!(err, ATMError::KeyNotAvailable(_)), "{n}: {err:?}");
        assert!(err.is_transient_unpack_failure());
    }
    assert_eq!(fetched(&sender), before + 1, "no further fetch");
}

/// The first message a peer ever gets from a sender has its document fetched
/// for it, so a failure stands without another fetch.
#[tokio::test]
async fn a_document_just_fetched_is_not_fetched_again() {
    let sender = party(ROTATING).await;
    let receiver = party(PLAIN).await;
    let err = receiver
        .open(&tsp(&sender, "key-ed2", &receiver))
        .await
        .expect_err("signed by an unlisted key");
    assert!(matches!(err, ATMError::MsgReceiveError(_)), "{err:?}");
    assert_eq!(fetched(&sender), 1);
}

// ─── our own key is not loaded yet ───────────────────────────────────────

/// The receiver published a new key that this process has not loaded. What is
/// sealed to it is kept, and read once the key is there; its document is
/// fetched once to tell, and shows that a made-up key is nobody's.
#[tokio::test]
async fn a_message_to_our_new_key_waits_for_the_key() {
    let sender = party(PLAIN).await;
    let mut receiver = party(ROTATING).await;
    receiver
        .atm
        .unpack(&authcrypt(&sender, "key-x", "key-x", &receiver))
        .await
        .expect("before");
    let secrets = receiver.atm.get_tdk().secrets_resolver().clone();
    let new = receiver.key("key-x2").clone();
    secrets.remove_secret(&new.id).await;
    receiver.publish(&["key-ed", "key-x", "key-x2"], None).await;
    let before = fetched(&receiver);

    let to_new = {
        use affinidi_crypto::jose::key_agreement::{
            Curve, PrivateKeyAgreement, PublicKeyAgreement,
        };
        let private =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, &sender.private("key-x")).unwrap();
        let public =
            PublicKeyAgreement::from_raw_bytes(Curve::X25519, new.get_public_bytes()).unwrap();
        move |kid: &str, sender: &Party, receiver: &Party| {
            affinidi_messaging_didcomm::jwe::encrypt::authcrypt(
                serde_json::to_string(&didcomm(sender, receiver))
                    .unwrap()
                    .as_bytes(),
                &format!("{}#key-x", sender.did),
                &private,
                &[(format!("{}#{kid}", receiver.did).as_str(), &public)],
            )
            .unwrap()
        }
    };
    let jwe = to_new("key-x2", &sender, &receiver);
    let err = receiver.atm.unpack(&jwe).await.expect_err("not loaded");
    assert!(matches!(err, ATMError::KeyNotAvailable(_)), "{err:?}");
    assert_eq!(fetched(&receiver), before + 1);

    // Made-up ids cause no further fetch, and are kept until one is due.
    for n in 0..5 {
        let noise = to_new(&format!("made-up-{n}"), &sender, &receiver);
        let err = receiver.atm.unpack(&noise).await.expect_err("no such key");
        assert!(matches!(err, ATMError::KeyNotAvailable(_)), "{err:?}");
    }
    assert_eq!(fetched(&receiver), before + 1);

    let wire = sealed_to_x25519(&sender, &receiver, "key-x2", b"over TSP");
    let err = receiver.open(&wire).await.expect_err("not loaded");
    assert!(matches!(err, ATMError::KeyNotAvailable(_)), "{err:?}");

    secrets.insert(new).await;
    receiver.atm.unpack(&jwe).await.expect("loaded");
    let (payload, _) = receiver.open(&wire).await.expect("loaded");
    assert_eq!(payload, b"over TSP");
}

/// A peer that sends any number of messages for keys of ours that do not exist,
/// before we rotate or while a sender does, costs nobody a message: what is
/// sealed to our new key, and what a rotated sender signs, stays queued.
#[tokio::test]
async fn made_up_keys_cost_no_other_message() {
    let mut sender = party(ROTATING).await;
    let mut receiver = party(ROTATING).await;
    receiver
        .atm
        .unpack(&authcrypt(&sender, "key-x", "key-x", &receiver))
        .await
        .expect("before");
    let renamed = |kid: &str, sender: &Party, receiver: &Party| {
        let jwe = authcrypt(sender, "key-x", "key-x", receiver);
        let mut jwe: Value = serde_json::from_str(&jwe).unwrap();
        jwe["recipients"][0]["header"]["kid"] = format!("{}#{kid}", receiver.did).into();
        jwe.to_string()
    };
    let stays = async |receiver: &Party, frame: &str| {
        let err = receiver.atm.unpack(frame).await.expect_err("unreadable");
        let id = sha256::digest(frame);
        let gone = receiver
            .atm
            .give_up_on_frame(&receiver.profile, &id, frame, &err);
        assert!(!gone, "{err:?}");
    };
    for n in 0..300 {
        stays(
            &receiver,
            &renamed(&format!("made-up-{n}"), &sender, &receiver),
        )
        .await;
    }

    let new = receiver.key("key-x2").clone();
    let secrets = receiver.atm.get_tdk().secrets_resolver().clone();
    secrets.remove_secret(&new.id).await;
    receiver.publish(&["key-ed", "key-x", "key-x2"], None).await;
    stays(&receiver, &renamed("key-x2", &sender, &receiver)).await;

    // A second rotation inside the minute in which one fetch is allowed.
    sender.publish(&["key-ed2", "key-x2"], None).await;
    let rotated = authcrypt(&sender, "key-x2", "key-x2", &receiver);
    receiver.atm.unpack(&rotated).await.expect("fetched");
    sender.publish(&["key-ed", "key-x"], None).await;
    stays(&receiver, &authcrypt(&sender, "key-x", "key-x", &receiver)).await;
}

/// An id our document does not list is not nobody's on one look at it: the
/// document is fetched, and the message kept. (That it is given up when the key
/// is still missing minutes later is tested where the time can be set.)
#[tokio::test]
async fn a_message_to_a_key_of_ours_that_is_not_listed_is_kept_at_first() {
    let sender = party(PLAIN).await;
    let receiver = party(ROTATING).await;
    let wire = {
        let jwe = authcrypt(&sender, "key-x", "key-x", &receiver);
        let mut jwe: Value = serde_json::from_str(&jwe).unwrap();
        jwe["recipients"][0]["header"]["kid"] = json!(format!("{}#key-9", receiver.did));
        jwe.to_string()
    };
    let err = receiver.atm.unpack(&wire).await.expect_err("no such key");
    assert!(matches!(err, ATMError::KeyNotAvailable(_)), "{err:?}");
    assert_eq!(fetched(&receiver), 1);
}

/// While our new document is on its way, the host may serve half of it, or a
/// replica the one before. Neither says that the new key is nobody's.
#[tokio::test]
async fn a_failed_or_stale_fetch_of_our_own_document_keeps_the_message() {
    for cut_short in [true, false] {
        let sender = party(PLAIN).await;
        let mut receiver = party(ROTATING).await;
        receiver
            .atm
            .unpack(&authcrypt(&sender, "key-x", "key-x", &receiver))
            .await
            .expect("before");
        let new = receiver.key("key-x2").clone();
        let secrets = receiver.atm.get_tdk().secrets_resolver().clone();
        secrets.remove_secret(&new.id).await;
        let old = receiver.body.lock().unwrap().clone();
        receiver.publish(&["key-ed", "key-x", "key-x2"], None).await;
        let jwe = {
            use affinidi_crypto::jose::key_agreement::{
                Curve, PrivateKeyAgreement, PublicKeyAgreement,
            };
            affinidi_messaging_didcomm::jwe::encrypt::authcrypt(
                serde_json::to_string(&didcomm(&sender, &receiver))
                    .unwrap()
                    .as_bytes(),
                &format!("{}#key-x", sender.did),
                &PrivateKeyAgreement::from_raw_bytes(Curve::X25519, &sender.private("key-x"))
                    .unwrap(),
                &[(
                    new.id.as_str(),
                    &PublicKeyAgreement::from_raw_bytes(Curve::X25519, new.get_public_bytes())
                        .unwrap(),
                )],
            )
            .unwrap()
        };
        let wire = sealed_to_x25519(&sender, &receiver, "key-x2", b"over TSP");
        {
            let mut body = receiver.body.lock().unwrap();
            *body = if cut_short {
                body[..body.len() - 40].to_string()
            } else {
                old
            };
        }
        let err = receiver.atm.unpack(&jwe).await.expect_err("not loaded");
        assert!(matches!(err, ATMError::KeyNotAvailable(_)), "{err:?}");
        let err = receiver.open(&wire).await.expect_err("not loaded");
        assert!(err.is_transient_unpack_failure(), "{err:?}");
        secrets.insert(new).await;
        receiver.atm.unpack(&jwe).await.expect("loaded");
    }
}

/// A key its owner has withdrawn does not pass again because a replica still
/// serves the log from before.
#[tokio::test]
async fn an_older_log_does_not_bring_a_withdrawn_key_back() {
    let mut sender = party(ROTATING).await;
    let receiver = party(PLAIN).await;
    let old_log = sender.body.lock().unwrap().clone();
    sender.publish(&["key-ed2", "key-x2"], None).await;
    receiver
        .atm
        .unpack(&signed(&sender, "key-ed2", &receiver))
        .await
        .expect("the new key");
    *sender.body.lock().unwrap() = old_log;
    let resolver = receiver.atm.get_tdk().did_resolver().clone();
    let refused = resolver.refresh(&sender.did).await.expect_err("older");
    assert!(refused.to_string().contains("older than"), "{refused}");
    receiver
        .atm
        .unpack(&signed(&sender, "key-ed", &receiver))
        .await
        .expect_err("withdrawn");
    receiver
        .atm
        .unpack(&signed(&sender, "key-ed2", &receiver))
        .await
        .expect("still the new one");
}

/// Whatever a host answers in place of the document may be gone a moment later,
/// so a message from a sender not seen before is not refused for it.
#[tokio::test]
async fn a_document_cut_short_or_replaced_by_a_page_is_not_final() {
    let half = |log: &str| log[..log.len() - 40].to_string();
    let page = |_: &str| "<html>Back soon</html>".to_string();
    for wrong in [&half as &dyn Fn(&str) -> String, &page] {
        let sender = party(PLAIN).await;
        let receiver = party(PLAIN).await;
        let wire = tsp(&sender, "key-ed", &receiver);
        let jwe = authcrypt(&sender, "key-x", "key-x", &receiver);
        let good = sender.body.lock().unwrap().clone();
        *sender.body.lock().unwrap() = wrong(&good);
        let e = receiver.open(&wire).await.unwrap_err();
        assert!(e.is_transient_unpack_failure(), "{e}");
        let e = receiver.atm.unpack(&jwe).await.unwrap_err();
        assert!(e.is_transient_unpack_failure(), "{e}");
        *sender.body.lock().unwrap() = good;
        receiver.open(&wire).await.expect("a moment later");
        receiver.atm.unpack(&jwe).await.expect("and over DIDComm");
    }
}

/// Once a sender's DID is known to be deactivated, its last document is not used
/// any more.
#[tokio::test]
async fn nothing_is_accepted_from_a_deactivated_sender() {
    let mut sender = party(PLAIN).await;
    let receiver = party(PLAIN).await;
    receiver
        .open(&tsp(&sender, "key-ed", &receiver))
        .await
        .expect("active");
    sender.state.deactivate(&sender.update_key).await.unwrap();
    *sender.body.lock().unwrap() = jsonl(&sender.state);
    let resolver = receiver.atm.get_tdk().did_resolver().clone();
    resolver
        .refresh(&sender.did)
        .await
        .expect_err("deactivated");
    for _ in 0..2 {
        let e = receiver.open(&tsp(&sender, "key-ed", &receiver)).await;
        assert!(e.unwrap_err().is_transient_unpack_failure());
        let jwe = authcrypt(&sender, "key-x", "key-x", &receiver);
        receiver.atm.unpack(&jwe).await.expect_err("deactivated");
    }
}
