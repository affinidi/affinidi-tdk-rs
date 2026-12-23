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
//! Each party is a did:webvh served on loopback, so a rotation can publish a
//! second log entry.
#![cfg(all(feature = "tsp", feature = "post-quantum"))]

use std::sync::{Arc, Mutex};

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
async fn serve(listener: TcpListener, body: Arc<Mutex<String>>) {
    while let Ok((mut stream, _)) = listener.accept().await {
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
    tokio::spawn(serve(listener, body.clone()));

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
