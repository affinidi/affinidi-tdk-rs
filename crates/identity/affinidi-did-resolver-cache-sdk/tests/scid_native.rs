//! A did:scid:vh:1 DID resolves to its own document, under the bare DID.
//!
//! `?src=` is a locator, not part of the identity (VTI-KEY-160): a resolved
//! document's `id` is `did:scid:vh:1:<scid>` and its keys are under it, the bare
//! DID resolves through the source last seen for its SCID, and a source serving
//! an older copy of the log than one already verified is refused (VTI-KEY-162).
//!
//! Each test serves a real, signed log from a loopback listener (allowed by
//! `HostPolicy::AllowPrivate`).

#![cfg(feature = "did-scid")]

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use affinidi_did_resolver_cache_sdk::{
    DIDCacheClient, config::DIDCacheConfigBuilder, network_resolvers::HostPolicy,
};
use affinidi_secrets_resolver::secrets::Secret;
use didwebvh_rs::{DIDWebVHState, Multibase, log_entry::LogEntryMethods, parameters::Parameters};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};

const RESOLVE_DEADLINE: Duration = Duration::from_secs(20);

/// A loopback HTTP listener serving whatever `body` holds as `did.jsonl`, and
/// `witness` as `did-witness.json` (404 while it is empty).
struct LogListener {
    port: u16,
    body: Arc<Mutex<String>>,
    witness: Arc<Mutex<String>>,
    accept_task: JoinHandle<()>,
}

impl LogListener {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().expect("listener address").port();
        let body = Arc::new(Mutex::new(String::new()));
        let witness = Arc::new(Mutex::new(String::new()));
        let (served, served_witness) = (body.clone(), witness.clone());
        let accept_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let body = served.lock().unwrap().clone();
                let witness = served_witness.lock().unwrap().clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 4096];
                    let read = stream.read(&mut request).await.unwrap_or_default();
                    let request = String::from_utf8_lossy(&request[..read]);
                    let path = request.split_whitespace().nth(1).unwrap_or_default();
                    let response = if !path.ends_with("did-witness.json") {
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: text/jsonl\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else if witness.is_empty() {
                        "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{witness}",
                            witness.len()
                        )
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Self {
            port,
            body,
            witness,
            accept_task,
        }
    }

    fn serve(&self, jsonl: &str) {
        *self.body.lock().unwrap() = jsonl.to_string();
    }

    fn serve_witness_proofs(&self, json: &str) {
        *self.witness.lock().unwrap() = json.to_string();
    }
}

impl Drop for LogListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

/// A signed did:webvh log for `localhost:{port}`, as JSONL after each entry.
/// `versions` entries are written; the did:webvh DID is returned with them.
async fn signed_log(port: u16, versions: usize) -> (String, Vec<String>) {
    let mut key = Secret::generate_ed25519(None, None);
    let pk = key.get_public_keymultibase().expect("public key");
    key.id = format!("did:key:{pk}#{pk}");

    let did_template = format!("did:webvh:{{SCID}}:localhost%3A{port}");
    let mut doc = json!({
        "id": did_template,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": format!("{did_template}#key-0"),
            "type": "Multikey",
            "publicKeyMultibase": pk,
            "controller": did_template
        }],
        "authentication": [format!("{did_template}#key-0")],
        "assertionMethod": [format!("{did_template}#key-0")],
    });
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
        portable: Some(false),
        ..Default::default()
    };

    let start = std::time::SystemTime::now() - std::time::Duration::from_secs(100);
    let mut state = DIDWebVHState::default();
    let mut logs = vec![];
    for version in 0..versions {
        let time = start + std::time::Duration::from_secs(version as u64 * 10);
        state
            .create_log_entry(Some(time), &doc, &params, &key)
            .await
            .expect("log entry");
        logs.push(
            state
                .log_entries()
                .iter()
                .map(|entry| serde_json::to_string(&entry.log_entry).expect("serialize entry"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        // The next version is a real change, under the DID the log now has.
        doc = state
            .log_entries()
            .last()
            .unwrap()
            .log_entry
            .get_did_document()
            .expect("document");
        doc["alsoKnownAs"] = json!([format!("https://example.com/v{version}")]);
    }

    let did = state
        .log_entries()
        .last()
        .unwrap()
        .log_entry
        .get_did_document()
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    (did, logs)
}

/// The did:scid DID and DID URL of a `did:webvh:<scid>:localhost%3A<port>` DID.
fn scid_forms(webvh_did: &str, port: u16) -> (String, String) {
    let scid = webvh_did.split(':').nth(2).unwrap();
    (
        format!("did:scid:vh:1:{scid}"),
        format!("did:scid:vh:1:{scid}?src=localhost:{port}"),
    )
}

async fn client() -> DIDCacheClient {
    DIDCacheClient::new(
        DIDCacheConfigBuilder::default()
            .with_host_policy(HostPolicy::AllowPrivate)
            .build(),
    )
    .await
    .expect("build cache client")
}

async fn resolve(
    client: &DIDCacheClient,
    did: &str,
) -> Result<affinidi_did_common::Document, String> {
    tokio::time::timeout(RESOLVE_DEADLINE, client.resolve(did))
        .await
        .expect("resolution finishes within the deadline")
        .map(|response| response.doc)
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn resolves_to_its_own_document_under_the_bare_did() {
    let listener = LogListener::start().await;
    let (webvh, logs) = signed_log(listener.port, 1).await;
    listener.serve(&logs[0]);
    let (did, url) = scid_forms(&webvh, listener.port);

    let doc = resolve(&client().await, &url).await.expect("resolves");

    assert_eq!(doc.id.as_str(), did);
    let doc = serde_json::to_value(&doc).unwrap();
    assert_eq!(doc["verificationMethod"][0]["id"], format!("{did}#key-0"));
    assert_eq!(doc["verificationMethod"][0]["controller"], did);
    assert_eq!(doc["authentication"][0], format!("{did}#key-0"));
    let aliases: Vec<&str> = doc["alsoKnownAs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(aliases.contains(&webvh.as_str()), "{aliases:?}");
}

#[tokio::test]
async fn bare_did_resolves_through_the_source_last_seen() {
    let listener = LogListener::start().await;
    let (webvh, logs) = signed_log(listener.port, 1).await;
    listener.serve(&logs[0]);
    let (did, url) = scid_forms(&webvh, listener.port);
    let client = client().await;

    resolve(&client, &url).await.expect("resolves with src");
    // Out of the cache, so this resolves over the network again.
    client
        .remove(&did)
        .await
        .expect("cached under the bare DID");

    let doc = resolve(&client, &did).await.expect("resolves without src");
    assert_eq!(doc.id.as_str(), did);
}

#[tokio::test]
async fn bare_did_with_no_known_source_does_not_resolve() {
    let listener = LogListener::start().await;
    let (webvh, logs) = signed_log(listener.port, 1).await;
    listener.serve(&logs[0]);
    let (did, _) = scid_forms(&webvh, listener.port);

    let error = resolve(&client().await, &did).await.expect_err("no source");
    assert!(error.contains("no source"), "{error}");
}

#[tokio::test]
async fn a_seeded_source_resolves_the_bare_did() {
    let listener = LogListener::start().await;
    let (webvh, logs) = signed_log(listener.port, 1).await;
    listener.serve(&logs[0]);
    let (did, url) = scid_forms(&webvh, listener.port);
    let client = client().await;

    assert!(client.scid_sources().add_source(&url));
    let doc = resolve(&client, &did).await.expect("resolves");
    assert_eq!(doc.id.as_str(), did);
}

#[tokio::test]
async fn an_older_copy_of_the_log_is_refused() {
    let listener = LogListener::start().await;
    let (webvh, logs) = signed_log(listener.port, 2).await;
    let (did, url) = scid_forms(&webvh, listener.port);
    let client = client().await;

    listener.serve(&logs[1]);
    resolve(&client, &url)
        .await
        .expect("latest version resolves");

    // The source now serves the first version only, as a stale mirror would.
    listener.serve(&logs[0]);
    client.remove(&did).await;
    let error = resolve(&client, &url).await.expect_err("rolled back");
    assert!(error.contains("behind"), "{error}");
}

/// A portable log created at `old` and moved to `new`: the former host still
/// serves the pre-move log, the new one the whole log. Returns the bare
/// did:scid DID.
async fn moved_log(old: &LogListener, new: &LogListener) -> String {
    use didwebvh_rs::update::{UpdateDIDConfig, update_did};

    let mut key = Secret::generate_ed25519(None, None);
    let pk = key.get_public_keymultibase().expect("public key");
    key.id = format!("did:key:{pk}#{pk}");
    let template = format!("did:webvh:{{SCID}}:localhost%3A{}", old.port);
    let doc = json!({
        "id": template,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": format!("{template}#key-0"),
            "type": "Multikey",
            "publicKeyMultibase": pk,
            "controller": template
        }],
        "authentication": [format!("{template}#key-0")],
    });
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
        portable: Some(true),
        ..Default::default()
    };
    let start = std::time::SystemTime::now() - std::time::Duration::from_secs(100);
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(Some(start), &doc, &params, &key)
        .await
        .expect("genesis entry");
    let jsonl = |state: &DIDWebVHState| {
        state
            .log_entries()
            .iter()
            .map(|e| serde_json::to_string(&e.log_entry).expect("serialize entry"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    old.serve(&jsonl(&state));
    let webvh = state.log_entries()[0].log_entry.get_did_document().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let moved = update_did(
        UpdateDIDConfig::builder()
            .state(state)
            .signing_key(key)
            .migrate_to(format!("http://localhost:{}/", new.port))
            .build()
            .expect("migration config"),
    )
    .await
    .expect("migration");
    new.serve(&jsonl(moved.state()));

    format!("did:scid:vh:1:{}", webvh.split(':').nth(2).unwrap())
}

#[tokio::test]
async fn a_former_host_serving_the_pre_move_log_is_refused() {
    let (old, new) = (LogListener::start().await, LogListener::start().await);
    let did = moved_log(&old, &new).await;
    let client = client().await;

    resolve(&client, &format!("{did}?src=localhost:{}", new.port))
        .await
        .expect("the current log resolves");
    client.remove(&did).await;

    let error = resolve(&client, &format!("{did}?src=localhost:{}", old.port))
        .await
        .expect_err("the pre-move log is behind the one verified");
    assert!(error.contains("behind"), "{error}");
}

#[tokio::test]
async fn a_known_source_refuses_a_stale_one_before_any_version_is_verified() {
    use affinidi_did_resolver_cache_sdk::network_resolvers::ScidSourceRecord;

    let (old, new) = (LogListener::start().await, LogListener::start().await);
    let did = moved_log(&old, &new).await;
    let client = client().await;
    // Known as living at the new host, with no version verified yet.
    assert!(client.scid_sources().seed(&ScidSourceRecord {
        did: did.clone(),
        sources: vec![format!("localhost:{}", new.port)],
        version: None,
    }));

    let error = resolve(&client, &format!("{did}?src=localhost:{}", old.port))
        .await
        .expect_err("the known source holds a newer log");
    assert!(error.contains("behind"), "{error}");
}

/// A portable log created at `a`, moved to `b` and then to `c`: `a` serves
/// version 1, `b` versions 1–2 and `c` the whole log. Returns the bare
/// did:scid DID.
async fn twice_moved_log(a: &LogListener, b: &LogListener, c: &LogListener) -> String {
    use didwebvh_rs::update::{UpdateDIDConfig, update_did};

    let mut key = Secret::generate_ed25519(None, None);
    let pk = key.get_public_keymultibase().expect("public key");
    key.id = format!("did:key:{pk}#{pk}");
    let template = format!("did:webvh:{{SCID}}:localhost%3A{}", a.port);
    let doc = json!({
        "id": template,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": format!("{template}#key-0"),
            "type": "Multikey",
            "publicKeyMultibase": pk,
            "controller": template
        }],
        "authentication": [format!("{template}#key-0")],
    });
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
        portable: Some(true),
        ..Default::default()
    };
    let start = std::time::SystemTime::now() - std::time::Duration::from_secs(100);
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(Some(start), &doc, &params, &key)
        .await
        .expect("genesis entry");
    let jsonl = |state: &DIDWebVHState| {
        state
            .log_entries()
            .iter()
            .map(|e| serde_json::to_string(&e.log_entry).expect("serialize entry"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    a.serve(&jsonl(&state));
    let webvh = state.log_entries()[0].log_entry.get_did_document().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    for to in [b, c] {
        let moved = update_did(
            UpdateDIDConfig::builder()
                .state(state)
                .signing_key(key.clone())
                .migrate_to(format!("http://localhost:{}/", to.port))
                .build()
                .expect("migration config"),
        )
        .await
        .expect("migration");
        to.serve(&jsonl(moved.state()));
        state = moved.into_state();
    }

    format!("did:scid:vh:1:{}", webvh.split(':').nth(2).unwrap())
}

#[tokio::test]
async fn every_known_source_is_checked_not_only_the_first_that_answers() {
    use affinidi_did_resolver_cache_sdk::network_resolvers::ScidSourceRecord;

    // Known at `a` (still answering, with version 1) and `c` (version 3), in
    // that order. `b` is presented, serving version 2: `a` alone would let it
    // through, but `c` has moved past it (VTI-KEY-162).
    let (a, b, c) = (
        LogListener::start().await,
        LogListener::start().await,
        LogListener::start().await,
    );
    let did = twice_moved_log(&a, &b, &c).await;
    let client = client().await;
    assert!(client.scid_sources().seed(&ScidSourceRecord {
        did: did.clone(),
        sources: vec![
            format!("localhost:{}", a.port),
            format!("localhost:{}", c.port)
        ],
        version: None,
    }));

    let error = resolve(&client, &format!("{did}?src=localhost:{}", b.port))
        .await
        .expect_err("the last known source holds a newer log");
    assert!(error.contains("behind"), "{error}");
}

#[tokio::test]
async fn a_persisted_floor_refuses_the_pre_move_log_after_a_restart() {
    use std::sync::Mutex as StdMutex;

    let (old, new) = (LogListener::start().await, LogListener::start().await);
    let did = moved_log(&old, &new).await;

    // Before the restart: the listener sees what a service would persist.
    let persisted = Arc::new(StdMutex::new(Vec::new()));
    let first = client().await;
    let sink = persisted.clone();
    first.scid_sources().set_listener(Arc::new(move |record| {
        sink.lock().unwrap().push(record.clone())
    }));
    resolve(&first, &format!("{did}?src=localhost:{}", new.port))
        .await
        .expect("the current log resolves");
    let record = persisted
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("a record was emitted");
    assert_eq!(record.did, did);
    assert_eq!(record.version.as_ref().map(|v| v.number), Some(2));
    assert_eq!(first.scid_sources().records(), vec![record.clone()]);

    // After it, with the new host unreachable: only the floor stands.
    drop(new);
    let second = client().await;
    assert!(second.scid_sources().seed(&record));
    let error = resolve(&second, &format!("{did}?src=localhost:{}", old.port))
        .await
        .expect_err("the persisted floor refuses the pre-move log");
    assert!(error.contains("behind"), "{error}");
}

#[tokio::test]
async fn seeding_never_lowers_the_floor() {
    use affinidi_did_resolver_cache_sdk::network_resolvers::{ScidSourceRecord, ScidVersion};

    let client = client().await;
    let did = "did:scid:vh:1:QmScid".to_string();
    let at = |number: u32| ScidSourceRecord {
        did: did.clone(),
        sources: vec!["example.com".into()],
        version: Some(ScidVersion {
            number,
            id: format!("{number}-Qm"),
        }),
    };
    let book = client.scid_sources();
    assert!(book.seed(&at(5)));
    assert!(book.seed(&at(3)));
    assert_eq!(book.record(&did).unwrap().version.unwrap().number, 5);
    assert!(!book.seed(&ScidSourceRecord {
        did: "did:webvh:Qm:example.com".into(),
        sources: vec![],
        version: None,
    }));
}

#[tokio::test]
async fn a_log_that_extends_the_verified_one_resolves() {
    let listener = LogListener::start().await;
    let (webvh, logs) = signed_log(listener.port, 2).await;
    let (did, url) = scid_forms(&webvh, listener.port);
    let client = client().await;

    listener.serve(&logs[0]);
    resolve(&client, &url)
        .await
        .expect("first version resolves");
    listener.serve(&logs[1]);
    client.remove(&did).await;
    resolve(&client, &url)
        .await
        .expect("a later version of the same log resolves");
    assert_eq!(
        client
            .scid_sources()
            .record(&did)
            .unwrap()
            .version
            .unwrap()
            .number,
        2
    );
}

/// A portable log whose update key has leaked: `genuine` serves the
/// controller's log at version 2, `fork` serves a fork of version 1 that the
/// key's thief moved to their own host and took to version 3. Returns the bare
/// did:scid DID.
async fn forked_log(genuine: &LogListener, fork: &LogListener) -> String {
    use didwebvh_rs::update::{UpdateDIDConfig, update_did};

    let mut key = Secret::generate_ed25519(None, None);
    let pk = key.get_public_keymultibase().expect("public key");
    key.id = format!("did:key:{pk}#{pk}");
    let template = format!("did:webvh:{{SCID}}:localhost%3A{}", genuine.port);
    let doc = json!({
        "id": template,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": format!("{template}#key-0"),
            "type": "Multikey",
            "publicKeyMultibase": pk,
            "controller": template
        }],
        "authentication": [format!("{template}#key-0")],
    });
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
        portable: Some(true),
        ..Default::default()
    };
    let start = std::time::SystemTime::now() - std::time::Duration::from_secs(100);
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(Some(start), &doc, &params, &key)
        .await
        .expect("genesis entry");
    // The thief's copy of version 1, taken before the controller's version 2:
    // the same genesis inputs give the same entry and SCID.
    let mut stolen = DIDWebVHState::default();
    stolen
        .create_log_entry(Some(start), &doc, &params, &key)
        .await
        .expect("copy of the genesis entry");
    assert_eq!(
        stolen.log_entries()[0].get_version_id(),
        state.log_entries()[0].get_version_id()
    );
    let jsonl = |state: &DIDWebVHState| {
        state
            .log_entries()
            .iter()
            .map(|e| serde_json::to_string(&e.log_entry).expect("serialize entry"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let latest_doc = |state: &DIDWebVHState, aka: &str| {
        let mut doc = state
            .log_entries()
            .last()
            .unwrap()
            .log_entry
            .get_did_document()
            .expect("document");
        // Appended: a moved log keeps its former DID here.
        let mut aliases = doc["alsoKnownAs"].as_array().cloned().unwrap_or_default();
        aliases.push(json!(aka));
        doc["alsoKnownAs"] = json!(aliases);
        doc
    };
    let webvh = state.log_entries()[0].log_entry.get_did_document().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let doc_v2 = latest_doc(&state, "https://example.com/genuine");
    let genuine_log = update_did(
        UpdateDIDConfig::builder()
            .state(state)
            .signing_key(key.clone())
            .document(doc_v2)
            .build()
            .expect("update config"),
    )
    .await
    .expect("genuine version 2");
    genuine.serve(&jsonl(genuine_log.state()));

    let moved = update_did(
        UpdateDIDConfig::builder()
            .state(stolen)
            .signing_key(key.clone())
            .migrate_to(format!("http://localhost:{}/", fork.port))
            .build()
            .expect("migration config"),
    )
    .await
    .expect("forged version 2");
    let moved = moved.into_state();
    // Each version must be timed after the one before, to the second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let doc_v3 = latest_doc(&moved, "https://example.com/forged");
    let forged = update_did(
        UpdateDIDConfig::builder()
            .state(moved)
            .signing_key(key)
            .document(doc_v3)
            .build()
            .expect("update config"),
    )
    .await
    .expect("forged version 3");
    assert_eq!(forged.state().log_entries().len(), 3);
    fork.serve(&jsonl(forged.state()));

    format!("did:scid:vh:1:{}", webvh.split(':').nth(2).unwrap())
}

#[tokio::test]
async fn a_fork_past_the_floor_is_refused() {
    let (genuine, fork) = (LogListener::start().await, LogListener::start().await);
    let did = forked_log(&genuine, &fork).await;
    let client = client().await;

    resolve(&client, &format!("{did}?src=localhost:{}", genuine.port))
        .await
        .expect("the controller's log resolves");
    client.remove(&did).await;
    // With the genuine host unreachable, only the floor stands between the
    // verifier and the fork, which is a version ahead of it.
    drop(genuine);

    let error = resolve(&client, &format!("{did}?src=localhost:{}", fork.port))
        .await
        .expect_err("the fork does not contain the version verified");
    assert!(error.contains("forks"), "{error}");
}

#[tokio::test]
async fn a_known_source_refuses_a_fork_before_any_version_is_verified() {
    use affinidi_did_resolver_cache_sdk::network_resolvers::ScidSourceRecord;

    let (genuine, fork) = (LogListener::start().await, LogListener::start().await);
    let did = forked_log(&genuine, &fork).await;
    let client = client().await;
    assert!(client.scid_sources().seed(&ScidSourceRecord {
        did: did.clone(),
        sources: vec![format!("localhost:{}", genuine.port)],
        version: None,
    }));

    let error = resolve(&client, &format!("{did}?src=localhost:{}", fork.port))
        .await
        .expect_err("the fork does not contain what the known source serves");
    assert!(error.contains("forks"), "{error}");
}

#[tokio::test]
async fn a_fork_resolves_where_nothing_is_known_about_the_scid() {
    // The limit of the floor: a verifier with no floor and no other source
    // has nothing to compare against. Requiring witnesses closes this
    // (`requiring_witnesses_refuses_an_unwitnessed_fork_on_first_contact`).
    let (genuine, fork) = (LogListener::start().await, LogListener::start().await);
    let did = forked_log(&genuine, &fork).await;

    resolve(
        &client().await,
        &format!("{did}?src=localhost:{}", fork.port),
    )
    .await
    .expect("an unwitnessed fork is a valid log on its own");
}

/// A one-version log for `localhost:{port}` witnessed by one witness with a
/// threshold of one, served with its witness proof. Returns the did:scid DID URL.
async fn witnessed_log(listener: &LogListener) -> String {
    use didwebvh_rs::{
        create::{CreateDIDConfig, create_did},
        witness::Witnesses,
    };

    let mut key = Secret::generate_ed25519(None, None);
    let pk = key.get_public_keymultibase().expect("public key");
    key.id = format!("did:key:{pk}#{pk}");
    let mut witness = Secret::generate_ed25519(None, None);
    let wk = witness.get_public_keymultibase().expect("witness key");
    witness.id = format!("did:key:{wk}#{wk}");

    let template = format!("did:webvh:{{SCID}}:localhost%3A{}", listener.port);
    let doc = json!({
        "id": template,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": format!("{template}#key-0"),
            "type": "Multikey",
            "publicKeyMultibase": pk,
            "controller": template
        }],
        "authentication": [format!("{template}#key-0")],
    });
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
        portable: Some(false),
        witness: Some(Arc::new(
            Witnesses::builder()
                .threshold(1)
                .witness(Multibase::new(wk.clone()))
                .build()
                .expect("witness config"),
        )),
        ..Default::default()
    };
    let created = create_did(
        CreateDIDConfig::builder()
            .address(format!("http://localhost:{}/", listener.port))
            .authorization_key(key)
            .did_document(doc)
            .parameters(params)
            .witness_secret(format!("did:key:{wk}"), witness)
            .build()
            .expect("create config"),
    )
    .await
    .expect("witnessed log");
    listener.serve(&serde_json::to_string(created.log_entry()).expect("serialize entry"));
    listener.serve_witness_proofs(
        &serde_json::to_string(created.witness_proofs()).expect("serialize proofs"),
    );
    scid_forms(created.did(), listener.port).1
}

async fn client_requiring_witnesses() -> DIDCacheClient {
    DIDCacheClient::new(
        DIDCacheConfigBuilder::default()
            .with_host_policy(HostPolicy::AllowPrivate)
            .with_scid_witnesses_required(true)
            .build(),
    )
    .await
    .expect("build cache client")
}

#[tokio::test]
async fn requiring_witnesses_refuses_an_unwitnessed_fork_on_first_contact() {
    let (genuine, fork) = (LogListener::start().await, LogListener::start().await);
    let did = forked_log(&genuine, &fork).await;

    let error = resolve(
        &client_requiring_witnesses().await,
        &format!("{did}?src=localhost:{}", fork.port),
    )
    .await
    .expect_err("the fork carries no witness approvals");
    assert!(error.contains("not witnessed"), "{error}");
}

#[tokio::test]
async fn requiring_witnesses_resolves_a_witnessed_log() {
    let listener = LogListener::start().await;
    let url = witnessed_log(&listener).await;

    resolve(&client_requiring_witnesses().await, &url)
        .await
        .expect("a witnessed log resolves");
}
