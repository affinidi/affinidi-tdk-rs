//! A did:webvh whose log ends in a deactivation does not resolve.
//!
//! `didwebvh-rs` resolves such a log `Ok`, with the last document unchanged
//! and `deactivated` set only in the metadata this client never hands on — so
//! before, a retired DID kept verifying signatures with its last keys.
//!
//! Each test serves a real, signed log from a loopback listener (allowed by
//! `HostPolicy::AllowPrivate`).

#![cfg(feature = "did-webvh")]

use std::time::Duration;

use affinidi_did_resolver_cache_sdk::{
    DIDCacheClient, config::DIDCacheConfigBuilder, errors::DIDCacheError,
    network_resolvers::HostPolicy,
};
use affinidi_secrets_resolver::secrets::Secret;
use didwebvh_rs::{DIDWebVHState, Multibase, log_entry::LogEntryMethods, parameters::Parameters};
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};

const RESOLVE_DEADLINE: Duration = Duration::from_secs(20);

/// A loopback HTTP listener serving `body` as `did.jsonl` to every request.
struct LogListener {
    port: u16,
    accept_task: JoinHandle<()>,
}

impl LogListener {
    async fn bind() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().expect("listener address").port();
        (listener, port)
    }

    fn serve(listener: TcpListener, port: u16, body: String) -> Self {
        Self::serve_current(listener, port, Arc::new(Mutex::new(body)))
    }

    /// Serves what `body` holds at the time of each request.
    fn serve_current(listener: TcpListener, port: u16, body: Arc<Mutex<String>>) -> Self {
        let accept_task = tokio::spawn(async move {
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
        });
        Self { port, accept_task }
    }
}

impl Drop for LogListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

/// Build a signed did:webvh log for `localhost:{port}`, deactivated or not.
/// Returns the DID and the log as JSONL.
async fn signed_log(port: u16, deactivate: bool) -> (String, String) {
    let (did, active, deactivated) = signed_logs(port).await;
    (did, if deactivate { deactivated } else { active })
}

/// The DID, its log, and that log with a deactivation added.
async fn signed_logs(port: u16) -> (String, String, String) {
    signed_versions(port, &[1]).await
}

/// As [`signed_logs`], with a version of the document for each of `listed`: how
/// many times it lists its key under `authentication`.
async fn signed_versions(port: u16, listed: &[usize]) -> (String, String, String) {
    let mut key = Secret::generate_ed25519(None, None);
    let pk = key.get_public_keymultibase().expect("public key");
    key.id = format!("did:key:{pk}#{pk}");

    let did_template = format!("did:webvh:{{SCID}}:localhost%3A{port}");
    let doc = json!({
        "id": did_template,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": format!("{did_template}#key-0"),
            "type": "Multikey",
            "publicKeyMultibase": pk,
            "controller": did_template
        }],
        "authentication": vec![format!("{did_template}#key-0"); listed[0]],
        "assertionMethod": [format!("{did_template}#key-0")],
    });
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
        portable: Some(false),
        ..Default::default()
    };

    // Backdated so the deactivation entry's versionTime is strictly later.
    let genesis_time = std::time::SystemTime::now() - std::time::Duration::from_secs(100);
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(Some(genesis_time), &doc, &params, &key)
        .await
        .expect("genesis entry");
    for times in &listed[1..] {
        let last = state.log_entries().last().expect("an entry");
        let mut doc = last.log_entry.get_did_document().expect("document");
        doc["authentication"] = json!(vec![doc["assertionMethod"][0].clone(); *times]);
        state.update_document(doc, &key).await.expect("next entry");
    }
    let active = jsonl(&state);
    state.deactivate(&key).await.expect("deactivation entry");

    let did = state
        .log_entries()
        .last()
        .expect("an entry")
        .log_entry
        .get_did_document()
        .expect("document")["id"]
        .as_str()
        .expect("document id")
        .to_string();
    (did, active, jsonl(&state))
}

fn jsonl(state: &DIDWebVHState) -> String {
    state
        .log_entries()
        .iter()
        .map(|entry| serde_json::to_string(&entry.log_entry).expect("serialize entry"))
        .collect::<Vec<_>>()
        .join("\n")
}

async fn serve_log(deactivate: bool) -> (LogListener, String) {
    let (listener, port) = LogListener::bind().await;
    let (did, jsonl) = signed_log(port, deactivate).await;
    (LogListener::serve(listener, port, jsonl), did)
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

#[tokio::test]
async fn a_live_webvh_did_resolves() {
    let (listener, did) = serve_log(false).await;
    assert!(
        did.contains(&format!("localhost%3A{}", listener.port)),
        "{did}"
    );

    let response = tokio::time::timeout(RESOLVE_DEADLINE, client().await.resolve(&did))
        .await
        .expect("resolution finishes within the deadline")
        .expect("a live DID resolves");
    assert_eq!(response.doc.id.to_string(), did);
}

#[tokio::test]
async fn a_deactivated_webvh_did_does_not_resolve() {
    let (_listener, did) = serve_log(true).await;

    let error = tokio::time::timeout(RESOLVE_DEADLINE, client().await.resolve(&did))
        .await
        .expect("resolution finishes within the deadline")
        .expect_err("a deactivated DID must not hand back its last keys");
    let message = error.to_string();
    assert!(message.contains("deactivated"), "{message}");
    assert!(message.contains(&did), "{message}");
}

/// `refresh` keeps the document held when it fails, but not that of a DID it
/// finds deactivated.
#[tokio::test]
async fn refreshing_a_deactivated_did_removes_its_document() {
    let (listener, port) = LogListener::bind().await;
    let (did, active, deactivated) = signed_logs(port).await;
    let body = Arc::new(Mutex::new(active));
    let _listener = LogListener::serve_current(listener, port, body.clone());
    let client = client().await;
    client.resolve(&did).await.expect("active");

    *body.lock().unwrap() = "no log".into();
    client.refresh(&did).await.expect_err("nothing to verify");
    assert!(client.resolve(&did).await.expect("still held").cache_hit);

    *body.lock().unwrap() = deactivated;
    let error = client.refresh(&did).await.expect_err("deactivated");
    assert!(matches!(error, DIDCacheError::Deactivated(_)), "{error:?}");
    client.resolve(&did).await.expect_err("not held any more");
}

/// Only the document a DID resolves to is held to the number of keys it may
/// list, not the earlier versions in its history.
#[tokio::test]
async fn a_document_listing_too_many_keys_is_refused_but_not_one_in_the_history() {
    let resolve = async |listed: &[usize]| {
        let (listener, port) = LogListener::bind().await;
        let (did, log, _) = signed_versions(port, listed).await;
        let _listener = LogListener::serve(listener, port, log);
        let mut client = client().await;
        let result = client.resolve(&did).await.map(|response| response.doc);
        if let Ok(doc) = &result {
            // Nor does the cache take one from the caller.
            client.remove(&did).await;
            let mut over = doc.clone();
            over.authentication = vec![doc.authentication[0].clone(); 65];
            client.add_did_document(&did, over).await;
            assert!(!client.resolve(&did).await.expect("resolves").cache_hit);
        }
        result
    };
    assert_eq!(resolve(&[65, 1]).await.unwrap().authentication.len(), 1);
    assert_eq!(resolve(&[64]).await.unwrap().authentication.len(), 64);
    let error = resolve(&[1, 65]).await.unwrap_err().to_string();
    assert!(
        error.contains("authentication") && error.contains("limit of 64"),
        "{error}"
    );
}
