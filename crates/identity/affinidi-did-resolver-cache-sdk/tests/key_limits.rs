//! A document that lists more keys than is allowed is not handed out, whatever
//! its DID method and wherever it comes from.

use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};

use affinidi_did_common::{DID, Document};
use affinidi_did_resolver_cache_sdk::{
    AsyncResolver, DIDCacheClient, MethodName, Resolution, config::DIDCacheConfigBuilder,
};
use affinidi_encoding::MAX_MULTIKEY_LEN;
use serde_json::{Value, json};

const MIB: usize = 1 << 20;

/// Answers with one document, whichever DID it is asked for.
struct Fixed(Document);

impl AsyncResolver for Fixed {
    fn name(&self) -> &str {
        "Fixed"
    }

    fn resolve<'a>(
        &'a self,
        _did: &'a DID,
    ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
        let doc = self.0.clone();
        Box::pin(async move { Some(Ok(doc)) })
    }
}

fn document(did: &str, methods: usize, chars: usize, listed: Vec<String>) -> Document {
    let key = "z".to_string() + &"z".repeat(chars - 1);
    let methods: Vec<Value> = (0..methods)
        .map(|i| {
            json!({"id": format!("{did}#{i}"), "type": "Multikey", "controller": did,
                   "publicKeyMultibase": key})
        })
        .collect();
    let doc = json!({"id": did, "verificationMethod": methods, "authentication": listed});
    assert!(doc.to_string().len() <= MIB);
    serde_json::from_value(doc).unwrap()
}

/// Documents of up to 1 MiB that are refused: many different long keys, and one
/// that is listed as often as fits, by absolute and by relative references.
fn refused(did: &str) -> [Document; 3] {
    let absolute = |i: usize| format!("{did}#{i}");
    let room = MIB - MAX_MULTIKEY_LEN - 4 * did.len() - 300;
    let times = room / (did.len() + 5);
    [
        document(did, 120, MAX_MULTIKEY_LEN, (0..120).map(absolute).collect()),
        document(did, 1, MAX_MULTIKEY_LEN, vec![absolute(0); times]),
        document(did, 1, MAX_MULTIKEY_LEN, vec!["#0".into(); room / 5]),
    ]
}

const EVERY_METHOD: [(MethodName, &str); 11] = [
    (MethodName::Cheqd, "did:cheqd:mainnet:a"),
    (MethodName::Ebsi, "did:ebsi:zvHWX359A3CvfJnCYaAiAde"),
    (
        MethodName::Ethr,
        "did:ethr:0xb9c5714089478a327f09197987f16f9e5d936e8a",
    ),
    (MethodName::Jwk, "did:jwk:eyJrdHkiOiJPS1AifQ"),
    (
        MethodName::Key,
        "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv",
    ),
    (
        MethodName::Peer,
        "did:peer:2.Vz6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv",
    ),
    (
        MethodName::Pkh,
        "did:pkh:eip155:1:0xb9c5714089478a327f09197987f16f9e5d936e8a",
    ),
    (MethodName::Web, "did:web:a.example"),
    (
        MethodName::Webvh,
        "did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:a.example",
    ),
    (
        MethodName::Webs,
        "did:webs:a.example:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
    ),
    (
        MethodName::Scid,
        "did:scid:vh:1:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai?src=a.example",
    ),
];

async fn client() -> DIDCacheClient {
    DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap()
}

#[tokio::test]
async fn no_method_hands_out_a_document_that_lists_too_many_keys() {
    for (method, did) in EVERY_METHOD {
        for doc in refused(did) {
            let mut client = client().await;
            client
                .prepend_resolver(method.clone(), Box::new(Fixed(doc)))
                .unwrap();
            let began = Instant::now();
            for _ in 0..2 {
                let error = client.resolve(did).await.unwrap_err().to_string();
                assert!(error.contains("authentication has"), "{error}");
                assert!(client.refresh(did).await.is_err());
            }
            assert!(began.elapsed() < Duration::from_secs(10), "{method:?}");
        }
    }
}

#[tokio::test]
async fn nor_does_the_cache_whoever_filled_it() {
    let did = "did:web:a.example";
    for doc in refused(did) {
        let mut client = client().await;
        client.add_did_document(did, doc.clone()).await;
        assert!(
            !client
                .get_cache()
                .contains_key(&DIDCacheClient::hash_did(did))
        );
        // Put there past `add_did_document`.
        let hash = DIDCacheClient::hash_did(did);
        client.get_cache().insert(hash, doc).await;
        let error = client.resolve(did).await.unwrap_err().to_string();
        assert!(error.contains("authentication has"), "{error}");
    }
}

#[cfg(feature = "did_example")]
#[tokio::test]
async fn nor_does_a_document_loaded_from_a_file() {
    let did = "did:example:many";
    for doc in refused(did) {
        let mut client = client().await;
        let text = serde_json::to_string(&doc).unwrap();
        if client.add_example_did(&text).is_ok() {
            let error = client.resolve(did).await.unwrap_err().to_string();
            assert!(error.contains("authentication has"), "{error}");
        }
    }
}

/// One key that fills the document: the document is handed out, as one with any
/// other unreadable key is, and the key is refused by its length.
#[tokio::test]
async fn one_key_that_fills_the_document_is_refused_by_its_length() {
    let did = "did:web:a.example";
    let doc = document(did, 1, MIB - 300, vec![format!("{did}#0")]);
    let mut client = client().await;
    client
        .prepend_resolver(MethodName::Web, Box::new(Fixed(doc)))
        .unwrap();
    let began = Instant::now();
    let doc = client.resolve(did).await.unwrap().doc;
    assert!(doc.verification_method[0].decode_public_key().is_err());
    assert!(began.elapsed() < Duration::from_secs(10));
}
