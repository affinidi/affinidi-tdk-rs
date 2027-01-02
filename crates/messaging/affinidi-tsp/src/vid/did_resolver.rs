//! DID-document-backed VID resolution (behind the `did-resolver` feature).
//!
//! [`DidVidResolver`] resolves a DID (`did:web`, `did:webvh`, `did:peer`, …) to a
//! [`ResolvedVid`] by reading its DID document: the Ed25519 signing key from the
//! `authentication` relationship, the X25519 encryption key from `keyAgreement`,
//! and the TSP transport advertisement from a service entry of type
//! [`TSP_SERVICE_TYPE`].
//!
//! That last one has two shapes, and they are kept apart. A `TSPTransport`
//! `serviceEndpoint` either names a transport URL (`endpoints`) or names the DID
//! of the mediator that carries this VID's traffic (`mediators`), whose own
//! document holds the URL. Both are legitimate; only the first is something a
//! transport can connect to.
//!
//! DID resolution is asynchronous (it may hit the network for `did:web` /
//! `did:webvh`), but the [`VidResolver`] trait is synchronous. The resolver
//! therefore caches every resolution: call [`DidVidResolver::resolve_did`]
//! (async) to populate the cache, after which the synchronous
//! [`VidResolver::resolve`] serves the cached [`ResolvedVid`]. This matches the
//! library's existing "register, then resolve" model.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use affinidi_did_common::Document;
use affinidi_did_common::key_limits::DocumentKeys;
use affinidi_did_common::verification_method::VerificationRelationship;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_encoding::{ED25519_PUB, X25519_PUB};
use url::Url;

use crate::error::TspError;
use crate::vid::ResolvedVid;
use crate::vid::resolver::VidResolver;

/// The DID-document service `type` that advertises a TSP transport endpoint.
///
/// Matches the ToIP Trust Tasks `bindings/tsp/0.1` convention and the
/// OpenWallet Foundation Labs `tsp` reference resolver.
pub const TSP_SERVICE_TYPE: &str = "TSPTransport";

/// One resolution: the VID and every Ed25519 key it lists for signing, read
/// from the same document.
#[derive(Clone)]
struct Resolution {
    vid: ResolvedVid,
    ed25519_keys: Vec<[u8; 32]>,
}

/// Resolves DID-based VIDs to their public keys and TSP endpoints by reading
/// the DID document, with an internal cache.
pub struct DidVidResolver {
    client: DIDCacheClient,
    cache: RwLock<HashMap<String, Resolution>>,
    /// DIDs evicted by `refresh` and not yet re-resolved.
    evicted: RwLock<HashSet<String>>,
    /// DIDs re-resolved by `resolve_did` since `refresh` evicted them.
    re_resolved: RwLock<HashSet<String>>,
}

impl DidVidResolver {
    /// Create a resolver over an existing [`DIDCacheClient`].
    pub fn new(client: DIDCacheClient) -> Self {
        Self {
            client,
            cache: RwLock::new(HashMap::new()),
            evicted: RwLock::new(HashSet::new()),
            re_resolved: RwLock::new(HashSet::new()),
        }
    }

    /// Resolve a DID to a [`ResolvedVid`], caching the result.
    ///
    /// Returns [`TspError::DidResolution`] if the DID cannot be resolved or its
    /// document lacks an Ed25519 authentication key or an X25519 keyAgreement
    /// key. A missing TSP service entry is not an error — `endpoints` and
    /// `mediators` are then both empty (the caller may deliver out of band).
    ///
    /// After [`VidResolver::refresh`] evicted `did`, this also drops the
    /// client's cached document, so the answer comes from the provenance chain
    /// rather than from either cache, and the next
    /// [`VidResolver::completed_refresh`] returns it.
    pub async fn resolve_did(&self, did: &str) -> Result<ResolvedVid, TspError> {
        if let Some(cached) = self.cache.read().unwrap().get(did) {
            return Ok(cached.vid.clone());
        }

        let after_eviction = self.evicted.read().unwrap().contains(did);
        if after_eviction {
            self.client.remove(did).await;
        }

        let response = self
            .client
            .resolve(did)
            .await
            .map_err(|e| TspError::DidResolution(format!("could not resolve {did}: {e}")))?;

        let resolution = read(did, &response.doc)?;
        let resolved = resolution.vid.clone();
        self.cache
            .write()
            .unwrap()
            .insert(did.to_string(), resolution);
        if after_eviction && self.evicted.write().unwrap().remove(did) {
            self.re_resolved.write().unwrap().insert(did.to_string());
        }
        Ok(resolved)
    }

    /// Drop any cached resolution for `did` (e.g. after a known DID-doc update).
    pub fn invalidate(&self, did: &str) {
        self.cache.write().unwrap().remove(did);
    }
}

impl VidResolver for DidVidResolver {
    /// Synchronous resolution serves the cache only; call
    /// [`DidVidResolver::resolve_did`] first to populate it.
    fn resolve(&self, vid: &str) -> Result<ResolvedVid, TspError> {
        self.cache
            .read()
            .unwrap()
            .get(vid)
            .map(|resolution| resolution.vid.clone())
            .ok_or_else(|| TspError::VidNotFound(vid.to_string()))
    }

    fn ed25519_keys(&self, vid: &str) -> Vec<[u8; 32]> {
        self.cache
            .read()
            .unwrap()
            .get(vid)
            .map(|resolution| resolution.ed25519_keys.clone())
            .unwrap_or_default()
    }

    /// Evict the cached key state and report that it cannot be re-resolved
    /// here.
    ///
    /// DID resolution is asynchronous and this trait is not, so a synchronous
    /// caller cannot return to the provenance chain itself. Failing closed is
    /// the behaviour §7.4.2 asks for — "an endpoint SHOULD NOT act on a message
    /// when it is unable to confirm the key state of the sending VID" — and
    /// pretending to refresh by handing back the value we already hold would be
    /// the one clearly wrong answer, since that value is what is in doubt.
    ///
    /// Eviction still does useful work: the next [`DidVidResolver::resolve_did`]
    /// misses the cache and returns to the chain. An async caller should treat
    /// this error as the signal to make that call. Once it has,
    /// [`VidResolver::completed_refresh`] returns the new value, and a
    /// `TspAgent` using this resolver treats the key state as confirmed.
    fn refresh(&self, vid: &str) -> Result<ResolvedVid, TspError> {
        self.cache.write().unwrap().remove(vid);
        self.re_resolved.write().unwrap().remove(vid);
        self.evicted.write().unwrap().insert(vid.to_string());
        Err(TspError::Vid(format!(
            "key state for {vid} was evicted and cannot be re-resolved synchronously; \
             call resolve_did to return to the provenance chain"
        )))
    }

    fn completed_refresh(&self, vid: &str) -> Option<ResolvedVid> {
        if !self.re_resolved.read().unwrap().contains(vid) {
            return None;
        }
        self.cache
            .read()
            .unwrap()
            .get(vid)
            .map(|resolution| resolution.vid.clone())
    }
}

/// Build a [`ResolvedVid`] from a resolved DID [`Document`].
///
/// Signing key = first `authentication` verification method decoding to an
/// Ed25519 public key; encryption key = first `keyAgreement` method decoding to
/// an X25519 public key. The `serviceEndpoint` of every [`TSP_SERVICE_TYPE`]
/// service is split by [`tsp_endpoints`] into transport URLs (`endpoints`) and
/// mediator DIDs (`mediators`). Decoding is delegated to
/// `VerificationMethod::decode_public_key`, which handles both
/// `publicKeyMultibase` and `publicKeyJwk` uniformly across DID methods.
///
/// A document that lists more keys than
/// [`key_limits`](affinidi_did_common::key_limits) allows is an error.
fn read(did: &str, doc: &Document) -> Result<Resolution, TspError> {
    let keys =
        DocumentKeys::new(doc).map_err(|e| TspError::DidResolution(format!("{did}: {e}")))?;
    let signing_key =
        first_public_key(&keys, &doc.authentication, ED25519_PUB).ok_or_else(|| {
            TspError::DidResolution(format!(
                "{did}: no Ed25519 authentication key in DID document"
            ))
        })?;

    let encryption_key =
        first_public_key(&keys, &doc.key_agreement, X25519_PUB).ok_or_else(|| {
            TspError::DidResolution(format!("{did}: no X25519 keyAgreement key in DID document"))
        })?;

    let services = tsp_endpoints(doc);
    Ok(Resolution {
        vid: ResolvedVid {
            id: did.to_string(),
            signing_key,
            encryption_key,
            endpoints: services.urls,
            mediators: services.mediators,
        },
        ed25519_keys: ed25519_keys_of(&keys),
    })
}

/// Every Ed25519 key under `authentication`, in document order, each once.
fn ed25519_keys_of(keys: &DocumentKeys<'_>) -> Vec<[u8; 32]> {
    let mut found: Vec<[u8; 32]> = Vec::new();
    for (_, key) in keys.listed(&keys.document().authentication) {
        if key.0 == ED25519_PUB
            && let Ok(key) = <[u8; 32]>::try_from(key.1.as_slice())
            && !found.contains(&key)
        {
            found.push(key);
        }
    }
    found
}

/// First key in `relationships` that decodes to the given multicodec, as 32 raw bytes.
fn first_public_key<'a>(
    keys: &DocumentKeys<'a>,
    relationships: &'a [VerificationRelationship],
    codec: u64,
) -> Option<[u8; 32]> {
    keys.listed(relationships)
        .find(|(_, key)| key.0 == codec)
        .and_then(|(_, key)| <[u8; 32]>::try_from(key.1.as_slice()).ok())
}

/// Every `TSPTransport` `serviceEndpoint` in the document, split by what it
/// actually names: a transport URL, or the DID of the mediator that carries this
/// VID's traffic.
#[derive(Debug, Default)]
struct TspServices {
    /// HTTP-family URLs a sender can connect to directly.
    urls: Vec<Url>,
    /// DIDs naming a mediator; the transport URL is in *that* document.
    mediators: Vec<String>,
}

/// Split the `TSPTransport` service endpoints of `doc` into transport URLs and
/// mediator DIDs.
///
/// The scheme test is the point of this function. `did:` is a perfectly valid
/// URL scheme, so `Url::parse("did:webvh:…")` succeeds and a DID-valued endpoint
/// used to arrive in `endpoints` indistinguishable from a real transport URL —
/// and then travelled all the way to the HTTP client, which failed to build a
/// request from it. A DID here is legitimate data (it says "I am mediated"), so
/// it is kept, just not as something to connect to.
///
/// Only the HTTP family is admitted as a URL: `/inbound` is appended to these,
/// and any other scheme is something this library has no delivery rule for.
fn tsp_endpoints(doc: &Document) -> TspServices {
    let mut out = TspServices::default();
    for uri in doc
        .service
        .iter()
        .filter(|service| service.type_.iter().any(|t| t == TSP_SERVICE_TYPE))
        .flat_map(|service| service.service_endpoint.get_uris())
    {
        // `Endpoint::Map` yields JSON-serialized strings (quoted); strip quotes.
        let uri = uri.trim_matches('"');
        if uri.starts_with("did:") {
            out.mediators.push(uri.to_string());
            continue;
        }
        if let Ok(url) = Url::parse(uri)
            && matches!(url.scheme(), "http" | "https" | "ws" | "wss")
        {
            out.urls.push(url);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vid::PrivateVid;
    use affinidi_encoding::encode_multikey;

    fn extract_vid(did: &str, doc: &Document) -> Result<ResolvedVid, TspError> {
        read(did, doc).map(|resolution| resolution.vid)
    }

    #[test]
    fn every_listed_ed25519_key_is_read_once_and_in_order() {
        let did = "did:web:keys.example";
        let id = |n: u8| format!("{did}#k{n}");
        let method = |n: u8, codec: u64, key: u8| {
            serde_json::json!({"id": id(n), "type": "Multikey", "controller": did,
                "publicKeyMultibase": encode_multikey(codec, &[key; 32])})
        };
        let doc: Document = serde_json::from_value(serde_json::json!({
            "id": did,
            // `k4` is `k2`'s key again, and `k3` is not for authentication.
            "verificationMethod": [method(1, ED25519_PUB, 1), method(2, ED25519_PUB, 2),
                method(3, ED25519_PUB, 3), method(4, ED25519_PUB, 2), method(5, X25519_PUB, 5)],
            "authentication": [id(2), id(1), id(4), id(1)],
            "assertionMethod": [id(3)],
            "keyAgreement": [id(5)],
        }))
        .unwrap();
        let resolution = read(did, &doc).unwrap();
        assert_eq!(resolution.vid.signing_key, [2; 32]);
        assert_eq!(resolution.ed25519_keys, [[2; 32], [1; 32]]);
    }

    /// Build a DID document JSON for `did` advertising `vid`'s public keys
    /// (as Multikey verification methods) and an optional TSP endpoint.
    fn did_doc_json(did: &str, vid: &PrivateVid, tsp_endpoint: Option<&str>) -> String {
        did_doc_json_multi(did, vid, tsp_endpoint.as_slice())
    }

    /// As [`did_doc_json`], but with any number of `TSPTransport` services — the
    /// document order of `tsp_endpoints` is what the splitting tests assert on.
    fn did_doc_json_multi(did: &str, vid: &PrivateVid, tsp_endpoints: &[&str]) -> String {
        let ed = encode_multikey(ED25519_PUB, &vid.verifying_key);
        let x = encode_multikey(X25519_PUB, &vid.encryption_key);
        let service = if tsp_endpoints.is_empty() {
            String::new()
        } else {
            let entries = tsp_endpoints
                .iter()
                .enumerate()
                .map(|(i, url)| {
                    format!(
                        r#"{{"id":"{did}#tsp-{i}","type":"TSPTransport","serviceEndpoint":"{url}"}}"#
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(r#","service":[{entries}]"#)
        };
        format!(
            r#"{{
              "id":"{did}",
              "verificationMethod":[
                {{"id":"{did}#key-1","type":"Multikey","controller":"{did}","publicKeyMultibase":"{ed}"}},
                {{"id":"{did}#key-2","type":"Multikey","controller":"{did}","publicKeyMultibase":"{x}"}}
              ],
              "authentication":["{did}#key-1"],
              "keyAgreement":["{did}#key-2"]
              {service}
            }}"#
        )
    }

    /// About 1 MiB, with one long key listed as often as fits, or as many
    /// different long keys as fit.
    #[test]
    fn a_document_that_lists_too_many_keys_is_refused_at_once() {
        let did = "did:web:many.example";
        let key = "z".to_string() + &"2".repeat(affinidi_encoding::MAX_MULTIKEY_LEN - 1);
        for (methods, times) in [(1, 10_000), (125, 1)] {
            let vm = |i| {
                serde_json::json!({"id": format!("{did}#k{i}"), "type": "Multikey",
                                   "controller": did, "publicKeyMultibase": key})
            };
            let list: Vec<_> = (0..methods * times)
                .map(|i| format!("{did}#k{}", i % methods))
                .collect();
            let doc: Document = serde_json::from_value(serde_json::json!({
                "id": did,
                "verificationMethod": (0..methods).map(vm).collect::<Vec<_>>(),
                "authentication": list, "keyAgreement": list, "assertionMethod": list,
            }))
            .unwrap();
            let start = std::time::Instant::now();
            let refused = |e: TspError| assert!(e.to_string().contains("limit of"), "{e}");
            refused(extract_vid(did, &doc).unwrap_err());
            let took = start.elapsed();
            assert!(took < std::time::Duration::from_secs(10), "{took:?}");
        }
    }

    /// The most work a document within the limits asks for: 8 keys as long as
    /// the decoder takes and 56 others in each list, all different, and none
    /// that ends the search.
    #[test]
    fn the_largest_document_allowed_is_read_fast() {
        let did = "did:web:large.example";
        let mut methods = Vec::new();
        let mut lists = Vec::new();
        for list in 0..3u8 {
            let mut entries = Vec::new();
            for i in 0..64u8 {
                let key = if i < 8 {
                    "z".to_string() + &"z".repeat(affinidi_encoding::MAX_MULTIKEY_LEN - 1)
                } else {
                    encode_multikey(affinidi_encoding::P521_PUB, &[i; 67])
                };
                let id = format!("{did}#{list}-{i}");
                methods.push(serde_json::json!({"id": id, "type": "Multikey",
                    "controller": did, "publicKeyMultibase": key}));
                entries.push(id);
            }
            lists.push(entries);
        }
        let doc: Document = serde_json::from_value(serde_json::json!({
            "id": did, "verificationMethod": methods, "authentication": lists[0],
            "assertionMethod": lists[1], "keyAgreement": lists[2],
        }))
        .unwrap();
        let time = |name: &str, read: &dyn Fn()| {
            let began = std::time::Instant::now();
            read();
            let took = began.elapsed();
            println!("allowed: {name} {took:?}");
            assert!(
                took < std::time::Duration::from_secs(10),
                "{name}: {took:?}"
            );
        };
        time("check", &|| doc.check_key_limits().unwrap());
        time("extract_vid", &|| assert!(extract_vid(did, &doc).is_err()));
    }

    #[test]
    fn extract_vid_reads_keys_and_endpoint() {
        let did = "did:web:alice.example";
        let vid = PrivateVid::generate(did);
        let doc: Document =
            serde_json::from_str(&did_doc_json(did, &vid, Some("https://mediator.example/")))
                .expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert_eq!(resolved.id, did);
        assert_eq!(resolved.signing_key, vid.verifying_key);
        assert_eq!(resolved.encryption_key, vid.encryption_key);
        assert_eq!(resolved.endpoints.len(), 1);
        assert_eq!(resolved.endpoints[0].as_str(), "https://mediator.example/");
    }

    #[test]
    fn extract_vid_without_tsp_service_has_no_endpoints() {
        let did = "did:web:bob.example";
        let vid = PrivateVid::generate(did);
        let doc: Document =
            serde_json::from_str(&did_doc_json(did, &vid, None)).expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");
        assert!(resolved.endpoints.is_empty());
        assert_eq!(resolved.signing_key, vid.verifying_key);
    }

    /// The production shape this split exists for: a persona document whose
    /// `#tsp` service names its **mediator by DID**, not a URL. `did:` parses as
    /// a URL (scheme `did`, cannot-be-a-base), so before the scheme test this
    /// landed in `endpoints` and was handed to the HTTP client verbatim.
    #[test]
    fn a_did_valued_tsp_endpoint_is_a_mediator_not_an_endpoint() {
        let did = "did:web:persona.example";
        let mediator = "did:webvh:QmbHZC8JUpUD1XrdEcNiAPTxke4WpDyBPjjigPpEwYZiq5:dids.firstperson.dev:firstperson-mediator";
        let vid = PrivateVid::generate(did);
        let doc: Document =
            serde_json::from_str(&did_doc_json(did, &vid, Some(mediator))).expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert!(
            resolved.endpoints.is_empty(),
            "a DID is not a transport URL and must not appear as one"
        );
        assert_eq!(resolved.mediators, vec![mediator.to_string()]);
        assert!(
            resolved.advertises_tsp(),
            "a mediated VID still advertises TSP — dropping the DID silently would read as 'no TSP'"
        );
    }

    /// A document may publish both; each lands in its own bucket, in document
    /// order.
    #[test]
    fn urls_and_mediator_dids_are_split_not_merged() {
        let did = "did:web:both.example";
        let vid = PrivateVid::generate(did);
        let doc: Document = serde_json::from_str(&did_doc_json_multi(
            did,
            &vid,
            &["did:web:mediator.example", "https://direct.example/v1"],
        ))
        .expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert_eq!(
            resolved
                .endpoints
                .iter()
                .map(Url::as_str)
                .collect::<Vec<_>>(),
            vec!["https://direct.example/v1"]
        );
        assert_eq!(
            resolved.mediators,
            vec!["did:web:mediator.example".to_string()]
        );
    }

    /// Neither a DID nor an HTTP-family URL: no delivery rule, so it is dropped
    /// rather than passed on as an endpoint the transport would choke on.
    #[test]
    fn a_non_http_non_did_endpoint_is_dropped() {
        let did = "did:web:odd.example";
        let vid = PrivateVid::generate(did);
        let doc: Document =
            serde_json::from_str(&did_doc_json(did, &vid, Some("mailto:ops@odd.example")))
                .expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert!(resolved.endpoints.is_empty());
        assert!(resolved.mediators.is_empty());
        assert!(!resolved.advertises_tsp());
    }

    /// `ws://` is admitted alongside `http(s)://` — the mediator's own DID
    /// document advertises a WebSocket transport next to its HTTP one.
    #[test]
    fn websocket_endpoints_are_transport_urls() {
        let did = "did:web:ws.example";
        let vid = PrivateVid::generate(did);
        let doc: Document = serde_json::from_str(&did_doc_json(
            did,
            &vid,
            Some("wss://ws.example/mediator/v1/ws"),
        ))
        .expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert_eq!(resolved.endpoints.len(), 1);
        assert!(resolved.mediators.is_empty());
    }

    #[test]
    fn extract_vid_errors_without_key_agreement() {
        let did = "did:web:carol.example";
        let vid = PrivateVid::generate(did);
        let ed = encode_multikey(ED25519_PUB, &vid.verifying_key);
        // Only an authentication key, no keyAgreement.
        let json = format!(
            r#"{{"id":"{did}",
                 "verificationMethod":[{{"id":"{did}#key-1","type":"Multikey","controller":"{did}","publicKeyMultibase":"{ed}"}}],
                 "authentication":["{did}#key-1"]}}"#
        );
        let doc: Document = serde_json::from_str(&json).expect("doc parses");
        assert!(matches!(
            extract_vid(did, &doc),
            Err(TspError::DidResolution(_))
        ));
    }

    #[test]
    fn cache_serves_sync_resolve_after_async() {
        // Pure cache behaviour without a live DIDCacheClient: insert directly.
        let did = "did:web:dave.example";
        let vid = PrivateVid::generate(did).to_resolved();
        let cache: RwLock<HashMap<String, ResolvedVid>> = RwLock::new(HashMap::new());
        cache.write().unwrap().insert(did.to_string(), vid.clone());

        // Mirrors the VidResolver::resolve cache read.
        let got = cache.read().unwrap().get(did).cloned();
        assert_eq!(got.unwrap().id, did);
    }

    /// End-to-end against a real `DIDCacheClient`, resolving a `did:key`
    /// (resolved locally, no network) to exercise the async path and the real
    /// `Document` decode. `did:key` carries the Ed25519 key in `authentication`
    /// and derives the X25519 `keyAgreement` key from it.
    #[tokio::test]
    async fn resolve_did_key_end_to_end() {
        use affinidi_did_resolver_cache_sdk::DIDCacheClient;
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;

        let vid = PrivateVid::generate("placeholder");
        let did = format!(
            "did:key:{}",
            encode_multikey(ED25519_PUB, &vid.verifying_key)
        );

        let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("client builds");
        let resolver = DidVidResolver::new(client);

        let resolved = resolver.resolve_did(&did).await.expect("resolves did:key");
        assert_eq!(resolved.signing_key, vid.verifying_key);
        // did:key has no TSP service entry.
        assert!(resolved.endpoints.is_empty());

        // The synchronous trait now serves the cached result.
        assert!(VidResolver::resolve(&resolver, &did).is_ok());
    }
}
