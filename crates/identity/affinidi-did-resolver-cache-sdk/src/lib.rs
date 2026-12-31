/*!
DID Universal Resolver Cache Client SDK

Used to easily connect to the DID Universal Resolver Cache.

# Crate features
As this crate can be used either natively or in a WASM environment, the following features are available:
* **local**
  * **default** - Enables the local mode of the SDK. This is the default mode.
* **network**
    * Enables the network mode of the SDK. This mode requires a run-time service address to connect to.
    * This feature is NOT supported in a WASM environment. Will cause a compile error if used in WASM.
*/

#[cfg(all(feature = "network", target_arch = "wasm32"))]
compile_error!("The 'network' feature is not supported on wasm32 targets");

use affinidi_did_common::{DID, Document};
#[cfg(feature = "network")]
use affinidi_task_utils::{CancellationToken, HealthRegistry, TaskSupervisor};
use config::DIDCacheConfig;
use errors::DIDCacheError;
use highway::{HighwayHash, HighwayHasher};
use moka::{Expiry, future::Cache};
#[cfg(feature = "network")]
use networking::{
    WSRequest,
    network::{ConnectionSignal, NetworkTask, WSCommands},
};

#[cfg(feature = "network")]
pub use affinidi_task_utils::{ComponentHealth, ComponentState};
#[cfg(feature = "network")]
pub use networking::ConnectionState;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};
use std::{fmt, time::Duration};
#[cfg(feature = "network")]
use tokio::sync::{Mutex, mpsc, watch};
use tracing::{debug, warn};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::*;

#[cfg(feature = "agent-names")]
pub mod agent_names;
pub mod config;
mod did_size;
pub mod errors;
#[cfg(feature = "network")]
pub mod networking;
mod resolver;
mod single_flight;

// Re-export resolver traits and network resolver implementations
pub use affinidi_did_resolver_traits::{
    AsyncResolver, MethodName, Resolution, Resolver, ResolverError, VersionedResolution,
};
pub use resolver::network_resolvers;

/// DID Methods supported by the DID Universal Resolver Cache
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[wasm_bindgen]
pub enum DIDMethod {
    ETHR,
    JWK,
    KEY,
    PEER,
    PKH,
    WEB,
    WEBVH,
    CHEQD,
    SCID,
    EBSI,
    EXAMPLE,
    /// A DID method with no built-in support — resolved only if a custom
    /// resolver has been registered for it (see [`DIDCacheClient::set_resolver`]).
    /// The concrete method name is preserved in [`ResolveResponse::did`].
    OTHER,
}

/// Helper function to convert a DIDMethod to a string
impl fmt::Display for DIDMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DIDMethod::ETHR => write!(f, "ethr"),
            DIDMethod::JWK => write!(f, "jwk"),
            DIDMethod::KEY => write!(f, "key"),
            DIDMethod::PEER => write!(f, "peer"),
            DIDMethod::PKH => write!(f, "pkh"),
            DIDMethod::WEB => write!(f, "web"),
            DIDMethod::WEBVH => write!(f, "webvh"),
            DIDMethod::CHEQD => write!(f, "cheqd"),
            DIDMethod::SCID => write!(f, "scid"),
            DIDMethod::EBSI => write!(f, "ebsi"),
            DIDMethod::EXAMPLE => write!(f, "example"),
            DIDMethod::OTHER => write!(f, "other"),
        }
    }
}

/// Helper function to convert a string to a DIDMethod
impl TryFrom<String> for DIDMethod {
    type Error = DIDCacheError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.as_str().try_into()
    }
}

impl TryFrom<&str> for DIDMethod {
    type Error = DIDCacheError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value.to_lowercase().as_str() {
            "ethr" => Ok(DIDMethod::ETHR),
            "jwk" => Ok(DIDMethod::JWK),
            "key" => Ok(DIDMethod::KEY),
            "peer" => Ok(DIDMethod::PEER),
            "pkh" => Ok(DIDMethod::PKH),
            "web" => Ok(DIDMethod::WEB),
            "webvh" => Ok(DIDMethod::WEBVH),
            "cheqd" => Ok(DIDMethod::CHEQD),
            "scid" => Ok(DIDMethod::SCID),
            "ebsi" => Ok(DIDMethod::EBSI),
            #[cfg(feature = "did_example")]
            "example" => Ok(DIDMethod::EXAMPLE),
            _ => Err(DIDCacheError::UnsupportedMethod(value.to_string())),
        }
    }
}

impl DIDMethod {
    /// Returns `true` for DID methods whose documents are fetched from external
    /// infrastructure and can change over time (web, webvh, cheqd, scid, ebsi).
    ///
    /// Returns `false` for deterministic methods where the document is derived
    /// entirely from the DID string itself (key, peer, jwk, ethr, pkh, example).
    ///
    /// A custom (`OTHER`) method is treated as **mutable** — its resolver may
    /// fetch from external infrastructure, so the cached document is given the
    /// mutable TTL rather than being kept forever.
    pub fn is_mutable(&self) -> bool {
        matches!(
            self,
            DIDMethod::WEB
                | DIDMethod::WEBVH
                | DIDMethod::CHEQD
                | DIDMethod::SCID
                | DIDMethod::EBSI
                | DIDMethod::OTHER
        )
    }
}

/// The result of resolving an identifier.
///
/// `#[non_exhaustive]`: build via [`ResolveResponse::new`] rather than a struct
/// literal. Fields stay public for reads.
///
/// This is a *returned* type — callers read it, they do not normally construct
/// one — so sealing it costs nothing in practice and buys the ability to report
/// more about a resolution later without a breaking release. Per
/// [ADR 0003](https://github.com/affinidi/affinidi-tdk-rs/blob/main/docs/adr/0003-public-api-semver-policy.md),
/// new fields on a sealed struct are additive.
#[derive(Debug)]
#[non_exhaustive]
pub struct ResolveResponse {
    /// The identifier that was resolved. For [`DIDCacheClient::resolve_any`]
    /// given an agent name, this is the **DID the name resolved to**, not the
    /// name.
    pub did: String,
    /// The DID method of [`Self::did`].
    pub method: DIDMethod,
    /// HighwayHash128 of [`Self::did`] — the document cache key.
    pub did_hash: [u64; 2],
    /// The resolved DID Document.
    pub doc: Document,
    /// Whether the document came from cache rather than a fresh resolution.
    pub cache_hit: bool,
    /// A **verified** human-facing shortcut for [`Self::did`], when one is
    /// known. `None` means no shortcut was verified — which includes the case
    /// where none was looked for. Read it through [`Self::display_name`] rather
    /// than branching on it.
    pub shortcut: Option<DidShortcut>,
}

impl ResolveResponse {
    /// Assemble a response with no shortcut.
    ///
    /// The construction path for a `#[non_exhaustive]` struct. Mainly useful to
    /// consumers building a fixture or a mock resolver; the client returns these
    /// itself in normal use.
    pub fn new(
        did: String,
        method: DIDMethod,
        did_hash: [u64; 2],
        doc: Document,
        cache_hit: bool,
    ) -> Self {
        Self {
            did,
            method,
            did_hash,
            doc,
            cache_hit,
            shortcut: None,
        }
    }

    /// Attach a verified shortcut.
    ///
    /// Separate from [`Self::new`] so adding shortcut support did not break the
    /// existing construction sites. The caller is asserting the shortcut has
    /// been **verified** to belong to this DID — see [`DidShortcut`].
    #[must_use]
    pub fn with_shortcut(mut self, shortcut: DidShortcut) -> Self {
        self.shortcut = Some(shortcut);
        self
    }

    /// What to show a human for this DID: the verified shortcut's label when
    /// there is one, otherwise the DID itself.
    ///
    /// This is the call display code should make. It cannot show an unverified
    /// name, because [`Self::shortcut`] is only ever populated after
    /// verification — so a UI that routes every DID through here degrades to the
    /// full DID rather than to a spoofable one.
    ///
    /// ```no_run
    /// # use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// # let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build()).await?;
    /// let resolved = client.resolve("did:webvh:QmScid:example.com").await?;
    /// println!("{}", resolved.display_name()); // "example.com/@alice", or the DID
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn display_name(&self) -> &str {
        self.shortcut
            .as_ref()
            .map_or(self.did.as_str(), DidShortcut::label)
    }
}

/// A verified human-facing shortcut standing in for a DID.
///
/// Agent names (`example.com/@alice`) are the only kind today. The enum is
/// `#[non_exhaustive]` so further shortcut schemes can be added without a
/// breaking release — a caller that matches on it must carry a wildcard arm,
/// and one that only wants something printable should use
/// [`ResolveResponse::display_name`] and never match at all.
///
/// A value of this type is a claim that verification **already happened**.
/// Constructing one from an unverified source (a document's `alsoKnownAs`, say)
/// defeats the guarantee [`ResolveResponse::display_name`] rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DidShortcut {
    /// A verified agent name, in its scheme-less spelling
    /// (`example.com/@alice`).
    AgentName(String),
}

impl DidShortcut {
    /// The label to display.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            DidShortcut::AgentName(name) => name,
        }
    }

    /// A stable identifier for the kind of shortcut, for logs and metrics.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            DidShortcut::AgentName(_) => "agent-name",
        }
    }
}

impl std::fmt::Display for DidShortcut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// How many bytes of document one unit of cache weight stands for: the byte
/// budget shared out over the entry capacity, so an entry of average size for
/// the budget weighs one.
fn cache_weight_unit(capacity: u32, max_bytes: u64) -> u64 {
    (max_bytes / u64::from(capacity.max(1))).max(1)
}

/// The approximate size of a document: the length of its JSON serialisation,
/// counted without building it.
fn document_size(doc: &Document) -> u64 {
    struct Count(u64);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // Serialising a `Document` to a writer that cannot fail does not fail;
    // were it to, the count so far still weighs the entry.
    let _ = serde_json::to_writer(&mut count, doc);
    count.0
}

/// A document's weight in the cache: one per `unit` bytes, at least one.
fn document_weight(doc: &Document, unit: u64) -> u32 {
    u32::try_from(document_size(doc).div_ceil(unit).max(1)).unwrap_or(u32::MAX)
}

/// The longest a resolved `did:scid` document is cached, whatever the
/// configured TTL (VTI-KEY-162, VTI-KEY-134: at most 24 hours).
const SCID_MAX_VALIDITY: Duration = Duration::from_secs(24 * 60 * 60);

/// Per-entry expiry policy for the DID document cache.
///
/// - **Immutable methods** (key, peer, jwk, ethr, pkh): no expiry — entries
///   stay cached until evicted by capacity pressure.
/// - **Mutable methods** (web, webvh, cheqd, scid, ebsi): expire after `mutable_ttl`
///   so that updated documents are eventually re-fetched.
struct DIDExpiry {
    mutable_ttl: Duration,
}

impl Expiry<[u64; 2], Document> for DIDExpiry {
    fn expire_after_create(
        &self,
        _key: &[u64; 2],
        value: &Document,
        _created_at: std::time::Instant,
    ) -> Option<Duration> {
        // Extract the method name from "did:<method>:..."
        // A method this enum does not model is treated as mutable. Its
        // resolver may fetch from external infrastructure that changes, and
        // caching such a document forever is the worse failure: it would never
        // pick up a key rotation. `try_from` returns `Err` rather than `OTHER`
        // for an unknown method, so without this an unmodelled method — every
        // custom-registered resolver, and did:webs — got no expiry at all.
        //
        // The expiry is read from the document's `id`. `DIDCacheClient` does
        // not cache a document whose `id` would give a mutable DID no expiry
        // (see `cacheable`).
        let id = value.id.as_str();
        if id.starts_with("did:scid:") {
            // A did:scid key state is trusted for key-role decisions for at
            // most a day without being fetched again (VTI-KEY-162 bounds a
            // first-contact resolution by VTI-KEY-134), however long the
            // configured cache TTL: an abandoned former host must not be able
            // to have a snapshot it served kept in use indefinitely.
            Some(self.mutable_ttl.min(SCID_MAX_VALIDITY))
        } else if is_mutable_did(id) {
            Some(self.mutable_ttl)
        } else {
            None // no expiry — evicted only by capacity
        }
    }
}

// ***************************************************************************

/// [DIDCacheClient] is how you interact with the DID Universal Resolver Cache
/// config: Configuration for the SDK
/// cache: Local cache for resolved DIDs
/// network_task: OPTIONAL: Task to handle network requests
/// network_rx: OPTIONAL: Channel to listen for responses from the network task
#[wasm_bindgen(getter_with_clone)]
pub struct DIDCacheClient {
    config: DIDCacheConfig,
    cache: Cache<[u64; 2], Document>,
    /// The version of a cached document, for a DID method that numbers them.
    /// Says nothing once the document has left `cache`.
    versions: Cache<[u64; 2], u64>,
    #[cfg(feature = "network")]
    network_task_tx: Option<mpsc::Sender<WSCommands>>,
    /// The connection state the network task publishes (see
    /// [`DIDCacheClient::connection_state`]).
    #[cfg(feature = "network")]
    network_signal: Option<Arc<ConnectionSignal>>,
    /// Shutdown token for the supervised network task; cancelling it stops
    /// the task (see [`DIDCacheClient::stop`]).
    #[cfg(feature = "network")]
    network_shutdown: Option<CancellationToken>,
    /// Health registry of the supervised network task, for observing its
    /// lifecycle (see [`DIDCacheClient::network_health`]).
    #[cfg(feature = "network")]
    network_health: Option<HealthRegistry>,
    #[cfg(feature = "did_example")]
    did_example_cache: did_example::DiDExampleCache,
    resolvers: Arc<HashMap<MethodName, VecDeque<Box<dyn AsyncResolver>>>>,
    /// Agent name -> DID mappings. Deliberately a *separate* cache from the
    /// document cache: the mapping is a web redirect and is therefore always
    /// mutable, so it always carries a TTL, whereas `DIDExpiry` would derive
    /// "no expiry" from an immutable resolved DID. See `agent_names`.
    #[cfg(feature = "agent-names")]
    agent_name_cache: Cache<[u64; 2], String>,
    #[cfg(feature = "agent-names")]
    agent_name_resolvers: Arc<Vec<Box<dyn ::agent_names::AgentNameResolver>>>,
    /// Single-flight map for the name -> DID step, mirroring `inflight`.
    ///
    /// Deliberately separate from `inflight` rather than shared: the two key
    /// spaces are different (a hashed agent name vs a hashed DID), and keeping
    /// them apart means a hash collision between the two can never make one
    /// wait on the other.
    #[cfg(feature = "agent-names")]
    agent_name_inflight: Arc<single_flight::InflightMap>,
    /// Single-flight map: concurrent cache misses for the same DID share one
    /// underlying resolution — its document on success, its error on failure.
    /// See `single_flight`. By the DID URL as given, not by `cache_key`: one
    /// did:scid with two sources is two resolutions, and neither waits for, or
    /// fails with, the other.
    inflight: Arc<single_flight::InflightMap>,
    /// Where each did:scid SCID's log was last found and the latest version
    /// verified for it, shared with the did:scid resolver.
    #[cfg(feature = "did-scid")]
    scid_sources: Arc<network_resolvers::ScidSourceBook>,
    /// The latest did:webvh log version verified from the cache server, per
    /// SCID. A later answer whose log is behind it, or forks from it, is
    /// refused.
    #[cfg(all(feature = "network", feature = "did-webvh"))]
    webvh_versions: Arc<networking::WebvhVersionFloor>,
}

impl Clone for DIDCacheClient {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            cache: self.cache.clone(),
            versions: self.versions.clone(),
            #[cfg(feature = "network")]
            network_task_tx: self.network_task_tx.clone(),
            #[cfg(feature = "network")]
            network_signal: self.network_signal.clone(),
            #[cfg(feature = "network")]
            network_shutdown: self.network_shutdown.clone(),
            #[cfg(feature = "network")]
            network_health: self.network_health.clone(),
            #[cfg(feature = "did_example")]
            did_example_cache: self.did_example_cache.clone(),
            resolvers: self.resolvers.clone(),
            #[cfg(feature = "agent-names")]
            agent_name_cache: self.agent_name_cache.clone(),
            #[cfg(feature = "agent-names")]
            agent_name_resolvers: self.agent_name_resolvers.clone(),
            #[cfg(feature = "agent-names")]
            agent_name_inflight: self.agent_name_inflight.clone(),
            inflight: self.inflight.clone(),
            #[cfg(feature = "did-scid")]
            scid_sources: self.scid_sources.clone(),
            #[cfg(all(feature = "network", feature = "did-webvh"))]
            webvh_versions: self.webvh_versions.clone(),
        }
    }
}

/// Methods network mode never asks the cache server for. They are resolved with
/// this client's own resolver, or reported as unsupported when the client was
/// built without it.
///
/// - key, peer, jwk, ethr, pkh: the document is derived from the DID itself,
///   exactly and offline, so a server answer could only be worse.
/// - scid, webs: local resolution verifies a log (and, for did:scid, refuses a
///   copy older than one already verified) that the cache server does not send,
///   so its answer cannot be checked the same way.
///
/// did:webvh is not listed: the server sends its log, which is verified (see
/// `verify_network_response`), and an answer without the log is resolved
/// locally.
#[cfg(feature = "network")]
fn resolved_locally_in_network_mode(method: &MethodName) -> bool {
    matches!(
        method,
        MethodName::Key
            | MethodName::Peer
            | MethodName::Jwk
            | MethodName::Ethr
            | MethodName::Pkh
            | MethodName::Scid
            | MethodName::Webs
    )
}

/// Warn once, at construction, when the cache server is reached over plain
/// `ws://` on a host other than this machine: did:web and similar answers are
/// only as trustworthy as the connection that carried them.
#[cfg(feature = "network")]
fn warn_on_plain_remote_websocket(address: &str) {
    if plain_remote_websocket(address) {
        warn!(
            "The cache server address {address} uses ws:// to a host other than this machine; \
             use wss:// so the server's answers cannot be altered on the way"
        );
    }
}

#[cfg(feature = "network")]
fn plain_remote_websocket(address: &str) -> bool {
    let Ok(url) = url::Url::parse(address) else {
        return false;
    };
    if url.scheme() != "ws" {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(domain)) => !domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => !ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => !ip.is_loopback(),
        None => false,
    }
}

/// Whether a document for `did` gets the mutable-method TTL. A method this
/// crate does not model counts as mutable (see `DIDExpiry`).
fn is_mutable_did(did: &str) -> bool {
    did.split(':')
        .nth(1)
        .is_none_or(|m| DIDMethod::try_from(m).map_or(true, |m| m.is_mutable()))
}

/// How many cached documents' versions are remembered.
const MAX_VERSIONS: u64 = 100_000;

/// A resolved document, where it came from and its version, if known.
type Resolved = (Document, Origin, Option<u64>);

/// Where a resolved document came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    /// This client's own resolver.
    Local,
    /// The cache server, after `verify_network_response`.
    #[cfg_attr(not(feature = "network"), allow(dead_code))]
    Server,
}

/// Refuse a document that lists more keys than a reader has to accept
/// ([`Document::check_key_limits`]).
fn check_keys(did: &str, doc: &Document) -> Result<(), DIDCacheError> {
    doc.check_key_limits()
        .map_err(|e| DIDCacheError::DIDError(format!("{did}: {e}")))
}

/// Whether a resolved document goes into the cache.
///
/// `DIDExpiry` gives a document whose `id` names an immutable method no
/// expiry, so it is not cached when:
/// - the DID resolved is mutable (the document would outlive the TTL its DID
///   is meant to have), or
/// - it came from the cache server: only a document this client derived
///   itself is kept for good.
pub(crate) fn cacheable(did: &str, doc: &Document, origin: Origin) -> bool {
    let immutable_entry = !is_mutable_did(doc.id.as_str());
    let cacheable = !immutable_entry || (!is_mutable_did(did) && origin == Origin::Local);
    if !cacheable {
        debug!(
            "not caching the document for {did} ({origin:?}): its id ({}) would give it no expiry",
            doc.id.as_str()
        );
    }
    cacheable
}

impl DIDCacheClient {
    /// Get a mutable reference to the inner resolver map.
    ///
    /// # Panics
    /// Panics if the client has already been cloned (Arc refcount > 1).
    /// All resolver mutations must happen during setup, before the client is shared.
    fn resolvers_mut(&mut self) -> &mut HashMap<MethodName, VecDeque<Box<dyn AsyncResolver>>> {
        Arc::get_mut(&mut self.resolvers)
            .expect("Cannot modify resolvers after DIDCacheClient has been cloned")
    }

    /// Replace all resolvers for a method with a single resolver.
    ///
    /// This is the most common operation — "I want this resolver for this method."
    /// Clears any existing resolvers for the method before inserting.
    ///
    /// `method` is normalised with [`MethodName::canonical`] here and in every
    /// other resolver-chain method, so `MethodName::Other("webs")` (how
    /// did:webs was named before 0.9.0) is the same key as
    /// [`MethodName::Webs`].
    pub fn set_resolver(&mut self, method: MethodName, resolver: Box<dyn AsyncResolver>) {
        let method = method.canonical();
        let map = self.resolvers_mut();
        let deque = map.entry(method).or_default();
        deque.clear();
        deque.push_back(resolver);
    }

    /// Add a resolver to the front of the chain for a method (highest priority).
    ///
    /// Returns `Err` if a resolver with the same `name()` already exists for this method.
    pub fn prepend_resolver(
        &mut self,
        method: MethodName,
        resolver: Box<dyn AsyncResolver>,
    ) -> Result<(), DIDCacheError> {
        let method = method.canonical();
        let name = resolver.name().to_string();
        let map = self.resolvers_mut();
        let deque = map.entry(method.clone()).or_default();
        if deque.iter().any(|r| r.name() == name) {
            return Err(DIDCacheError::DIDError(format!(
                "Resolver '{name}' already registered for method '{method}'"
            )));
        }
        deque.push_front(resolver);
        Ok(())
    }

    /// Add a resolver to the back of the chain for a method (lowest priority / fallback).
    ///
    /// Returns `Err` if a resolver with the same `name()` already exists for this method.
    pub fn append_resolver(
        &mut self,
        method: MethodName,
        resolver: Box<dyn AsyncResolver>,
    ) -> Result<(), DIDCacheError> {
        let method = method.canonical();
        let name = resolver.name().to_string();
        let map = self.resolvers_mut();
        let deque = map.entry(method.clone()).or_default();
        if deque.iter().any(|r| r.name() == name) {
            return Err(DIDCacheError::DIDError(format!(
                "Resolver '{name}' already registered for method '{method}'"
            )));
        }
        deque.push_back(resolver);
        Ok(())
    }

    /// Remove all resolvers for a method.
    pub fn clear_resolvers(&mut self, method: &MethodName) {
        let method = method.clone().canonical();
        self.resolvers_mut().remove(&method);
    }

    /// Remove a resolver at a specific index in a method's chain.
    ///
    /// Returns the removed resolver, or `None` if the index is out of bounds.
    pub fn remove_resolver(
        &mut self,
        method: &MethodName,
        index: usize,
    ) -> Option<Box<dyn AsyncResolver>> {
        let method = method.clone().canonical();
        let map = self.resolvers_mut();
        let deque = map.get_mut(&method)?;
        let removed = deque.remove(index);
        if deque.is_empty() {
            map.remove(&method);
        }
        removed
    }

    /// Find a resolver by name within a method's chain.
    ///
    /// Returns the index if found, suitable for use with `remove_resolver`.
    pub fn find_resolver(&self, method: &MethodName, name: &str) -> Option<usize> {
        self.resolvers
            .get(&method.clone().canonical())?
            .iter()
            .position(|r| r.name() == name)
    }

    /// Front end for resolving a DID
    /// Will check the cache first, and if not found, will resolve the DID
    /// Returns the initial DID, the hashed DID, and the resolved DID Document
    /// NOTE: The DID Document id may be different to the requested DID due to the DID having been updated.
    ///       The original DID should be in the `also_known_as` field of the DID Document.
    ///
    /// When [`resolve_shortcuts`](config::DIDCacheConfigBuilder::with_resolve_shortcuts)
    /// is enabled, the response also carries a verified
    /// [`DidShortcut`] where one could be established, so
    /// [`ResolveResponse::display_name`] yields a human-facing name rather than
    /// the DID. That option is **off by default**: establishing a shortcut costs
    /// a network round-trip to the naming host, which callers that only want a
    /// document should not silently pay.
    pub async fn resolve(&self, did: &str) -> Result<ResolveResponse, DIDCacheError> {
        let response = self.resolve_document(did).await?;

        #[cfg(feature = "agent-names")]
        if self.config.resolve_shortcuts
            && let Some(shortcut) = self.derive_shortcut(&response.did, &response.doc).await
        {
            return Ok(response.with_shortcut(shortcut));
        }

        Ok(response)
    }

    /// Resolve a DID to its document, without attempting any shortcut lookup.
    ///
    /// The shortcut derivation in [`Self::resolve`] is layered on top of this
    /// rather than inside it, so that the verification path — which resolves an
    /// agent name in order to check it points back here — can reach a document
    /// without re-entering shortcut derivation and recursing.
    pub(crate) async fn resolve_document(
        &self,
        did: &str,
    ) -> Result<ResolveResponse, DIDCacheError> {
        let response = self.resolve_held_or_new(did).await?;
        // A resolved document was checked before it was cached. One the caller
        // put into the cache, or loaded as an example, was not.
        if response.cache_hit {
            check_keys(did, &response.doc)?;
        }
        Ok(response)
    }

    async fn resolve_held_or_new(&self, did: &str) -> Result<ResolveResponse, DIDCacheError> {
        let (parsed_did, method, hash) = self.parse_target(did)?;

        #[cfg(feature = "did_example")]
        // Short-circuit for example DIDs
        if matches!(method, DIDMethod::EXAMPLE)
            && let Some(doc) = self.did_example_cache.get(did)
        {
            return Ok(ResolveResponse {
                did: did.to_string(),
                method,
                did_hash: hash,
                doc: doc.clone(),
                cache_hit: true,
                shortcut: None,
            });
        }

        // Check if the DID is in the cache
        if let Some(doc) = self.cache.get(&hash).await {
            debug!("DID cache hit: {}", did);
            Ok(ResolveResponse {
                did: did.to_string(),
                method,
                did_hash: hash,
                doc,
                cache_hit: true,
                shortcut: None,
            })
        } else {
            debug!("DID cache miss: {}", did);
            self.resolve_uncached(did, &parsed_did, &method, hash).await
        }
    }

    /// Resolve `did` again, bypassing this client's cache, and keep the
    /// document found in place of the cached one.
    ///
    /// For a caller with evidence that the cached document is out of date: a
    /// message naming a key it does not list, say, after its sender rotated.
    /// Unlike [`remove`](Self::remove) followed by [`resolve`](Self::resolve),
    /// the cached document stays while the resolution runs, and until it
    /// expires when the resolution fails: a caller acting on what a peer says
    /// must not be a way to take a document away from everyone else. Only when
    /// the DID turns out to be deactivated ([`DIDCacheError::Deactivated`]) is
    /// the cached document removed: its keys are not to be used any more.
    ///
    /// Nor does an older version take its place: for did:webvh and did:webs a
    /// document with a lower version than the cached one is refused with
    /// [`DIDCacheError::OlderVersion`]. A host that lags behind, or answers
    /// with the history as it was, would otherwise bring back a key the DID
    /// has withdrawn.
    ///
    /// Every call is a resolution, so the caller must limit how often a peer
    /// can cause one. A DID whose document derives from the DID itself
    /// (did:key, did:peer) cannot have changed and is resolved as usual.
    /// Where [`answered_by_cache_server`](Self::answered_by_cache_server)
    /// holds, the answer may still come from that server's own cache.
    pub async fn refresh(&self, did: &str) -> Result<ResolveResponse, DIDCacheError> {
        let (parsed_did, method, hash) = self.parse_target(did)?;
        if !is_mutable_did(did) {
            return self.resolve_document(did).await;
        }
        let leadership = loop {
            match single_flight::claim(&self.inflight, DIDCacheClient::hash_did(did)) {
                single_flight::Role::Leader(leadership) => break leadership,
                // Whether that resolution finished or was cancelled does not
                // show, so its answer is not taken for a fresh one; its failure
                // is.
                single_flight::Role::Follower(receiver) => {
                    if let Some(error) = single_flight::follow(receiver).await {
                        return Err(error);
                    }
                }
            }
        };
        match self.resolve_once(did, &parsed_did, &method, hash).await {
            Ok((doc, origin, version)) => {
                if let (Some(found), Some(held)) = (version, self.held_version(did, &hash).await)
                    && found < held
                {
                    warn!("{did}: the document found is version {found}; keeping version {held}");
                    let error = DIDCacheError::OlderVersion {
                        did: did.to_string(),
                        found,
                        held,
                    };
                    leadership.fail(&error);
                    return Err(error);
                }
                if cacheable(did, &doc, origin) {
                    self.keep(hash, doc.clone(), version).await;
                } else {
                    self.cache.remove(&hash).await;
                }
                drop(leadership);
                debug!("DID refreshed: {}", did);
                Ok(ResolveResponse {
                    did: did.to_string(),
                    method,
                    did_hash: hash,
                    doc,
                    cache_hit: false,
                    shortcut: None,
                })
            }
            Err(error) => {
                if matches!(error, DIDCacheError::Deactivated(_)) {
                    self.cache.remove(&hash).await;
                }
                leadership.fail(&error);
                Err(error)
            }
        }
    }

    /// Cache `doc`, whose version is `version`.
    async fn keep(&self, hash: [u64; 2], doc: Document, version: Option<u64>) {
        match version {
            Some(version) => self.versions.insert(hash, version).await,
            None => self.versions.invalidate(&hash).await,
        }
        self.cache.insert(hash, doc).await;
    }

    /// The version of the document cached for `did`, if one is and its version
    /// is known.
    async fn held_version(&self, did: &str, hash: &[u64; 2]) -> Option<u64> {
        if !self.cache.contains_key(hash) {
            return None;
        }
        let kept = self.versions.get(hash).await;
        #[cfg(all(feature = "network", feature = "did-webvh"))]
        let kept = kept.max(self.webvh_versions.number(did));
        #[cfg(not(all(feature = "network", feature = "did-webvh")))]
        let _ = did;
        kept
    }

    /// Whether this client asks a cache server for `did` rather than resolving
    /// it itself. The server keeps a cache of its own, so its answer, even to
    /// [`refresh`](Self::refresh), may be older than the DID's latest
    /// document.
    pub fn answered_by_cache_server(&self, did: &str) -> bool {
        #[cfg(feature = "network")]
        {
            self.config.service_address.is_some()
                && did
                    .parse::<DID>()
                    .is_ok_and(|did| !self.resolves_locally_in_network_mode(&did))
        }
        #[cfg(not(feature = "network"))]
        {
            let _ = did;
            false
        }
    }

    /// How long the document of a DID that can change stays in the cache.
    pub fn cache_ttl(&self) -> Duration {
        Duration::from_secs(self.config.cache_ttl.into())
    }

    /// Check `did`'s size, parse it, and give the method and cache key it
    /// resolves under.
    fn parse_target(&self, did: &str) -> Result<(DID, DIDMethod, [u64; 2]), DIDCacheError> {
        // Size and part-count guards, on the raw string before any decode or
        // parse. With the `ml-dsa` feature one ML-DSA public key the DID
        // carries does not count (see `did_size`).
        did_size::check(
            did,
            self.config.max_did_size_in_bytes,
            self.config.max_did_parts,
        )?;

        // Parse the DID string (validates "did:method:specific-id" format).
        // This decodes each key once, and is what confirms that a key the
        // size guard left uncounted is an ML-DSA key.
        let parsed_did: DID = did
            .parse()
            .map_err(|e| DIDCacheError::DIDError(format!("Failed to parse DID: {e}")))?;

        // Map the parsed method onto the cache's method tag. An unknown method is
        // tagged `OTHER` (rather than rejected) so a registered custom resolver
        // can still handle it; if none is registered, `local_resolve` reports it
        // as unsupported.
        let method: DIDMethod = parsed_did
            .method()
            .to_string()
            .as_str()
            .try_into()
            .unwrap_or(DIDMethod::OTHER);

        Ok((parsed_did, method, DIDCacheClient::cache_key(did)))
    }

    /// Resolve a DID that wasn't in the cache, with single-flight dedup: when
    /// several callers miss on the same DID at once, exactly one performs the
    /// underlying resolution and the rest wait for its outcome. On success the
    /// document is inserted into the cache and the waiters read it from there;
    /// on failure the waiters receive the same error, which is not cached.
    async fn resolve_uncached(
        &self,
        did: &str,
        parsed_did: &DID,
        method: &DIDMethod,
        hash: [u64; 2],
    ) -> Result<ResolveResponse, DIDCacheError> {
        loop {
            match single_flight::claim(&self.inflight, DIDCacheClient::hash_did(did)) {
                single_flight::Role::Follower(receiver) => {
                    let failure = single_flight::follow(receiver).await;
                    if let Some(doc) = self.cache.get(&hash).await {
                        return Ok(ResolveResponse {
                            did: did.to_string(),
                            method: method.clone(),
                            did_hash: hash,
                            doc,
                            cache_hit: true,
                            shortcut: None,
                        });
                    }
                    if let Some(error) = failure {
                        return Err(error);
                    }
                    // The leader was cancelled before finishing. Loop and try
                    // to become the leader ourselves.
                    continue;
                }
                single_flight::Role::Leader(leadership) => {
                    // A prior leader may have populated the cache between our
                    // miss check and acquiring leadership.
                    if let Some(doc) = self.cache.get(&hash).await {
                        return Ok(ResolveResponse {
                            did: did.to_string(),
                            method: method.clone(),
                            did_hash: hash,
                            doc,
                            cache_hit: true,
                            shortcut: None,
                        });
                    }

                    let result = self.resolve_once(did, parsed_did, method, hash).await;
                    match &result {
                        Ok((doc, origin, version)) => {
                            if cacheable(did, doc, *origin) {
                                debug!("DID cached: {}", did);
                                self.keep(hash, doc.clone(), *version).await;
                            }
                            drop(leadership);
                        }
                        Err(error) => leadership.fail(error),
                    }

                    return result.map(|(doc, ..)| ResolveResponse {
                        did: did.to_string(),
                        method: method.clone(),
                        did_hash: hash,
                        doc,
                        cache_hit: false,
                        shortcut: None,
                    });
                }
            }
        }
    }

    /// Perform a single (un-deduplicated) resolution.
    ///
    /// In network mode, a method in [`Self::resolves_locally_in_network_mode`]
    /// is resolved locally without asking the cache server; any other DID is
    /// asked of the server, whose answer is checked by
    /// `verify_network_response`. An answer with nothing to check it against
    /// (a did:webvh document without its log) is resolved locally instead.
    async fn resolve_once(
        &self,
        did: &str,
        parsed_did: &DID,
        method: &DIDMethod,
        hash: [u64; 2],
    ) -> Result<Resolved, DIDCacheError> {
        let _ = (did, hash, method); // some are unused without the `network` feature

        #[cfg(feature = "network")]
        {
            if self.config.service_address.is_some()
                && !self.resolves_locally_in_network_mode(parsed_did)
                && let Some(doc) = self.network_resolve(did, hash).await?
            {
                check_keys(did, &doc)?;
                // The version of a did:webvh answer is in `webvh_versions`.
                return Ok((doc, Origin::Server, None));
            }
            let (doc, version) = self.local_resolve_versioned(parsed_did).await?;
            check_keys(did, &doc)?;
            Ok((doc, Origin::Local, version))
        }

        #[cfg(not(feature = "network"))]
        {
            let (doc, version) = self.local_resolve_versioned(parsed_did).await?;
            check_keys(did, &doc)?;
            Ok((doc, Origin::Local, version))
        }
    }

    /// Whether network mode resolves `did` with this client's own resolver
    /// instead of asking the cache server: its method is one whose server
    /// answer cannot be checked as local resolution checks it.
    ///
    /// This holds whether or not a resolver for the method is registered. A
    /// client built without the method's feature reports it as unsupported, as
    /// local mode does, rather than taking the server's unchecked answer.
    #[cfg(feature = "network")]
    pub(crate) fn resolves_locally_in_network_mode(&self, did: &DID) -> bool {
        resolved_locally_in_network_mode(&MethodName::from(&did.method()))
    }

    /// If you want to interact directly with the DID Document cache
    /// This will return a clone of the cache (the clone is cheap, and the cache is shared)
    /// For example, accessing cache statistics or manually inserting a DID Document
    ///
    /// The cache is weighed (see
    /// [`with_cache_max_bytes`](config::DIDCacheConfigBuilder::with_cache_max_bytes)):
    /// `entry_count` counts documents, `weighted_size` their weight.
    pub fn get_cache(&self) -> Cache<[u64; 2], Document> {
        self.cache.clone()
    }

    /// Stops the network task if it is running and removes any resources.
    ///
    /// Cancels the supervisor's shutdown token, which aborts the network task
    /// and marks it `Stopped` (no restart). This is safe to call from either
    /// a sync or async context — unlike the previous `blocking_send`, which
    /// could panic when called from within a tokio runtime.
    #[cfg(feature = "network")]
    pub fn stop(&self) {
        if let Some(shutdown) = self.network_shutdown.as_ref() {
            shutdown.cancel();
        }
        // The supervisor may abort the task before it publishes this itself.
        if let Some(signal) = self.network_signal.as_ref() {
            signal.set(ConnectionState::Stopped);
        }
    }

    /// The connection to the cache server, or `None` when the SDK is running
    /// in local mode.
    ///
    /// The returned receiver sees every change of state: each drop
    /// ([`ConnectionState::Disconnected`]), each reconnect
    /// ([`ConnectionState::Connected`], with a new `epoch`) and the end
    /// ([`ConnectionState::Stopped`]). Use
    /// [`watch::Receiver::changed`] to wait for the next change, or
    /// [`watch::Receiver::borrow`] to read the current one. Each call returns
    /// a new receiver.
    ///
    /// [`Self::network_health`] reports whether the network *task* is running;
    /// this reports whether it is *connected*.
    #[cfg(feature = "network")]
    pub fn connection_state(&self) -> Option<watch::Receiver<ConnectionState>> {
        self.network_signal
            .as_ref()
            .map(|signal| signal.subscribe())
    }

    /// Current health of the supervised network task, or `None` when the SDK
    /// is running in local mode (no network task). Lets callers observe a
    /// network task that is restarting/degraded vs. running normally.
    #[cfg(feature = "network")]
    pub fn network_health(&self) -> Option<ComponentHealth> {
        self.network_health
            .as_ref()?
            .get("did_cache_network")
            .map(|h| h.clone())
    }

    /// Removes the specified DID from the cache
    /// Returns the removed DID Document if it was in the cache, or None if it was not
    pub async fn remove(&self, did: &str) -> Option<Document> {
        let hash = DIDCacheClient::cache_key(did);
        self.versions.invalidate(&hash).await;
        self.cache.remove(&hash).await
    }

    /// Add a DID Document to the cache manually
    ///
    /// One that lists more keys than [`affinidi_did_common::key_limits`] allows
    /// is not added, as none is taken from a resolution.
    pub async fn add_did_document(&mut self, did: &str, doc: Document) {
        if let Err(e) = check_keys(did, &doc) {
            warn!("not cached: {e}");
            return;
        }
        let hash = DIDCacheClient::cache_key(did);
        debug!("DID manually cached: {}", did);
        self.keep(hash, doc, None).await;
    }

    /// The did:scid source book: where each SCID's log was last found, and
    /// the latest version verified for it.
    ///
    /// A bare `did:scid:vh:1:<scid>` resolves only through a source recorded
    /// here, by an earlier resolution of a DID URL with `?src=` or by
    /// [`ScidSourceBook::add_source`](network_resolvers::ScidSourceBook::add_source),
    /// which a caller uses to seed sources it keeps across restarts.
    #[cfg(feature = "did-scid")]
    pub fn scid_sources(&self) -> &network_resolvers::ScidSourceBook {
        &self.scid_sources
    }

    /// The cache key of a DID: its hash, with a did:scid `src` locator removed
    /// so that every DID URL of one did:scid identity shares an entry.
    fn cache_key(did: &str) -> [u64; 2] {
        DIDCacheClient::hash_did(&affinidi_did_common::scid::strip_scid_src(did))
    }

    /// Convenience function to hash a DID
    pub fn hash_did(did: &str) -> [u64; 2] {
        // Use a consistent Seed so it always hashes to the same value
        HighwayHasher::default().hash128(did.as_bytes())
    }
}

/// Following are the WASM bindings for the DIDCacheClient
#[wasm_bindgen]
impl DIDCacheClient {
    /// Create a new DIDCacheClient with configuration generated from [ClientConfigBuilder](config::ClientConfigBuilder)
    ///
    /// Will return an error if the configuration is invalid.
    ///
    /// Establishes websocket connection and sets up the cache.
    // using Self instead of DIDCacheClient leads to E0401 errors in dependent crates
    // this is due to wasm_bindgen generated code (check via `cargo expand`)
    pub async fn new(config: DIDCacheConfig) -> Result<DIDCacheClient, DIDCacheError> {
        // Create the cache with per-entry expiry:
        // - Immutable DID methods (key, peer, jwk, ethr, pkh) → no TTL (evicted only by capacity)
        // - Mutable DID methods (web, webvh, cheqd, scid, ebsi) → expire after cache_ttl seconds
        //
        // Bounded by entry count and by bytes at once, through moka's one
        // weighted capacity: an entry weighs one per `unit` bytes of its
        // document, at least one, against a capacity of `cache_capacity`.
        // Every entry weighs at least one, so there are at most
        // `cache_capacity` of them, and the weights sum to at least the bytes
        // over `unit`, so the documents total at most
        // `cache_capacity × unit ≤ cache_max_bytes`.
        let unit = cache_weight_unit(config.cache_capacity, config.cache_max_bytes);
        let cache = Cache::builder()
            .max_capacity(config.cache_capacity.into())
            .weigher(move |_key, doc: &Document| document_weight(doc, unit))
            .expire_after(DIDExpiry {
                mutable_ttl: Duration::from_secs(config.cache_ttl.into()),
            })
            .build();

        // Register built-in resolvers
        let mut resolvers: HashMap<MethodName, VecDeque<Box<dyn AsyncResolver>>> = HashMap::new();

        // Local (sync) resolvers via blanket impl
        resolvers
            .entry(MethodName::Key)
            .or_default()
            .push_back(Box::new(affinidi_did_resolver_traits::KeyResolver));
        resolvers
            .entry(MethodName::Peer)
            .or_default()
            .push_back(Box::new(affinidi_did_resolver_traits::PeerResolver));
        // Network resolvers
        #[cfg(feature = "did-ethr")]
        resolvers
            .entry(MethodName::Ethr)
            .or_default()
            .push_back(Box::new(network_resolvers::EthrResolver));
        #[cfg(feature = "did-pkh")]
        resolvers
            .entry(MethodName::Pkh)
            .or_default()
            .push_back(Box::new(network_resolvers::PkhResolver));
        resolvers
            .entry(MethodName::Web)
            .or_default()
            .push_back(Box::new(network_resolvers::WebResolver::with_policy(
                config.host_policy,
            )));
        #[cfg(feature = "did-jwk")]
        resolvers
            .entry(MethodName::Jwk)
            .or_default()
            .push_back(Box::new(network_resolvers::JwkResolver));
        #[cfg(feature = "did-webvh")]
        resolvers
            .entry(MethodName::Webvh)
            .or_default()
            .push_back(Box::new(network_resolvers::WebvhResolver::with_policy(
                config.host_policy,
            )));
        #[cfg(feature = "did-scid")]
        let scid_sources = Arc::new(network_resolvers::ScidSourceBook::default());
        #[cfg(feature = "did-scid")]
        resolvers
            .entry(MethodName::Scid)
            .or_default()
            .push_back(Box::new(
                network_resolvers::ScidResolverWithPolicy::with_sources(
                    config.host_policy,
                    scid_sources.clone(),
                )
                .witnesses_required(config.scid_witnesses_required),
            ));
        #[cfg(feature = "did-ebsi")]
        resolvers
            .entry(MethodName::Ebsi)
            .or_default()
            .push_back(Box::new(network_resolvers::EbsiResolver));
        // did:webs has its own `MethodName` since resolver-traits 0.2 (it was
        // `Other("webs")`); a caller that still names it that way reaches this
        // entry through `MethodName::canonical`.
        #[cfg(feature = "did-webs")]
        resolvers
            .entry(MethodName::Webs)
            .or_default()
            .push_back(Box::new(network_resolvers::WebsResolver::with_policy(
                config.host_policy,
            )));

        let resolvers = Arc::new(resolvers);

        // Agent name (DID shortcut) support. The mapping cache always carries a
        // TTL: an agent name is a web redirect and can change at any time,
        // regardless of how immutable the DID it currently points at is.
        #[cfg(feature = "agent-names")]
        let agent_name_cache: Cache<[u64; 2], String> = Cache::builder()
            .max_capacity(config.agent_name_cache_capacity.into())
            .time_to_live(Duration::from_secs(config.agent_name_ttl.into()))
            .build();
        #[cfg(feature = "agent-names")]
        let agent_name_resolvers: Arc<Vec<Box<dyn ::agent_names::AgentNameResolver>>> =
            Arc::new(vec![
                Box::new(::agent_names::HttpRedirectResolver::new()) as Box<_>
            ]);

        #[cfg(feature = "network")]
        let mut client = Self {
            config,
            cache,
            versions: Cache::new(MAX_VERSIONS),
            network_task_tx: None,
            network_signal: None,
            network_shutdown: None,
            network_health: None,
            #[cfg(feature = "did_example")]
            did_example_cache: did_example::DiDExampleCache::new(),
            resolvers: resolvers.clone(),
            #[cfg(feature = "agent-names")]
            agent_name_cache: agent_name_cache.clone(),
            #[cfg(feature = "agent-names")]
            agent_name_resolvers: agent_name_resolvers.clone(),
            #[cfg(feature = "agent-names")]
            agent_name_inflight: Arc::new(StdMutex::new(HashMap::new())),
            inflight: Arc::new(StdMutex::new(HashMap::new())),
            #[cfg(feature = "did-scid")]
            scid_sources,
            #[cfg(feature = "did-webvh")]
            webvh_versions: Default::default(),
        };
        #[cfg(not(feature = "network"))]
        let client = Self {
            config,
            cache,
            versions: Cache::new(MAX_VERSIONS),
            #[cfg(feature = "did_example")]
            did_example_cache: did_example::DiDExampleCache::new(),
            resolvers,
            #[cfg(feature = "agent-names")]
            agent_name_cache,
            #[cfg(feature = "agent-names")]
            agent_name_resolvers,
            #[cfg(feature = "agent-names")]
            agent_name_inflight: Arc::new(StdMutex::new(HashMap::new())),
            inflight: Arc::new(StdMutex::new(HashMap::new())),
            #[cfg(feature = "did-scid")]
            scid_sources,
        };

        #[cfg(feature = "network")]
        {
            if let Some(address) = client.config.service_address.as_deref() {
                // Running in network mode
                warn_on_plain_remote_websocket(address);

                // Channel to communicate from SDK to network task
                let (sdk_tx, task_rx) = mpsc::channel(32);
                // The connection state the task publishes on every change
                let signal = Arc::new(ConnectionSignal::new());
                let mut state = signal.subscribe();

                client.network_task_tx = Some(sdk_tx);
                client.network_signal = Some(signal.clone());

                // Start the network task under the shared TaskSupervisor. The
                // task reconnects internally on transient drops; the
                // supervisor catches the task itself *dying* (a panic or a
                // propagated fatal error) and restarts it with capped backoff
                // — a silent task death would otherwise leave the SDK
                // permanently unable to resolve over the network. The
                // supervisor owns cancellation: `stop()` cancels the token and
                // the supervisor aborts the task with no restart. The SDK→task
                // receiver is shared behind a `Mutex` so each (re)start
                // re-locks the same channel rather than rebuilding it.
                let network_shutdown = CancellationToken::new();
                let supervisor = TaskSupervisor::new(network_shutdown.clone());
                client.network_health = Some(supervisor.registry());

                let task_rx = Arc::new(Mutex::new(task_rx));
                let task_config = client.config.clone();
                let task_shutdown = network_shutdown.clone();
                supervisor.spawn("did_cache_network", false, move || {
                    let task_rx = task_rx.clone();
                    let signal = signal.clone();
                    let task_config = task_config.clone();
                    let shutdown = task_shutdown.clone();
                    async move {
                        let mut rx = task_rx.lock().await;
                        NetworkTask::run(task_config, &mut rx, signal, shutdown).await
                    }
                });
                client.network_shutdown = Some(network_shutdown);

                // Wait, once and bounded, for the first connection attempt to
                // finish:
                // - connected: ready.
                // - failed, or still trying at the timeout (server
                //   unreachable): proceed in degraded mode; the task keeps
                //   reconnecting with backoff, and `connection_state()`
                //   reports when it succeeds.
                // - stopped: return an error rather than a client that can
                //   never reach the server.
                let first = tokio::time::timeout(
                    client.config.network_timeout,
                    state.wait_for(|state| !matches!(state, ConnectionState::Connecting)),
                )
                .await;
                match first
                    .as_ref()
                    .map(|state| state.as_ref().map(|s| (**s).clone()))
                {
                    Ok(Ok(ConnectionState::Connected { .. })) => {
                        debug!("Network task connected");
                    }
                    Ok(Ok(ConnectionState::Stopped)) | Ok(Err(_)) => {
                        return Err(DIDCacheError::TransportError(
                            "Network task terminated before connecting".to_string(),
                        ));
                    }
                    Ok(Ok(other)) => {
                        warn!(
                            "Cache server not reachable at startup ({other:?}); continuing in \
                             degraded mode. The network task will keep retrying with backoff."
                        );
                    }
                    Err(_elapsed) => {
                        warn!(
                            "Cache server not reachable at startup; continuing in degraded \
                             mode. The network task will keep retrying with backoff."
                        );
                    }
                }
            }
        }

        Ok(client)
    }

    pub async fn wasm_resolve(&self, did: &str) -> Result<JsValue, DIDCacheError> {
        let response = self.resolve(did).await?;

        match serde_wasm_bindgen::to_value(&response.doc) {
            Ok(values) => Ok(values),
            Err(err) => Err(DIDCacheError::DIDError(format!(
                "Error serializing DID Document: {err}",
            ))),
        }
    }

    #[cfg(feature = "did_example")]
    pub fn add_example_did(&mut self, doc: &str) -> Result<(), DIDCacheError> {
        self.did_example_cache
            .insert_from_string(doc)
            .map_err(|e| DIDCacheError::DIDError(format!("Couldn't parse example DID: {e}")))
    }
}

#[cfg(test)]
mod tests {

    #[cfg(feature = "did-webs")]
    #[test]
    fn did_webs_dispatches_to_its_own_method_name() {
        // did:webs is registered under `MethodName::Webs` (0.9.0; it was
        // `Other("webs")`). This pins the key the registration and the lookup
        // must agree on — if they ever drift, resolution silently returns
        // "unsupported method" instead of using the resolver.
        let did: DID = "did:webs:example.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe"
            .parse()
            .expect("valid did");
        assert_eq!(MethodName::from(&did.method()), MethodName::Webs);
    }

    #[test]
    fn unmodelled_methods_get_the_mutable_ttl() {
        // `DIDMethod::try_from` returns Err for a method it does not model, so
        // an unmodelled method must still be treated as mutable. Getting this
        // wrong caches such a document forever, and it would never pick up a
        // key rotation — which for did:webs is the whole point of the method.
        assert!(DIDMethod::try_from("webs").is_err());

        let expiry = DIDExpiry {
            mutable_ttl: Duration::from_secs(60),
        };

        for did in [
            "did:webs:example.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
            "did:something-nobody-modelled:abc",
        ] {
            let doc = Document::new(did).expect("valid did");
            assert_eq!(
                expiry.expire_after_create(&[0, 0], &doc, std::time::Instant::now()),
                Some(Duration::from_secs(60)),
                "{did} should carry the mutable TTL",
            );
        }
    }

    #[test]
    fn a_did_scid_document_is_cached_for_at_most_a_day() {
        let doc = Document::new("did:scid:vh:1:QmfGEUAcMpzo25kF2Rhn8L5FAXysfGnkzjwdKoNPi615XQ")
            .expect("valid did");
        let now = std::time::Instant::now();
        let long = DIDExpiry {
            mutable_ttl: Duration::from_secs(7 * 24 * 60 * 60),
        };
        assert_eq!(
            long.expire_after_create(&[0, 0], &doc, now),
            Some(SCID_MAX_VALIDITY),
            "a TTL longer than a day is capped for did:scid",
        );
        let short = DIDExpiry {
            mutable_ttl: Duration::from_secs(60),
        };
        assert_eq!(
            short.expire_after_create(&[0, 0], &doc, now),
            Some(Duration::from_secs(60)),
            "a shorter TTL is kept",
        );
    }

    #[test]
    fn deterministic_methods_still_have_no_expiry() {
        let expiry = DIDExpiry {
            mutable_ttl: Duration::from_secs(60),
        };
        let doc = Document::new(DID_KEY).expect("valid did");
        assert_eq!(
            expiry.expire_after_create(&[0, 0], &doc, std::time::Instant::now()),
            None,
            "did:key is derived from the DID itself and never changes",
        );
    }

    /// `DIDExpiry` reads the expiry from the document's `id`, so a mutable DID
    /// whose document names an immutable one would never expire, and neither
    /// would an immutable document the cache server supplied. Neither is
    /// cached.
    #[test]
    fn documents_that_would_never_expire_are_cached_only_when_derived_here() {
        let key_doc = Document::new(DID_KEY).expect("valid did");
        assert!(!cacheable("did:web:example.com", &key_doc, Origin::Local));
        assert!(!cacheable("did:web:example.com", &key_doc, Origin::Server));
        assert!(cacheable(DID_KEY, &key_doc, Origin::Local));
        assert!(!cacheable(DID_KEY, &key_doc, Origin::Server));

        let web_doc = Document::new("did:web:example.com").expect("valid did");
        assert!(cacheable("did:web:example.com", &web_doc, Origin::Local));
        assert!(cacheable("did:web:example.com", &web_doc, Origin::Server));
        assert!(cacheable(DID_KEY, &web_doc, Origin::Server));
    }

    #[cfg(feature = "network")]
    #[test]
    fn plain_websockets_to_remote_hosts_are_flagged() {
        for address in [
            "ws://cache.example.com/did/v1/ws",
            "ws://10.0.0.5:8080/did/v1/ws",
            "ws://[2001:db8::1]/did/v1/ws",
        ] {
            assert!(plain_remote_websocket(address), "{address}");
        }
        for address in [
            "wss://cache.example.com/did/v1/ws",
            "ws://127.0.0.1:8080/did/v1/ws",
            "ws://localhost:8080/did/v1/ws",
            "ws://[::1]:8080/did/v1/ws",
            "not a url",
        ] {
            assert!(!plain_remote_websocket(address), "{address}");
        }
    }
    use super::*;

    const DID_KEY: &str = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";

    // -----------------------------------------------------------------------
    // Display shortcuts
    // -----------------------------------------------------------------------

    fn response_for(did: &str) -> ResolveResponse {
        ResolveResponse::new(
            did.to_string(),
            DIDMethod::WEBVH,
            DIDCacheClient::hash_did(did),
            Document::default(),
            false,
        )
    }

    /// With no shortcut established, display falls back to the DID — never to a
    /// blank or a partial. A UI routing everything through `display_name` still
    /// shows something addressable.
    #[test]
    fn display_name_falls_back_to_the_did() {
        let did = "did:webvh:QmScid:example.com";
        let resp = response_for(did);
        assert_eq!(resp.shortcut, None);
        assert_eq!(resp.display_name(), did);
    }

    /// With one established, display is the shortcut's label, not the DID.
    #[test]
    fn display_name_prefers_a_verified_shortcut() {
        let resp = response_for("did:webvh:QmScid:example.com")
            .with_shortcut(DidShortcut::AgentName("example.com/@alice".to_string()));
        assert_eq!(resp.display_name(), "example.com/@alice");
    }

    /// The label is the scheme-less name; `kind` stays stable for logs, and
    /// `Display` matches `label` so the type can be printed directly.
    #[test]
    fn shortcut_exposes_label_and_kind() {
        let shortcut = DidShortcut::AgentName("example.com/@alice".to_string());
        assert_eq!(shortcut.label(), "example.com/@alice");
        assert_eq!(shortcut.kind(), "agent-name");
        assert_eq!(shortcut.to_string(), "example.com/@alice");
    }

    /// Shortcut derivation is opt-in: a default client must not pay a naming-host
    /// round-trip, so a plain resolve leaves the shortcut unset.
    #[tokio::test]
    async fn shortcuts_are_off_by_default() {
        let client = basic_local_client().await;
        let resp = client.resolve(DID_KEY).await.unwrap();
        assert_eq!(
            resp.shortcut, None,
            "a default client must not attempt shortcut resolution"
        );
        assert_eq!(resp.display_name(), DID_KEY);
    }

    /// A document claiming no names yields no shortcut even with the option on —
    /// and, importantly, does not error.
    ///
    /// Gated: the shortcut *type* and field exist unconditionally so callers can
    /// use `display_name()` in any build, but establishing one — and hence
    /// `with_resolve_shortcuts` — needs the `agent-names` feature.
    #[cfg(feature = "agent-names")]
    #[tokio::test]
    async fn no_claimed_names_yields_no_shortcut() {
        let config = config::DIDCacheConfigBuilder::default()
            .with_resolve_shortcuts(true)
            .build();
        let client = DIDCacheClient::new(config).await.unwrap();
        // did:key documents carry no `alsoKnownAs`, so there is nothing to check
        // and no network request is made.
        let resp = client.resolve(DID_KEY).await.unwrap();
        assert_eq!(resp.shortcut, None);
        assert_eq!(resp.display_name(), DID_KEY);
    }

    async fn basic_local_client() -> DIDCacheClient {
        let config = config::DIDCacheConfigBuilder::default().build();
        DIDCacheClient::new(config).await.unwrap()
    }

    // -----------------------------------------------------------------------
    // Cache operations
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn remove_existing_cached_did() {
        let client = basic_local_client().await;

        // Resolve a DID which automatically adds it to the cache
        let response = client.resolve(DID_KEY).await.unwrap();
        let removed_doc = client.remove(DID_KEY).await;
        assert_eq!(removed_doc, Some(response.doc));
    }

    #[tokio::test]
    async fn remove_non_existing_cached_did() {
        let client = basic_local_client().await;

        // We haven't resolved the cache, so it shouldn't be in the cache
        let removed_doc = client.remove(DID_KEY).await;
        assert_eq!(removed_doc, None);
    }

    #[tokio::test]
    async fn resolve_returns_cache_hit_on_second_call() {
        let client = basic_local_client().await;

        let first = client.resolve(DID_KEY).await.unwrap();
        assert!(!first.cache_hit);

        let second = client.resolve(DID_KEY).await.unwrap();
        assert!(second.cache_hit);
        assert_eq!(first.doc, second.doc);
        assert_eq!(first.did_hash, second.did_hash);
    }

    #[tokio::test]
    async fn add_did_document_makes_it_retrievable() {
        let mut client = basic_local_client().await;

        // Resolve to get a valid document, then remove it
        let response = client.resolve(DID_KEY).await.unwrap();
        client.remove(DID_KEY).await;

        // Manually add it back
        client.add_did_document(DID_KEY, response.doc.clone()).await;

        // Should be a cache hit now
        let cached = client.resolve(DID_KEY).await.unwrap();
        assert!(cached.cache_hit);
        assert_eq!(cached.doc, response.doc);
    }

    #[tokio::test]
    async fn get_cache_returns_shared_cache() {
        let client = basic_local_client().await;
        client.resolve(DID_KEY).await.unwrap();

        let cache = client.get_cache();
        let hash = DIDCacheClient::hash_did(DID_KEY);
        assert!(cache.get(&hash).await.is_some());
    }

    #[tokio::test]
    async fn clone_shares_cache() {
        let client = basic_local_client().await;
        let cloned = client.clone();

        // Resolve on original, visible on clone
        client.resolve(DID_KEY).await.unwrap();
        let from_clone = cloned.resolve(DID_KEY).await.unwrap();
        assert!(from_clone.cache_hit);
    }

    // -----------------------------------------------------------------------
    // resolve() validation
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn resolve_rejects_did_exceeding_size_limit() {
        let config = config::DIDCacheConfigBuilder::default()
            .with_max_did_size_in_bytes(20)
            .build();
        let client = DIDCacheClient::new(config).await.unwrap();

        let result = client.resolve(DID_KEY).await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("exceeds the limit"), "got: {err}");
    }

    /// An ML-DSA did:key (1804 to 3552 characters) resolves under the default
    /// 1000-byte cap, as does its verification method's DID URL, and a
    /// did:peer:2 carrying one; the key in the document is the DID's.
    #[cfg(feature = "ml-dsa")]
    #[tokio::test]
    async fn resolve_ml_dsa_dids_under_the_default_size_limit() {
        let client = basic_local_client().await;
        for (codec, len) in [
            (affinidi_encoding::ML_DSA_44_PUB, 1312),
            (affinidi_encoding::ML_DSA_65_PUB, 1952),
            (affinidi_encoding::ML_DSA_87_PUB, 2592),
        ] {
            let key = affinidi_encoding::encode_multikey_canonical(codec, &vec![9u8; len]);
            let did = format!("did:key:{key}");
            assert!(did.len() > 1000);
            let doc = client.resolve(&did).await.unwrap().doc;
            assert_eq!(doc.verification_method.len(), 1);
            assert_eq!(
                doc.verification_method[0].property_set["publicKeyMultibase"],
                key.as_str()
            );
            assert!(doc.key_agreement.is_empty());

            let vm = format!("{did}#vm");
            assert_eq!(doc.verification_method[0].id.as_str(), vm);
            assert_eq!(client.resolve(&vm).await.unwrap().doc.id.as_str(), did);

            // A base58btc ML-DSA did:key is invalid (did-key-spec#78).
            let z = affinidi_encoding::encode_multikey(codec, &vec![9u8; len]);
            assert!(client.resolve(&format!("did:key:{z}")).await.is_err());

            let peer =
                format!("did:peer:2.V{key}.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc");
            let doc = client.resolve(&peer).await.unwrap().doc;
            assert_eq!(doc.authentication.len(), 1);
            assert_eq!(doc.key_agreement.len(), 1);
        }
    }

    /// The allowance is for ML-DSA keys only: a non-ML-DSA key of the same
    /// length, or bytes beyond the key, still count against the cap.
    #[cfg(feature = "ml-dsa")]
    #[tokio::test]
    async fn the_ml_dsa_allowance_admits_nothing_else() {
        let client = basic_local_client().await;
        let ml_dsa =
            affinidi_encoding::encode_multikey(affinidi_encoding::ML_DSA_65_PUB, &[9u8; 1952]);

        // A key of the same length under another codec: parsed (each such
        // key is at most one bounded base58 decode), then refused.
        let other = format!("z{}", "2".repeat(ml_dsa.len() - 1));
        assert!(client.resolve(&format!("did:key:{other}")).await.is_err());

        // The rest of the DID still counts.
        let padded = format!("did:key:{ml_dsa}?{}", "a".repeat(1000));
        let err = client.resolve(&padded).await.unwrap_err().to_string();
        assert!(err.contains("exceeds the limit"), "got: {err}");
    }

    /// One ML-DSA key per DID: a did:peer:2 with a second ML-DSA key, under
    /// any signing purpose, is refused as oversized by the guard, before the
    /// parse decodes anything. 0.10.3 left up to `max_did_parts` of them
    /// uncounted.
    #[cfg(feature = "ml-dsa")]
    #[tokio::test]
    async fn a_did_peer_2_with_two_ml_dsa_keys_is_refused_before_decoding() {
        let client = basic_local_client().await;
        let x25519 = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        let key =
            affinidi_encoding::encode_multikey(affinidi_encoding::ML_DSA_44_PUB, &[9u8; 1312]);
        for second in ["V", "A", "I", "D"] {
            let did = format!("did:peer:2.V{key}.{second}{key}.E{x25519}");
            let err = client.resolve(&did).await.unwrap_err().to_string();
            assert!(err.contains("exceeds the limit"), "got: {err}");
        }

        // Refused by the guard, not the parse: the same DID with its keys
        // replaced by strings no parse would accept is refused the same way.
        let junk = format!("z{}", "0".repeat(key.len() - 1));
        let did = format!("did:peer:2.V{junk}.V{junk}");
        let err = client.resolve(&did).await.unwrap_err().to_string();
        assert!(err.contains("exceeds the limit"), "got: {err}");

        // Too many parts is refused before parsing too.
        let parts: Vec<String> = (0..12).map(|_| format!("E{x25519}")).collect();
        let did = format!("did:peer:2.{}", parts.join("."));
        let err = client.resolve(&did).await.unwrap_err().to_string();
        assert!(
            err.contains("must be less than or equal to 12"),
            "got: {err}"
        );
    }

    /// A did:peer:2 of one ML-DSA key under `V` and an X25519 key under `E`
    /// still resolves, for every parameter set, and so does every parameter
    /// set's did:key (`resolve_ml_dsa_dids_under_the_default_size_limit`).
    #[cfg(feature = "ml-dsa")]
    #[tokio::test]
    async fn a_did_peer_2_with_one_ml_dsa_signing_key_resolves() {
        let client = basic_local_client().await;
        let x25519 = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        for (codec, len) in [
            (affinidi_encoding::ML_DSA_44_PUB, 1312),
            (affinidi_encoding::ML_DSA_65_PUB, 1952),
            (affinidi_encoding::ML_DSA_87_PUB, 2592),
        ] {
            let key = affinidi_encoding::encode_multikey(codec, &vec![3u8; len]);
            let did = format!("did:peer:2.V{key}.E{x25519}");
            let doc = client.resolve(&did).await.unwrap().doc;
            assert_eq!(doc.verification_method.len(), 2);
            assert_eq!(doc.authentication.len(), 1);
            assert_eq!(doc.assertion_method.len(), 1);
            assert_eq!(doc.key_agreement.len(), 1);
        }
    }

    /// A post-quantum client's did:peer:2 (Ed25519 `V`, X25519 `E`, an
    /// ML-KEM-1024 `E` key and a DIDComm service) resolves through a client
    /// on the default configuration, with both key-agreement keys, and so
    /// does the same DID with an ML-DSA-65 signing key added. The mediator
    /// has no setting for the size limit, so the default is what it runs.
    #[tokio::test]
    async fn a_pq_client_did_peer_2_resolves_under_the_default_size_limit() {
        let client = basic_local_client().await;
        let x25519 = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        let ed25519 = "z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        let service = "SeyJ0IjoiZG0iLCJzIjp7InVyaSI6Imh0dHBzOi8vbWVkaWF0b3IuZXhhbXBsZS5jb20vZGlkY29tbSIsImEiOlsiZGlkY29tbS92MjtlbnY9cHEtaHlicmlkIiwiZGlkY29tbS92MiJdfX0";
        let ml_kem =
            affinidi_encoding::encode_multikey(affinidi_encoding::ML_KEM_1024_PUB, &[4u8; 1568]);
        let did = format!("did:peer:2.V{ed25519}.E{x25519}.E{ml_kem}.{service}");
        assert!(did.len() > 1000, "{} bytes", did.len());
        let doc = client.resolve(&did).await.unwrap().doc;
        assert_eq!(doc.verification_method.len(), 3);
        assert_eq!(doc.authentication.len(), 1);
        assert_eq!(doc.key_agreement.len(), 2);
        assert_eq!(doc.service.len(), 1);

        #[cfg(feature = "ml-dsa")]
        {
            let ml_dsa =
                affinidi_encoding::encode_multikey(affinidi_encoding::ML_DSA_65_PUB, &[3u8; 1952]);
            let did = format!("did:peer:2.V{ed25519}.V{ml_dsa}.E{x25519}.E{ml_kem}.{service}");
            let doc = client.resolve(&did).await.unwrap().doc;
            assert_eq!(doc.verification_method.len(), 4);
            assert_eq!(doc.authentication.len(), 2);
            assert_eq!(doc.key_agreement.len(), 2);
        }

        // With a TSP key as well, for a client reachable over both protocols.
        let tsp = affinidi_encoding::encode_multikey(
            affinidi_did_common::posture::MLKEM768_X25519_PUB,
            &[6u8; 1216],
        );
        let did = format!("did:peer:2.V{ed25519}.E{x25519}.E{ml_kem}.E{tsp}.{service}");
        let doc = client.resolve(&did).await.unwrap().doc;
        assert_eq!(doc.key_agreement.len(), 3);

        // Two ML-KEM-1024 keys: refused by the guard as oversized.
        let did = format!("did:peer:2.V{ed25519}.E{ml_kem}.E{ml_kem}");
        let err = client.resolve(&did).await.unwrap_err().to_string();
        assert!(err.contains("exceeds the limit"), "got: {err}");

        // An ML-KEM-1024-shaped key under `V` counts in full.
        let did = format!("did:peer:2.V{ml_kem}.E{x25519}");
        let err = client.resolve(&did).await.unwrap_err().to_string();
        assert!(err.contains("exceeds the limit"), "got: {err}");
    }

    /// The largest document the guard admits for local resolution, at the
    /// defaults: a did:peer:2 of one ML-DSA-87 `V` key, one ML-KEM-1024 and
    /// one `MLKEM768-X25519` `E` key and eight classical `V` keys (each `V` key is two references, each
    /// repeating the whole DID). `with_cache_max_bytes` documents this bound;
    /// 0.10.3 admitted about 1.8 MB.
    #[cfg(feature = "ml-dsa")]
    #[tokio::test]
    async fn the_largest_admitted_document_is_bounded() {
        let client = basic_local_client().await;
        let ml_dsa =
            affinidi_encoding::encode_multikey(affinidi_encoding::ML_DSA_87_PUB, &[5u8; 2592]);
        let ml_kem =
            affinidi_encoding::encode_multikey(affinidi_encoding::ML_KEM_1024_PUB, &[5u8; 1568]);
        let ed25519 = "Vz6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        let tsp = affinidi_encoding::encode_multikey(
            affinidi_did_common::posture::MLKEM768_X25519_PUB,
            &[5u8; 1216],
        );
        let kems = [format!("E{ml_kem}"), format!("E{tsp}")];
        let mut parts = vec![format!("V{ml_dsa}")];
        parts.extend(kems.clone());
        parts.extend((0..8).map(|_| ed25519.to_string()));
        let did = format!("did:peer:2.{}", parts.join("."));
        let size = document_size(&client.resolve(&did).await.unwrap().doc);
        // `MIN_CACHE_MAX_BYTES` is sized so this document fits.
        assert!(size < config::MIN_CACHE_MAX_BYTES, "{size} bytes");

        // The same with the counted budget filled to the byte: one classical
        // key traded for a service whose endpoint pads the DID to the cap.
        let counted = |did: &str| did.len() - ml_dsa.len() - ml_kem.len() - tsp.len();
        let service = |pad: usize| {
            let json = format!(
                r#"{{"t":"dm","s":{{"uri":"https://{}"}}}}"#,
                "a".repeat(pad)
            );
            format!(
                "S{}",
                &affinidi_encoding::encode_base64url(json.as_bytes())[1..]
            )
        };
        let padded = |pad: usize| {
            let mut parts = vec![format!("V{ml_dsa}")];
            parts.extend(kems.clone());
            parts.extend((0..7).map(|_| ed25519.to_string()));
            parts.push(service(pad));
            format!("did:peer:2.{}", parts.join("."))
        };
        let pad = (0..1000)
            .rev()
            .find(|pad| counted(&padded(*pad)) <= 1000)
            .unwrap();
        let did = padded(pad);
        assert!(counted(&did) > 995, "{} counted bytes", counted(&did));
        let size = document_size(&client.resolve(&did).await.unwrap().doc);
        assert!(size < config::MIN_CACHE_MAX_BYTES, "{size} bytes");

        // The ML-DSA-only form, as before the KEM allowance.
        let mut parts = vec![format!("V{ml_dsa}")];
        parts.extend((0..10).map(|_| ed25519.to_string()));
        let did = format!("did:peer:2.{}", parts.join("."));
        let doc = client.resolve(&did).await.unwrap().doc;
        let size = document_size(&doc);
        // `MIN_CACHE_MAX_BYTES` is sized so this document fits.
        assert!(size < config::MIN_CACHE_MAX_BYTES, "{size} bytes");

        let key = affinidi_encoding::did_key::encode(
            affinidi_encoding::ML_DSA_87_PUB,
            &affinidi_encoding::decode_multikey(&ml_dsa).unwrap(),
        );
        let size = document_size(&client.resolve(&key).await.unwrap().doc);
        assert!(size < 64 * 1024, "{size} bytes");
    }

    /// Without the feature an ML-DSA did:key is over the cap.
    #[cfg(not(feature = "ml-dsa"))]
    #[tokio::test]
    async fn ml_dsa_did_key_exceeds_the_size_limit_without_the_feature() {
        let client = basic_local_client().await;
        let did = format!("did:key:z{}", "2".repeat(2669));
        let err = client.resolve(&did).await.unwrap_err().to_string();
        assert!(err.contains("exceeds the limit"), "got: {err}");
    }

    #[tokio::test]
    async fn resolve_rejects_malformed_did() {
        let client = basic_local_client().await;

        // Not enough colons
        let result = client.resolve("not-a-did").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn resolve_rejects_too_many_parts() {
        let config = config::DIDCacheConfigBuilder::default()
            .with_max_did_parts(1)
            .build();
        let client = DIDCacheClient::new(config).await.unwrap();

        // did:peer DIDs have multiple dot-separated parts in method-specific-id
        let did = "did:peer:2.Vz6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv.EzQ3shQLqRUza6AMJFbPuMdvFRFWm1wKviQRnQSC1fScovJN4s";
        let result = client.resolve(did).await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("keys and/or services"), "got: {err}");
    }

    #[tokio::test]
    async fn resolve_populates_response_fields() {
        let client = basic_local_client().await;

        let response = client.resolve(DID_KEY).await.unwrap();
        assert_eq!(response.did, DID_KEY);
        assert_eq!(response.method, DIDMethod::KEY);
        assert_eq!(response.did_hash, DIDCacheClient::hash_did(DID_KEY));
        assert!(!response.cache_hit);
        assert_eq!(response.doc.id.as_str(), DID_KEY);
    }

    // -----------------------------------------------------------------------
    // hash_did
    // -----------------------------------------------------------------------

    #[test]
    fn hash_did_is_deterministic() {
        let hash1 = DIDCacheClient::hash_did(DID_KEY);
        let hash2 = DIDCacheClient::hash_did(DID_KEY);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn hash_did_differs_for_different_dids() {
        let hash1 = DIDCacheClient::hash_did("did:key:abc");
        let hash2 = DIDCacheClient::hash_did("did:key:def");
        assert_ne!(hash1, hash2);
    }

    // -----------------------------------------------------------------------
    // DIDMethod Display / TryFrom
    // -----------------------------------------------------------------------

    #[test]
    fn did_method_display_roundtrips() {
        let methods = [
            DIDMethod::ETHR,
            DIDMethod::JWK,
            DIDMethod::KEY,
            DIDMethod::PEER,
            DIDMethod::PKH,
            DIDMethod::WEB,
            DIDMethod::WEBVH,
            DIDMethod::CHEQD,
            DIDMethod::SCID,
        ];
        for method in &methods {
            let s = method.to_string();
            let back: DIDMethod = s.as_str().try_into().unwrap();
            assert_eq!(&back, method);
        }
    }

    #[test]
    fn did_method_try_from_is_case_insensitive() {
        let result: Result<DIDMethod, _> = "KEY".try_into();
        assert_eq!(result.unwrap(), DIDMethod::KEY);

        let result: Result<DIDMethod, _> = "Ethr".try_into();
        assert_eq!(result.unwrap(), DIDMethod::ETHR);
    }

    #[test]
    fn did_method_try_from_string_works() {
        let result: Result<DIDMethod, _> = String::from("peer").try_into();
        assert_eq!(result.unwrap(), DIDMethod::PEER);
    }

    #[test]
    fn did_method_try_from_unknown_returns_error() {
        let result: Result<DIDMethod, _> = "unknown".try_into();
        assert!(result.is_err());
        match result.unwrap_err() {
            DIDCacheError::UnsupportedMethod(m) => assert_eq!(m, "unknown"),
            other => panic!("expected UnsupportedMethod, got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // DIDMethod::is_mutable
    // -----------------------------------------------------------------------

    #[test]
    fn immutable_methods_are_not_mutable() {
        assert!(!DIDMethod::KEY.is_mutable());
        assert!(!DIDMethod::PEER.is_mutable());
        assert!(!DIDMethod::JWK.is_mutable());
        assert!(!DIDMethod::ETHR.is_mutable());
        assert!(!DIDMethod::PKH.is_mutable());
        assert!(!DIDMethod::EXAMPLE.is_mutable());
    }

    #[test]
    fn mutable_methods_are_mutable() {
        assert!(DIDMethod::WEB.is_mutable());
        assert!(DIDMethod::WEBVH.is_mutable());
        assert!(DIDMethod::CHEQD.is_mutable());
        assert!(DIDMethod::SCID.is_mutable());
    }

    // -----------------------------------------------------------------------
    // Per-method cache TTL
    // -----------------------------------------------------------------------

    /// The cache holds no more document bytes than `cache_max_bytes`, and no
    /// more entries than `cache_capacity`, whichever is reached first.
    #[tokio::test]
    async fn the_cache_is_bounded_in_bytes_and_in_entries() {
        // A zero capacity still caches (it is raised to one entry).
        let config = config::DIDCacheConfigBuilder::default()
            .with_cache_capacity(0)
            .with_cache_max_bytes(0)
            .build();
        let client = DIDCacheClient::new(config).await.unwrap();
        client.resolve(DID_KEY).await.unwrap();
        assert!(client.resolve(DID_KEY).await.unwrap().cache_hit);

        let doc_for = |i: usize, padding: usize| -> Document {
            let did = format!("did:example:{i}{}", "a".repeat(padding));
            serde_json::from_value(serde_json::json!({ "id": did })).unwrap()
        };

        // Large documents: the byte budget binds, well before the count.
        let budget: u64 = config::MIN_CACHE_MAX_BYTES;
        let config = config::DIDCacheConfigBuilder::default()
            .with_cache_capacity(1000)
            .with_cache_max_bytes(budget)
            .build();
        let mut client = DIDCacheClient::new(config).await.unwrap();
        for i in 0..200 {
            client
                .add_did_document(&format!("did:example:{i}"), doc_for(i, 4000))
                .await;
        }
        client.cache.run_pending_tasks().await;
        let total: u64 = client
            .cache
            .iter()
            .map(|(_, doc)| document_size(&doc))
            .sum();
        assert!(total <= budget, "{total} bytes cached");
        assert!(total > budget / 2, "the budget is used: {total} bytes");
        assert!(client.cache.entry_count() < 200);

        // Small documents: the entry count still binds.
        let config = config::DIDCacheConfigBuilder::default()
            .with_cache_capacity(10)
            .build();
        let mut client = DIDCacheClient::new(config).await.unwrap();
        for i in 0..100 {
            client
                .add_did_document(&format!("did:example:{i}"), doc_for(i, 0))
                .await;
        }
        client.cache.run_pending_tasks().await;
        assert!(client.cache.entry_count() <= 10);

        // A document larger than the whole budget is not cached.
        let config = config::DIDCacheConfigBuilder::default()
            .with_cache_capacity(10)
            .with_cache_max_bytes(config::MIN_CACHE_MAX_BYTES)
            .build();
        let mut client = DIDCacheClient::new(config).await.unwrap();
        client
            .add_did_document(
                "did:example:big",
                doc_for(0, config::MIN_CACHE_MAX_BYTES as usize + 1024),
            )
            .await;
        client.cache.run_pending_tasks().await;
        assert_eq!(client.cache.entry_count(), 0);
    }

    #[test]
    fn a_document_weighs_one_unit_per_unit_of_bytes_and_at_least_one() {
        assert_eq!(cache_weight_unit(100, 32 * 1024 * 1024), 335_544);
        assert_eq!(cache_weight_unit(0, 10), 10);
        assert_eq!(cache_weight_unit(1000, 10), 1);
        let doc: Document =
            serde_json::from_value(serde_json::json!({ "id": "did:example:1" })).unwrap();
        let size = document_size(&doc);
        assert_eq!(size, serde_json::to_vec(&doc).unwrap().len() as u64);
        assert_eq!(document_weight(&doc, size * 10), 1);
        assert_eq!(document_weight(&doc, 1), u32::try_from(size).unwrap());
        assert_eq!(document_weight(&doc, size - 1), 2);
    }

    #[tokio::test]
    async fn immutable_did_survives_beyond_ttl() {
        // Configure a very short TTL (1 second)
        let config = config::DIDCacheConfigBuilder::default()
            .with_cache_ttl(1)
            .build();
        let client = DIDCacheClient::new(config).await.unwrap();

        // Resolve a did:key (immutable)
        client.resolve(DID_KEY).await.unwrap();

        // Wait longer than the TTL
        tokio::time::sleep(Duration::from_secs(2)).await;

        // Sync Moka's internal state so expired entries are actually evicted
        client.cache.run_pending_tasks().await;

        // Immutable DID should still be cached (no TTL applied)
        let result = client.resolve(DID_KEY).await.unwrap();
        assert!(
            result.cache_hit,
            "immutable did:key should survive beyond TTL"
        );
    }

    // -----------------------------------------------------------------------
    // W3 resilience: single-flight dedup + degraded-mode local fallback
    // -----------------------------------------------------------------------

    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Test resolver that counts how many times it is actually invoked and
    /// sleeps before returning, so concurrent callers overlap on the miss.
    struct CountingResolver {
        calls: Arc<AtomicUsize>,
        delay: Duration,
        doc: Document,
    }

    impl AsyncResolver for CountingResolver {
        fn name(&self) -> &str {
            "counting-test-resolver"
        }
        fn resolve<'a>(
            &'a self,
            _did: &'a DID,
        ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
            let calls = self.calls.clone();
            let delay = self.delay;
            let doc = self.doc.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(delay).await;
                Some(Ok(doc))
            })
        }
    }

    /// `ResolveResponse` is `#[non_exhaustive]`, so `new` is the construction
    /// path for anything outside this crate — a fixture or a mock resolver.
    /// Fields stay readable.
    #[test]
    fn resolve_response_is_built_via_new() {
        let doc = Document::new("did:example:123").unwrap();
        let response = ResolveResponse::new(
            "did:example:123".to_string(),
            DIDMethod::EXAMPLE,
            DIDCacheClient::hash_did("did:example:123"),
            doc,
            true,
        );

        assert_eq!(response.did, "did:example:123");
        assert_eq!(response.method, DIDMethod::EXAMPLE);
        assert_eq!(
            response.did_hash,
            DIDCacheClient::hash_did("did:example:123")
        );
        assert_eq!(response.doc.id.as_str(), "did:example:123");
        assert!(response.cache_hit);
    }

    #[tokio::test]
    async fn concurrent_misses_resolve_exactly_once() {
        let did = "did:web:example.com";
        let calls = Arc::new(AtomicUsize::new(0));
        let mut client = basic_local_client().await;
        client.set_resolver(
            MethodName::Web,
            Box::new(CountingResolver {
                calls: calls.clone(),
                delay: Duration::from_millis(100),
                doc: Document::new(did).unwrap(),
            }),
        );

        // Fire many concurrent resolutions of the same uncached DID.
        let mut handles = Vec::new();
        for _ in 0..10 {
            let c = client.clone();
            let d = did.to_string();
            handles.push(tokio::spawn(async move { c.resolve(&d).await }));
        }
        for h in handles {
            let res = h.await.unwrap().expect("resolve succeeds");
            assert_eq!(res.doc.id.as_str(), did);
        }

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "10 concurrent misses for one DID must trigger exactly one resolution"
        );
    }

    /// Answers in turn, then fails.
    struct ScriptedResolver(std::sync::Mutex<VecDeque<Result<Document, ResolverError>>>);

    impl AsyncResolver for ScriptedResolver {
        fn name(&self) -> &str {
            "scripted-test-resolver"
        }
        fn resolve<'a>(
            &'a self,
            _did: &'a DID,
        ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
            let next = self.0.lock().unwrap().pop_front();
            Box::pin(async move { Some(next.expect("no scripted answer left")) })
        }
    }

    /// `refresh` replaces the cached document with the one it finds, and
    /// keeps the cached one when it fails.
    #[tokio::test]
    async fn refresh_replaces_the_cached_document_and_a_failure_keeps_it() {
        let did = "did:web:example.com";
        let doc = |also: &str| {
            let mut doc = Document::new(did).unwrap();
            doc.also_known_as = vec![also.to_string()];
            doc
        };
        let outage = || {
            ResolverError::NetworkFetch(affinidi_did_resolver_traits::NetworkFetchError::new(
                "connection refused",
            ))
        };
        let mut client = basic_local_client().await;
        client.set_resolver(
            MethodName::Web,
            Box::new(ScriptedResolver(std::sync::Mutex::new(VecDeque::from([
                Ok(doc("https://one.example")),
                Ok(doc("https://two.example")),
                Err(outage()),
                Err(ResolverError::ResolutionFailed("gone".into())),
            ])))),
        );

        assert_eq!(
            client.resolve(did).await.unwrap().doc,
            doc("https://one.example")
        );
        let refreshed = client.refresh(did).await.unwrap();
        assert!(!refreshed.cache_hit);
        assert_eq!(refreshed.doc, doc("https://two.example"));
        let cached = client.resolve(did).await.unwrap();
        assert!(cached.cache_hit);
        assert_eq!(cached.doc, doc("https://two.example"));

        for _ in 0..2 {
            assert!(client.refresh(did).await.is_err());
            assert_eq!(
                client.resolve(did).await.unwrap().doc,
                doc("https://two.example")
            );
        }
        assert!(!client.answered_by_cache_server(did));
    }

    /// Answers with document after document, each with its version.
    struct VersionedResolver(std::sync::Mutex<VecDeque<(Document, Option<u64>)>>);

    impl AsyncResolver for VersionedResolver {
        fn name(&self) -> &str {
            "versioned-test-resolver"
        }
        fn resolve<'a>(
            &'a self,
            did: &'a DID,
        ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
            Box::pin(async move {
                let resolution = self.resolve_versioned(did).await?;
                Some(resolution.map(|(doc, _)| doc))
            })
        }
        fn resolve_versioned<'a>(
            &'a self,
            _did: &'a DID,
        ) -> Pin<Box<dyn Future<Output = VersionedResolution> + Send + 'a>> {
            let next = self.0.lock().unwrap().pop_front();
            Box::pin(async move { Some(Ok(next.expect("no scripted answer left"))) })
        }
    }

    /// A replica that lags behind, or a host that answers with the history as
    /// it was, does not bring an older document back while a later one is
    /// cached.
    #[tokio::test]
    async fn refresh_refuses_a_version_older_than_the_cached_one() {
        let did = "did:web:example.com";
        let doc = |version: u64| {
            let mut doc = Document::new(did).unwrap();
            doc.also_known_as = vec![format!("https://v{version}.example")];
            doc
        };
        let mut client = basic_local_client().await;
        let answers = [Some(2), Some(1), Some(2), Some(3), None, Some(1)];
        client.set_resolver(
            MethodName::Web,
            Box::new(VersionedResolver(std::sync::Mutex::new(
                answers.map(|v| (doc(v.unwrap_or(0)), v)).into(),
            ))),
        );
        client.resolve(did).await.unwrap();
        let refused = client.refresh(did).await.unwrap_err();
        assert!(
            matches!(
                refused,
                DIDCacheError::OlderVersion {
                    found: 1,
                    held: 2,
                    ..
                }
            ),
            "{refused:?}"
        );
        assert_eq!(client.resolve(did).await.unwrap().doc, doc(2));
        for version in [2, 3] {
            assert_eq!(client.refresh(did).await.unwrap().doc, doc(version));
        }
        // Nothing to compare with: a document without a version, or none held.
        assert_eq!(client.refresh(did).await.unwrap().doc, doc(0));
        assert_eq!(client.refresh(did).await.unwrap().doc, doc(1));
    }

    /// The answer depends on the source a did:scid names.
    struct SourceResolver;

    impl AsyncResolver for SourceResolver {
        fn name(&self) -> &str {
            "source-test-resolver"
        }
        fn resolve<'a>(
            &'a self,
            did: &'a DID,
        ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
            Box::pin(async move {
                if did.to_string().ends_with("src=one.example") {
                    std::future::pending::<()>().await;
                }
                Some(Ok(Document::new("did:scid:vh:1:Qm123").unwrap()))
            })
        }
    }

    /// A resolution through one source of a did:scid does not wait for that
    /// through another, and both share the cached document.
    #[tokio::test]
    async fn each_source_of_a_did_scid_is_resolved_by_itself() {
        let one = "did:scid:vh:1:Qm123?src=one.example";
        let two = "did:scid:vh:1:Qm123?src=two.example";
        let mut client = basic_local_client().await;
        client.set_resolver(MethodName::Scid, Box::new(SourceResolver));
        let limit = Duration::from_secs(5);
        let other = client.clone();
        let waiting = tokio::spawn(async move { other.refresh(one).await.is_ok() });
        tokio::task::yield_now().await;
        for refresh in [false, true] {
            let resolved = async {
                if refresh {
                    client.refresh(two).await
                } else {
                    client.resolve(two).await
                }
            };
            let resolved = tokio::time::timeout(limit, resolved).await;
            assert!(!resolved.expect("in time").unwrap().cache_hit);
        }
        assert!(!waiting.is_finished());
        assert!(client.resolve(one).await.unwrap().cache_hit);
        waiting.abort();
    }

    /// A document derived from its DID cannot have changed.
    #[tokio::test]
    async fn refresh_of_an_immutable_did_uses_the_cache() {
        let client = basic_local_client().await;
        client.resolve(DID_KEY).await.unwrap();
        assert!(client.refresh(DID_KEY).await.unwrap().cache_hit);
    }

    /// A caller that times out cancels the leader mid-resolution. The next
    /// resolution of that DID must still run — before leadership was released
    /// on drop, the stale in-flight entry left every later caller spinning on a
    /// closed channel without ever yielding.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_leader_does_not_wedge_later_resolutions() {
        let did = "did:web:example.com";
        let calls = Arc::new(AtomicUsize::new(0));
        let mut client = basic_local_client().await;
        client.set_resolver(
            MethodName::Web,
            Box::new(CountingResolver {
                calls: calls.clone(),
                delay: Duration::from_millis(200),
                doc: Document::new(did).unwrap(),
            }),
        );

        let cancelled = tokio::time::timeout(Duration::from_millis(20), client.resolve(did)).await;
        assert!(cancelled.is_err(), "the first resolution is cancelled");

        let later = {
            let client = client.clone();
            tokio::spawn(async move { client.resolve(did).await })
        };
        let response = tokio::time::timeout(Duration::from_secs(5), later)
            .await
            .expect("a resolution after a cancelled leader completes")
            .unwrap()
            .expect("resolve succeeds");
        assert_eq!(response.doc.id.as_str(), did);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[cfg(feature = "network")]
    #[tokio::test]
    async fn network_mode_degrades_then_falls_back_to_local() {
        // Point at a port with nothing listening: construction must neither
        // panic nor hang, and did:key must still resolve via local fallback
        // while the cache server is unreachable.
        let config = config::DIDCacheConfigBuilder::default()
            .with_network_mode("ws://127.0.0.1:9")
            .with_network_timeout(500)
            .build();
        let client = DIDCacheClient::new(config)
            .await
            .expect("client constructs in degraded mode when the server is down");

        let res = client
            .resolve(DID_KEY)
            .await
            .expect("did:key resolves locally while the cache server is down");
        assert_eq!(res.doc.id.as_str(), DID_KEY);

        // The network task is supervised, so its health is observable even
        // while it is busy reconnecting in the background.
        assert!(
            client.network_health().is_some(),
            "a network-mode client must expose supervised network-task health"
        );
    }

    /// A panic in the network task must be caught by the supervisor and the
    /// task restarted (it would otherwise die silently, leaving the SDK
    /// permanently unable to resolve over the network), with the fault
    /// recorded. Mirrors the SDK's wiring — the SDK→task receiver shared
    /// behind a `Mutex` and re-locked per (re)start — with an injected panic,
    /// and confirms a clean shutdown stops it without further restarts.
    #[cfg(feature = "network")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supervised_network_task_restarts_after_panic() {
        let (_sdk_tx, task_rx) = mpsc::channel::<WSCommands>(4);
        let task_rx = Arc::new(Mutex::new(task_rx));
        let token = CancellationToken::new();
        let supervisor = TaskSupervisor::new(token.clone());
        let registry = supervisor.registry();
        let attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));

        {
            let task_rx = task_rx.clone();
            let attempts = attempts.clone();
            supervisor.spawn("did_cache_network", false, move || {
                let task_rx = task_rx.clone();
                let attempts = attempts.clone();
                async move {
                    // Prove the shared receiver re-locks cleanly across restarts.
                    let _rx = task_rx.lock().await;
                    if attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                        panic!("injected network task panic");
                    }
                    std::future::pending::<()>().await; // stay Running until cancel
                    Ok::<(), crate::errors::DIDCacheError>(())
                }
            });
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let restarted = attempts.load(std::sync::atomic::Ordering::SeqCst) >= 2;
            let running = registry
                .get("did_cache_network")
                .map(|h| h.state == ComponentState::Running && h.restarts >= 1)
                .unwrap_or(false);
            if restarted && running {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "supervisor did not restart the network task after a panic"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            registry
                .get("did_cache_network")
                .and_then(|h| h.last_error.clone())
                .is_some_and(|e| e.contains("panicked")),
            "the panic must be recorded as the last error"
        );

        // Cancelling the token must stop the task without restarting it.
        token.cancel();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if registry
                .get("did_cache_network")
                .map(|h| h.state == ComponentState::Stopped)
                .unwrap_or(false)
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "network task did not stop on cancellation"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
