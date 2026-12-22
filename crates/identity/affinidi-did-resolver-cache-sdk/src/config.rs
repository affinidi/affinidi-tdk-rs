//! Handles the initial configuration for the DID Cache Client.
//!
//! Call the [DIDCacheConfigBuilder] to create a new configuration.
//!
//! Example: Running in local mode with defaults:
//! ```rust
//! use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
//! let config = DIDCacheConfigBuilder::default().build();
//! ```
//!
//! Example: Running in network mode with custom settings:
//! ```rust,ignore
//! use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
//! let config = DIDCacheConfigBuilder::default()
//!     .with_network_mode("wss://did-cache.example.com/did/v1/ws")
//!     .with_cache_capacity(500)
//!     .with_cache_ttl(60)
//!     .with_network_timeout(10000)
//!     .with_network_cache_limit_count(200)
//!     .build();
//! ```
//!

use affinidi_did_web::HostPolicy;
#[cfg(feature = "network")]
use std::time::Duration;
use wasm_bindgen::prelude::*;

/// The default byte budget of the document cache: see
/// [`DIDCacheConfigBuilder::with_cache_max_bytes`].
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// The smallest byte budget of the document cache: room for the largest
/// document the default size guard admits (about 350 KB, a `did:peer:2` of one
/// ML-DSA-87 key, one ML-KEM-1024 key, one `MLKEM768-X25519` key and eight
/// classical keys), so one of any
/// locally resolved document fits. A smaller budget is raised to this at
/// [`DIDCacheConfigBuilder::build`]. 256 KiB until 0.11.4, which admits the
/// ML-KEM key.
pub const MIN_CACHE_MAX_BYTES: u64 = 384 * 1024;

/// Configuration for the DID Cache client.
///
/// Use the [DIDCacheConfigBuilder] to create a new configuration.
#[derive(Clone, Debug)]
#[wasm_bindgen(getter_with_clone)]
pub struct DIDCacheConfig {
    #[cfg(feature = "network")]
    pub(crate) service_address: Option<String>,
    pub(crate) cache_capacity: u32,
    pub(crate) cache_max_bytes: u64,
    pub(crate) cache_ttl: u32,
    #[cfg(feature = "network")]
    pub(crate) network_timeout: Duration,
    #[cfg(feature = "network")]
    pub(crate) network_cache_limit_count: u32,
    pub(crate) max_did_parts: usize,
    pub(crate) max_did_size_in_bytes: usize,
    #[cfg(feature = "agent-names")]
    pub(crate) agent_name_ttl: u32,
    #[cfg(feature = "agent-names")]
    pub(crate) agent_name_cache_capacity: u32,
    #[cfg(all(feature = "agent-names", feature = "network"))]
    pub(crate) agent_names_over_websocket: bool,
    #[cfg(feature = "agent-names")]
    pub(crate) resolve_shortcuts: bool,
    pub(crate) host_policy: HostPolicy,
    #[cfg(feature = "did-scid")]
    pub(crate) scid_witnesses_required: bool,
}

/// DID Cache Config Builder to construct options required for the client.
/// You must at least set the service address.
///
/// - service_address: REQUIRED: The address of the service to connect to.
/// - cache_capacity: The maximum number of items to store in the local cache (default: 100).
/// - cache_max_bytes: The approximate total size of the documents in the local cache (default: 32 MiB).
/// - cache_ttl: The time-to-live in seconds for each item in the local cache (default: 300 (5 Minutes)).
/// - network_timeout: The timeout for network requests in milliseconds (default: 5000 (5 seconds)).
/// - network_cache_limit_count: The maximum number of items to store in the network cache (default: 100).
/// - host_policy: Which hosts did:web, did:webvh, did:scid and did:webs resolution may contact (default: `PublicOnly`).
pub struct DIDCacheConfigBuilder {
    #[cfg(feature = "network")]
    service_address: Option<String>,
    cache_capacity: u32,
    cache_max_bytes: u64,
    cache_ttl: u32,
    #[cfg(feature = "network")]
    network_timeout: u32,
    #[cfg(feature = "network")]
    network_cache_limit_count: u32,
    max_did_parts: usize,
    max_did_size_in_bytes: usize,
    #[cfg(feature = "agent-names")]
    agent_name_ttl: u32,
    #[cfg(feature = "agent-names")]
    agent_name_cache_capacity: u32,
    #[cfg(all(feature = "agent-names", feature = "network"))]
    agent_names_over_websocket: bool,
    #[cfg(feature = "agent-names")]
    resolve_shortcuts: bool,
    host_policy: HostPolicy,
    #[cfg(feature = "did-scid")]
    scid_witnesses_required: bool,
}

impl Default for DIDCacheConfigBuilder {
    fn default() -> Self {
        Self {
            #[cfg(feature = "network")]
            service_address: None,
            cache_capacity: 100,
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            cache_ttl: 300,
            #[cfg(feature = "network")]
            network_timeout: 5000,
            #[cfg(feature = "network")]
            network_cache_limit_count: 100,
            max_did_parts: 12,
            max_did_size_in_bytes: 1_000,
            #[cfg(feature = "agent-names")]
            agent_name_ttl: 300,
            #[cfg(feature = "agent-names")]
            agent_name_cache_capacity: 1_000,
            #[cfg(all(feature = "agent-names", feature = "network"))]
            agent_names_over_websocket: false,
            #[cfg(feature = "agent-names")]
            resolve_shortcuts: false,
            host_policy: HostPolicy::PublicOnly,
            #[cfg(feature = "did-scid")]
            scid_witnesses_required: false,
        }
    }
}

impl DIDCacheConfigBuilder {
    /// Enables network mode and sets the service address.
    /// Example: `wss://did-cache.example.com/did/v1/ws`
    #[cfg(feature = "network")]
    pub fn with_network_mode(mut self, service_address: &str) -> Self {
        self.service_address = Some(service_address.into());
        self
    }

    /// Set the cache capacity (approx), in entries. The cache is also bounded
    /// in bytes: see [`with_cache_max_bytes`](Self::with_cache_max_bytes).
    ///
    /// `0` is raised to `1` at [`build`](Self::build): the capacity is also the
    /// divisor of the byte budget, and a cache of nothing is not a
    /// configuration this client supports (remove entries, or skip the cache,
    /// instead).
    /// Default: 100 items
    pub fn with_cache_capacity(mut self, cache_capacity: u32) -> Self {
        self.cache_capacity = cache_capacity;
        self
    }

    /// Set the approximate total size, in bytes, of the documents the local
    /// cache holds, alongside [`with_cache_capacity`](Self::with_cache_capacity):
    /// whichever bound is reached first evicts.
    ///
    /// An entry count alone does not bound memory, because what a document
    /// costs is up to whoever chose the DID: a `did:peer:2` document repeats
    /// the whole DID in every verification method's `id` and `controller` and
    /// in every relationship reference, as DID Core's absolute ids require. A
    /// document is weighed by the length of its JSON serialisation, which
    /// tracks its heap size within a small factor. After the size guard
    /// ([`with_max_did_size_in_bytes`](Self::with_max_did_size_in_bytes) at
    /// its default of 1000, and `max_did_parts` 12) the largest locally
    /// resolved document is a `did:peer:2` of one ML-DSA-87 key, one
    /// ML-KEM-1024 key, one `MLKEM768-X25519` key and eight classical keys,
    /// about 350 KB serialised; a
    /// classical `did:key` is about 1 KB and an ML-DSA-87 `did:key` about
    /// 46 KB. A document larger than the whole budget is returned but not
    /// cached.
    ///
    /// This is the operator's memory budget, so there is no maximum: set it to
    /// what the host can spare. A budget below [`MIN_CACHE_MAX_BYTES`]
    /// (384 KiB) is raised to it at [`build`](Self::build), so the largest
    /// admitted document still fits; `0` therefore does not mean "unbounded".
    ///
    /// Default: 32 MiB ([`DEFAULT_CACHE_MAX_BYTES`])
    pub fn with_cache_max_bytes(mut self, cache_max_bytes: u64) -> Self {
        self.cache_max_bytes = cache_max_bytes;
        self
    }

    /// Set the time-to-live in seconds for mutable DID methods (web, webvh, cheqd, scid)
    /// in the local cache. Immutable methods (key, peer, jwk, ethr, pkh) are cached
    /// indefinitely and only evicted by capacity pressure.
    /// Default: 300 (5 Minutes)
    pub fn with_cache_ttl(mut self, cache_ttl: u32) -> Self {
        self.cache_ttl = cache_ttl;
        self
    }

    /// Set the timeout for network requests in milliseconds.
    /// Default: 5000 (5 seconds)
    #[cfg(feature = "network")]
    pub fn with_network_timeout(mut self, network_timeout: u32) -> Self {
        self.network_timeout = network_timeout;
        self
    }

    /// Set the network cache limit count
    /// Default: 100 items
    #[cfg(feature = "network")]
    pub fn with_network_cache_limit_count(mut self, limit_count: u32) -> Self {
        self.network_cache_limit_count = limit_count;
        self
    }

    /// Set maximum number of parts after splitting method-specific-id on "."
    /// Default: 12 parts
    pub fn with_max_did_parts(mut self, max_did_parts: usize) -> Self {
        self.max_did_parts = max_did_parts;
        self
    }

    /// Set maximum size in bytes of did to be resolved
    /// Default: 1_000 bytes
    pub fn with_max_did_size_in_bytes(mut self, max_did_size_in_bytes: usize) -> Self {
        self.max_did_size_in_bytes = max_did_size_in_bytes;
        self
    }

    /// Set the time-to-live in seconds for cached agent name to DID mappings.
    ///
    /// Unlike DID documents, this **always** applies: an agent name mapping is a
    /// web redirect and is therefore always mutable, no matter how immutable the
    /// DID it points at happens to be.
    /// Default: 300 (5 minutes)
    #[cfg(feature = "agent-names")]
    pub fn with_agent_name_ttl(mut self, ttl: u32) -> Self {
        self.agent_name_ttl = ttl;
        self
    }

    /// Set the capacity of the agent name to DID mapping cache.
    ///
    /// Entries are short strings rather than whole documents, so this can be far
    /// larger than the document cache for the same memory.
    /// Default: 1000 items
    #[cfg(feature = "agent-names")]
    pub fn with_agent_name_cache_capacity(mut self, capacity: u32) -> Self {
        self.agent_name_cache_capacity = capacity;
        self
    }

    /// Also ask the cache server for agent names over the WebSocket.
    ///
    /// The cache server does name → DID → document in one exchange, run
    /// alongside the registered backends' name → DID lookup. The backends
    /// decide where the name points: the server's DID is only a hint, and its
    /// document is used only when that DID is the one the backends confirm, which
    /// saves the separate DID → document request. A name no backend confirms is
    /// an error, with or without this option.
    ///
    /// **Requires `affinidi-did-resolver-cache-server` 0.9.9 or newer.** Off by
    /// default, and deliberately not auto-detected: an older server answers a
    /// name request with a generic "failed to parse DID" error, and telling that
    /// apart from a real failure would mean matching on error strings. The
    /// failure is at least clean — a reported error, not a hang — so enabling
    /// this against an old server is safe, just useless.
    #[cfg(all(feature = "agent-names", feature = "network"))]
    pub fn with_agent_names_over_websocket(mut self, enabled: bool) -> Self {
        self.agent_names_over_websocket = enabled;
        self
    }

    /// Populate a verified [`DidShortcut`](crate::DidShortcut) on every
    /// [`resolve`](crate::DIDCacheClient::resolve), so
    /// [`display_name`](crate::ResolveResponse::display_name) yields a
    /// human-facing name instead of the DID.
    ///
    /// **Off by default.** Establishing a shortcut means resolving each name the
    /// document claims, to check it points back at this DID — a network
    /// round-trip to the naming host that a caller who only wants a document
    /// should not pay unasked. Turn it on in an application that displays DIDs
    /// to people; leave it off in a service that does not.
    #[cfg(feature = "agent-names")]
    pub fn with_resolve_shortcuts(mut self, enabled: bool) -> Self {
        self.resolve_shortcuts = enabled;
        self
    }

    /// Set which hosts `did:web`, `did:webvh`, `did:scid` and `did:webs`
    /// resolution may contact.
    ///
    /// Each names the host its document is fetched from (`did:scid` in its
    /// `src`), so whoever
    /// supplies the DID chooses where this client sends HTTP requests.
    /// [`HostPolicy::PublicOnly`] refuses loopback, private-network,
    /// link-local and other non-public hosts, whether the DID names them
    /// directly or a hostname resolves to one. [`HostPolicy::AllowPrivate`]
    /// lifts that, for local development (`did:webvh:{SCID}:localhost%3A8000`)
    /// and for deployments whose DID hosts are trusted and on a private network.
    ///
    /// Applies to the built-in did:web, did:webvh, did:scid and did:webs resolvers. A resolver
    /// installed with [`set_resolver`](crate::DIDCacheClient::set_resolver)
    /// carries its own policy.
    /// Default: `PublicOnly`
    pub fn with_host_policy(mut self, host_policy: HostPolicy) -> Self {
        self.host_policy = host_policy;
        self
    }

    /// Refuse a `did:scid:vh:1` whose latest log version is not witnessed.
    ///
    /// A version floor refuses a fork of a log this client has verified
    /// before, but a client meeting an identity for the first time has nothing
    /// to compare against, and a fork signed with a leaked update key is a
    /// valid log on its own. did:webvh witnesses are what refuse it there: a
    /// fork carries no approvals from the witnesses the genuine log names.
    /// VTI requires an identity presented as did:scid to be witnessed
    /// (VTI-KEY-165); turn this on where every did:scid you accept is.
    ///
    /// This checks that a threshold is set and met, not who the witnesses
    /// are: a forger who names witnesses of their own one version before the
    /// forged ones can meet it.
    /// Default: `false`
    #[cfg(feature = "did-scid")]
    pub fn with_scid_witnesses_required(mut self, required: bool) -> Self {
        self.scid_witnesses_required = required;
        self
    }

    /// Build the [ClientConfig].
    pub fn build(self) -> DIDCacheConfig {
        DIDCacheConfig {
            #[cfg(feature = "network")]
            service_address: self.service_address,
            // Floors, not refusals: `build` cannot fail, and both floors only
            // make the cache hold what a caller could reasonably have meant.
            cache_capacity: self.cache_capacity.max(1),
            cache_max_bytes: self.cache_max_bytes.max(MIN_CACHE_MAX_BYTES),
            cache_ttl: self.cache_ttl,
            #[cfg(feature = "network")]
            network_timeout: Duration::from_millis(self.network_timeout.into()),
            #[cfg(feature = "network")]
            network_cache_limit_count: self.network_cache_limit_count,
            max_did_parts: self.max_did_parts,
            max_did_size_in_bytes: self.max_did_size_in_bytes,
            #[cfg(feature = "agent-names")]
            agent_name_ttl: self.agent_name_ttl,
            #[cfg(feature = "agent-names")]
            agent_name_cache_capacity: self.agent_name_cache_capacity,
            #[cfg(all(feature = "agent-names", feature = "network"))]
            agent_names_over_websocket: self.agent_names_over_websocket,
            #[cfg(feature = "agent-names")]
            resolve_shortcuts: self.resolve_shortcuts,
            host_policy: self.host_policy,
            #[cfg(feature = "did-scid")]
            scid_witnesses_required: self.scid_witnesses_required,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_has_expected_values() {
        let config = DIDCacheConfigBuilder::default().build();
        assert_eq!(config.cache_capacity, 100);
        assert_eq!(config.cache_max_bytes, 32 * 1024 * 1024);
        assert_eq!(config.cache_ttl, 300);
        assert_eq!(config.max_did_parts, 12);
        assert_eq!(config.max_did_size_in_bytes, 1_000);
        assert_eq!(config.host_policy, HostPolicy::PublicOnly);
    }

    #[test]
    fn builder_overrides_host_policy() {
        let config = DIDCacheConfigBuilder::default()
            .with_host_policy(HostPolicy::AllowPrivate)
            .build();
        assert_eq!(config.host_policy, HostPolicy::AllowPrivate);
    }

    /// A zero capacity is raised to one entry, and a budget below the
    /// largest admitted document to `MIN_CACHE_MAX_BYTES`; a large budget is
    /// the operator's and is kept.
    #[test]
    fn the_cache_budget_has_floors_and_no_ceiling() {
        let config = DIDCacheConfigBuilder::default()
            .with_cache_capacity(0)
            .with_cache_max_bytes(0)
            .build();
        assert_eq!(config.cache_capacity, 1);
        assert_eq!(config.cache_max_bytes, MIN_CACHE_MAX_BYTES);

        let config = DIDCacheConfigBuilder::default()
            .with_cache_max_bytes(MIN_CACHE_MAX_BYTES - 1)
            .build();
        assert_eq!(config.cache_max_bytes, MIN_CACHE_MAX_BYTES);

        let config = DIDCacheConfigBuilder::default()
            .with_cache_max_bytes(u64::MAX)
            .build();
        assert_eq!(config.cache_max_bytes, u64::MAX);
    }

    #[test]
    fn builder_overrides_cache_max_bytes() {
        let config = DIDCacheConfigBuilder::default()
            .with_cache_max_bytes(1 << 20)
            .build();
        assert_eq!(config.cache_max_bytes, 1 << 20);
    }

    #[test]
    fn builder_overrides_cache_capacity() {
        let config = DIDCacheConfigBuilder::default()
            .with_cache_capacity(500)
            .build();
        assert_eq!(config.cache_capacity, 500);
    }

    #[test]
    fn builder_overrides_cache_ttl() {
        let config = DIDCacheConfigBuilder::default().with_cache_ttl(60).build();
        assert_eq!(config.cache_ttl, 60);
    }

    #[test]
    fn builder_overrides_max_did_parts() {
        let config = DIDCacheConfigBuilder::default()
            .with_max_did_parts(5)
            .build();
        assert_eq!(config.max_did_parts, 5);
    }

    #[test]
    fn builder_overrides_max_did_size() {
        let config = DIDCacheConfigBuilder::default()
            .with_max_did_size_in_bytes(2_000)
            .build();
        assert_eq!(config.max_did_size_in_bytes, 2_000);
    }

    #[test]
    fn builder_chaining_works() {
        let config = DIDCacheConfigBuilder::default()
            .with_cache_capacity(200)
            .with_cache_ttl(120)
            .with_max_did_parts(8)
            .with_max_did_size_in_bytes(500)
            .build();
        assert_eq!(config.cache_capacity, 200);
        assert_eq!(config.cache_ttl, 120);
        assert_eq!(config.max_did_parts, 8);
        assert_eq!(config.max_did_size_in_bytes, 500);
    }

    #[test]
    fn config_is_cloneable() {
        let config = DIDCacheConfigBuilder::default().build();
        let cloned = config.clone();
        assert_eq!(config.cache_capacity, cloned.cache_capacity);
        assert_eq!(config.cache_ttl, cloned.cache_ttl);
        assert_eq!(config.max_did_parts, cloned.max_did_parts);
        assert_eq!(config.max_did_size_in_bytes, cloned.max_did_size_in_bytes);
    }
}
