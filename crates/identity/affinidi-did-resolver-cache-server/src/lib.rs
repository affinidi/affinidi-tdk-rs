use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_rate_limit::{ClientIpExtractor, RateLimiterState};
use axum::{
    extract::{FromRef, FromRequestParts},
    http::request::Parts,
};
use statistics::Statistics;
use std::{
    convert::Infallible,
    fmt::Debug,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::sync::{Mutex, MutexGuard, Semaphore};

pub mod config;
pub mod errors;
pub mod handlers;
pub mod limits;
pub mod name_lookup;
pub mod server;
pub mod statistics;

/// Cached `did:webvh` side-files for one DID: `(did.jsonl, did-witness.json)`.
pub type WebvhLogs = (Option<String>, Option<String>);

/// Cache of raw `did:webvh` logs, keyed by DID.
///
/// The DID *document* cache does not cover these files: every resolution — cache
/// hit included — otherwise re-fetches `did.jsonl` (and `did-witness.json`) from
/// the DID's own host, so a hot DID keeps generating upstream traffic and can be
/// rate-limited by its host. Caching them here makes a document cache hit cost
/// zero upstream requests.
pub type WebvhLogCache = moka::future::Cache<String, WebvhLogs>;

#[derive(Clone)]
pub struct SharedData {
    /// When the service started.
    pub service_start_timestamp: SystemTime,
    pub stats: Arc<Mutex<Statistics>>,
    pub resolver: DIDCacheClient,
    /// Upper bound on a single upstream resolution before the request path
    /// returns an error rather than blocking the connection.
    pub resolve_timeout: Duration,
    /// Maximum accepted DID length in bytes; longer DIDs are rejected before
    /// resolution.
    pub max_did_size: usize,
    /// Shared HTTP client for did:webvh log fetches, built once at startup so
    /// connections are pooled instead of a fresh client per request.
    pub webvh_client: reqwest::Client,
    /// Cache of raw `did:webvh` logs. `None` disables it, restoring the
    /// fetch-on-every-resolution behaviour.
    pub webvh_log_cache: Option<Arc<WebvhLogCache>>,
    /// Present only when `enable_agent_names` is set. `None` means the feature
    /// is off and the route is not registered.
    pub agent_name_resolver: Option<Arc<agent_names::HttpRedirectResolver>>,
    /// Ceiling on agent name lookups fetching upstream at once.
    ///
    /// Agent name resolution turns one cheap inbound request into one outbound
    /// request to a caller-chosen host. This bounds that fan-out globally —
    /// something per-IP rate limiting cannot do, because the cap has to hold
    /// however many source addresses the load arrives from.
    pub agent_name_permits: Arc<Semaphore>,
    /// Negative cache and single-flight for agent name lookups: a failing
    /// name is not re-fetched for `agent_name_negative_cache_ttl`, and
    /// identical concurrent lookups share one fetch.
    pub agent_name_lookups: name_lookup::AgentNameLookups,
    /// The per-client limiter the HTTP layer applies. WebSocket request
    /// messages are charged to the same buckets.
    pub rate_limiter: RateLimiterState,
    /// Works out the client a request is charged to. The HTTP layer, the
    /// WebSocket message charge and the connection caps all use this one.
    pub client_ip_extractor: ClientIpExtractor,
    /// WebSocket connection caps, timeouts and message size.
    pub ws_limits: Arc<limits::WsLimits>,
}

impl<S> FromRequestParts<S> for SharedData
where
    Self: FromRef<S>,
    S: Send + Sync + Debug,
{
    type Rejection = Infallible;

    async fn from_request_parts(_parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self::from_ref(state))
    }
}

impl SharedData {
    pub async fn stats(&'_ self) -> MutexGuard<'_, Statistics> {
        self.stats.lock().await
    }
}
