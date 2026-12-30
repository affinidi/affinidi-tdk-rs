/*!
 * Authentication credentials cache and wrapper for DID Authentication.
 *
 * Enables a TDK Profile to authenticate using its DID and secrets to other
 * services that accept DID Auth. The cache is shared across all profiles in
 * the host process and is driven by a background task reading an MPSC
 * command channel.
 *
 * The task answers cheap commands (is this pair authenticated? forget this
 * pair) itself, and runs each authentication in a task of its own, so one
 * slow service does not hold up the others. Concurrent requests for the same
 * pair share one authentication.
 *
 * Cached entries expire when their refresh token expires; expired-token
 * authentication kicks off a fresh DID Auth handshake.
 */

use affinidi_did_authentication::{
    AuthenticationType, AuthorizationTokens, CustomAuthHandlers, DIDAuthentication, RefreshCheck,
    errors::DIDAuthError, refresh_check,
};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_secrets_resolver::ThreadedSecretsResolver;
use ahash::{AHasher, RandomState};
use moka::{
    Expiry,
    future::{Cache, CacheBuilder},
    ops::compute::Op,
};
use reqwest::Client;
use std::{
    collections::HashMap,
    hash::Hasher,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
};
use tracing::{debug, warn};

/// MPSC channel buffer size for [`AuthenticationCommand`]. The task reads the
/// channel without waiting on any authentication, so it drains quickly; a
/// caller that finds it full waits for room within its own timeout.
const COMMAND_CHANNEL_CAPACITY: usize = 32;

/// Default retries for [`AuthenticationCache::authenticate_default`].
pub const DEFAULT_AUTH_RETRIES: u8 = 3;

/// Default timeout applied when no explicit timeout is supplied to
/// [`AuthenticationCache::authenticate`].
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an authentication may go on past the timeout of the call that
/// started it, to receive the answer to a request already sent.
const TIME_TO_FINISH: Duration = Duration::from_secs(30);

/// Timeout for the lightweight [`AuthenticationCache::authenticated`] check.
pub const AUTHENTICATED_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

/// Top-level Authentication Cache handle.
///
/// Cheap to clone — internally an [`Arc<mpsc::Sender>`] plus a slot for the
/// background-task `JoinHandle`.
#[derive(Clone)]
pub struct AuthenticationCache {
    tx: mpsc::Sender<AuthenticationCommand>,
    /// Holds the spawned task's `JoinHandle` until [`terminate`](Self::terminate)
    /// awaits it. `Mutex<Option<...>>` rather than `RwLock` because contention
    /// is essentially zero (start once, terminate once).
    handle: Arc<Mutex<Option<JoinHandle<()>>>>,
    /// Inner state — moved into the spawned task at [`start`](Self::start)
    /// time. After `start`, this field is `None`.
    state: Arc<Mutex<Option<AuthenticationCacheInner>>>,
    /// Profiles whose logins are signed, shared with the authenticator so a
    /// choice made before or after [`start`](Self::start) is honoured.
    login_signers: LoginSigners,
}

/// Profile DID to the DID (or DID URL) that signs its login.
type LoginSigners = Arc<RwLock<HashMap<String, String>>>;

/// Inner state owned by the background task.
struct AuthenticationCacheInner {
    channel_rx: mpsc::Receiver<AuthenticationCommand>,
    authenticator: Arc<Authenticator>,
}

/// What an authentication needs, shared by the task and every authentication
/// it runs.
struct Authenticator {
    cache: Cache<u64, AuthenticationRecord, RandomState>,
    did_resolver: DIDCacheClient,
    secrets_resolver: ThreadedSecretsResolver,
    client: Client,
    custom_handlers: Option<CustomAuthHandlers>,
    allow_insecure_http_endpoints: bool,
    login_signers: LoginSigners,
}

type AuthResponder = oneshot::Sender<Result<AuthorizationTokens, DIDAuthError>>;

/// Authentications in progress, by (pair, forced refresh), with every caller
/// waiting on each.
type Inflight = Arc<Mutex<HashMap<(u64, bool), Vec<AuthResponder>>>>;

/// MPSC commands consumed by the background authentication task.
///
/// Internal — `pub(crate)` because public methods on
/// [`AuthenticationCache`] (`authenticate`, `authenticated`, `invalidate`,
/// `terminate`) are the supported way to drive the cache.
pub(crate) enum AuthenticationCommand {
    /// Terminate the Authentication Task
    Terminate,

    /// Check if a DID is authenticated against a service.
    /// Will NOT authenticate if not already authenticated.
    Authenticated {
        profile_did: Arc<String>,
        service_endpoint_did: Arc<String>,
        tx: oneshot::Sender<Option<AuthorizationTokens>>,
    },

    /// Authenticate a DID against a service.
    Authenticate {
        profile_did: Arc<String>,
        service_endpoint_did: Arc<String>,
        retry_limit: u8,
        timeout: Duration,
        /// Force a token refresh even when the cached access token is still
        /// within its validity window (used for proactive refresh ahead of
        /// expiry). Falls back to a full handshake only if the refresh token
        /// has itself expired.
        force_refresh: bool,
        tx: AuthResponder,
    },

    /// Invalidate (remove) an authentication entry.
    Invalidate {
        profile_did: Arc<String>,
        service_endpoint_did: Arc<String>,
    },
}

/// Authentication Record stored in the cache
#[derive(Clone)]
struct AuthenticationRecord {
    tokens: AuthorizationTokens,
    type_: AuthenticationType,
}

/// Sets up expiry for the AuthenticationRecord to expire when the refresh
/// token expires. Saturating-subtracts so a token whose refresh has already
/// passed is evicted immediately rather than panicking.
impl Expiry<u64, AuthenticationRecord> for AuthenticationRecord {
    fn expire_after_create(
        &self,
        _key: &u64,
        value: &AuthenticationRecord,
        _current_time: Instant,
    ) -> Option<Duration> {
        let refresh_at = Duration::from_secs(value.tokens.refresh_expires_at);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        Some(refresh_at.saturating_sub(now))
    }
}

fn task_unavailable() -> DIDAuthError {
    DIDAuthError::TaskUnavailable(
        "the authentication task is not running (terminated, or never started)".to_string(),
    )
}

impl AuthenticationCache {
    /// Build a new [`AuthenticationCache`].
    ///
    /// # Arguments
    /// * `max_capacity` — maximum number of entries (≈ DIDs × services).
    /// * `did_resolver` — DID Resolver Cache Client.
    /// * `secrets_resolver` — `SecretsResolver`.
    /// * `client` — `reqwest::Client`.
    /// * `custom_handlers` — optional custom authentication handlers.
    ///
    /// The `#auth` endpoint of a target DID must pass
    /// [`check_service_endpoint`](crate::check_service_endpoint) with
    /// `allow_insecure_http = false`; use
    /// [`with_endpoint_policy`](Self::with_endpoint_policy) to choose.
    pub fn new(
        max_capacity: u64,
        did_resolver: &DIDCacheClient,
        secrets_resolver: ThreadedSecretsResolver,
        client: &Client,
        custom_handlers: Option<CustomAuthHandlers>,
    ) -> Self {
        Self::with_endpoint_policy(
            max_capacity,
            did_resolver,
            secrets_resolver,
            client,
            custom_handlers,
            false,
        )
    }

    /// [`new`](Self::new), choosing whether a target DID's `#auth` endpoint
    /// may be `http://` on a non-loopback host (see
    /// [`check_service_endpoint`](crate::check_service_endpoint)).
    pub fn with_endpoint_policy(
        max_capacity: u64,
        did_resolver: &DIDCacheClient,
        secrets_resolver: ThreadedSecretsResolver,
        client: &Client,
        custom_handlers: Option<CustomAuthHandlers>,
        allow_insecure_http_endpoints: bool,
    ) -> Self {
        let (tx, rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);

        let expiry_template = AuthenticationRecord {
            tokens: AuthorizationTokens::default(),
            type_: AuthenticationType::Unknown,
        };
        let cache = CacheBuilder::new(max_capacity)
            .expire_after(expiry_template)
            .build_with_hasher(ahash::RandomState::default());

        let login_signers = LoginSigners::default();
        let inner = AuthenticationCacheInner {
            channel_rx: rx,
            authenticator: Arc::new(Authenticator {
                cache,
                did_resolver: did_resolver.clone(),
                secrets_resolver,
                client: client.clone(),
                custom_handlers,
                allow_insecure_http_endpoints,
                login_signers: login_signers.clone(),
            }),
        };

        AuthenticationCache {
            tx,
            handle: Arc::new(Mutex::new(None)),
            state: Arc::new(Mutex::new(Some(inner))),
            login_signers,
        }
    }

    /// Choose whether `profile_did` signs its login (a DIDComm signed
    /// message, JWS) before encrypting it, for every service it
    /// authenticates to.
    ///
    /// `Some(sign_by)` is a DID, which signs with its first `authentication`
    /// key this agent holds a secret for (`assertionMethod` keys do not sign
    /// a login), or a DID
    /// URL, which signs with exactly that key; it must be `profile_did`'s own.
    /// A profile with no usable signing secret then fails to authenticate
    /// rather than log in unsigned. `None` (the default for every profile)
    /// logs in unsigned, as before.
    ///
    /// A signed and an unsigned login are cached apart, so changing the
    /// choice never serves a token won the other way: the next
    /// [`authenticate`](Self::authenticate) runs a new handshake. A login a
    /// [`CustomAuthHandlers`] handles cannot be signed by this crate, so with a
    /// signer set and a custom handler the login fails with
    /// [`DIDAuthError::DIDComm`] rather than go unsigned.
    pub fn set_login_signer(&self, profile_did: &str, sign_by: Option<&str>) {
        let mut signers = self
            .login_signers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match sign_by {
            Some(sign_by) => {
                signers.insert(profile_did.to_string(), sign_by.to_string());
            }
            None => {
                signers.remove(profile_did);
            }
        }
    }

    /// Spawn the background task. Idempotent — if the task is already running
    /// the call is a no-op. Synchronous because no async work happens here;
    /// the spawned task runs concurrently.
    pub fn start(&self) {
        let inner = match self.state.lock() {
            Ok(mut guard) => guard.take(),
            Err(_) => return,
        };
        let Some(inner) = inner else { return };
        let handle = tokio::spawn(run(inner));
        if let Ok(mut slot) = self.handle.lock() {
            *slot = Some(handle);
        }
    }

    /// Send a Terminate command and wait for the background task to exit.
    /// Authentications still in progress are cancelled; their callers get
    /// [`DIDAuthError::TaskUnavailable`].
    pub async fn terminate(&self) {
        let _ = self.tx.send(AuthenticationCommand::Terminate).await;
        let handle = self.handle.lock().ok().and_then(|mut slot| slot.take());
        if let Some(h) = handle {
            let _ = h.await;
        }
    }

    /// Check whether `(profile_did, service_endpoint_did)` is currently
    /// authenticated. Does not initiate a fresh handshake.
    ///
    /// `None` when the pair is not authenticated, and also when the task does
    /// not answer within [`AUTHENTICATED_QUERY_TIMEOUT`] (logged).
    pub async fn authenticated(
        &self,
        profile_did: String,
        service_endpoint_did: String,
    ) -> Option<AuthorizationTokens> {
        let (tx, rx) = oneshot::channel();
        let command = AuthenticationCommand::Authenticated {
            profile_did: Arc::new(profile_did),
            service_endpoint_did: Arc::new(service_endpoint_did),
            tx,
        };
        let exchange = async {
            self.tx.send(command).await.ok()?;
            rx.await.ok()
        };
        match tokio::time::timeout(AUTHENTICATED_QUERY_TIMEOUT, exchange).await {
            Ok(Some(tokens)) => tokens,
            Ok(None) => {
                warn!("Authentication task is not running; authenticated() answers None");
                None
            }
            Err(_) => {
                warn!("Timeout reached during authenticated() check");
                None
            }
        }
    }

    /// Authenticate `profile_did` against `service_endpoint_did`. If a valid
    /// cached record exists and is not due for refresh, returns it directly.
    /// Otherwise runs a fresh DID Auth handshake (or a refresh if the access
    /// token has expired but the refresh token is still valid).
    ///
    /// Concurrent calls for the same pair share one handshake; calls for
    /// different pairs run concurrently.
    ///
    /// When no call waits for a handshake any more, because each timed out or
    /// its future was dropped, the handshake ends before its next step. A
    /// request already sent is waited for, and after a refresh the handshake
    /// runs to its end, so no refresh token that was used stays in the cache
    /// and no session is left that nobody holds. A login by custom handlers is
    /// not ended once a handler runs.
    ///
    /// All that has a limit: 30 seconds after the `timeout` of the call that
    /// started it a handshake is cancelled. Tokens it was to refresh are
    /// dropped from the cache then, as they may have been used.
    ///
    /// # Arguments
    /// * `profile_did` — DID of the Profile.
    /// * `service_endpoint_did` — DID of the Service Endpoint.
    /// * `retry_limit` — How many times to retry the authentication.
    /// * `timeout` — Optional override; defaults to [`DEFAULT_AUTH_TIMEOUT`].
    ///
    /// # Errors
    /// [`DIDAuthError::Timeout`] when no result arrives within `timeout`
    /// (from handing the request to the task to its answer);
    /// [`DIDAuthError::TaskUnavailable`] when the task is not running; or the
    /// authentication's own error.
    pub async fn authenticate(
        &self,
        profile_did: String,
        service_endpoint_did: String,
        retry_limit: u8,
        timeout: Option<Duration>,
    ) -> Result<AuthorizationTokens, DIDAuthError> {
        self.request_authentication(
            profile_did,
            service_endpoint_did,
            retry_limit,
            timeout.unwrap_or(DEFAULT_AUTH_TIMEOUT),
            false,
        )
        .await
    }

    /// Convenience helper using [`DEFAULT_AUTH_RETRIES`] and the default
    /// timeout. Equivalent to `authenticate(p, s, DEFAULT_AUTH_RETRIES, None)`.
    pub async fn authenticate_default(
        &self,
        profile_did: String,
        service_endpoint_did: String,
    ) -> Result<AuthorizationTokens, DIDAuthError> {
        self.authenticate(
            profile_did,
            service_endpoint_did,
            DEFAULT_AUTH_RETRIES,
            None,
        )
        .await
    }

    /// Force a token refresh for the given pair, regardless of whether the
    /// cached access token is still within its validity window.
    ///
    /// This drives the refresh-token flow (a fresh access token is minted from
    /// the still-valid refresh token, with the mediator re-checking that the
    /// DID is still allowed to connect); it falls back to a full handshake only
    /// if the refresh token has itself expired or there is no cached record.
    ///
    /// Used for *proactive* refresh ahead of expiry (e.g. a long-lived
    /// WebSocket that must reconnect with a fresh token before the server
    /// closes the socket at token expiry). After this returns, a subsequent
    /// [`authenticate`](Self::authenticate) returns the freshly cached token.
    pub async fn refresh(
        &self,
        profile_did: String,
        service_endpoint_did: String,
    ) -> Result<AuthorizationTokens, DIDAuthError> {
        self.request_authentication(
            profile_did,
            service_endpoint_did,
            DEFAULT_AUTH_RETRIES,
            DEFAULT_AUTH_TIMEOUT,
            true,
        )
        .await
    }

    /// Hand an authentication to the task and wait for its result, all within
    /// `timeout`.
    async fn request_authentication(
        &self,
        profile_did: String,
        service_endpoint_did: String,
        retry_limit: u8,
        timeout: Duration,
        force_refresh: bool,
    ) -> Result<AuthorizationTokens, DIDAuthError> {
        let (tx, rx) = oneshot::channel();
        let command = AuthenticationCommand::Authenticate {
            profile_did: Arc::new(profile_did.clone()),
            service_endpoint_did: Arc::new(service_endpoint_did.clone()),
            retry_limit,
            timeout,
            force_refresh,
            tx,
        };
        let exchange = async {
            self.tx
                .send(command)
                .await
                .map_err(|_| task_unavailable())?;
            rx.await.map_err(|_| task_unavailable())?
        };
        match tokio::time::timeout(timeout, exchange).await {
            Ok(result) => result,
            Err(_) => {
                warn!(
                    profile = %profile_did,
                    service = %service_endpoint_did,
                    "Timeout reached during authentication"
                );
                Err(DIDAuthError::Timeout(format!(
                    "{profile_did} to {service_endpoint_did}: no result within {timeout:?}"
                )))
            }
        }
    }

    /// Send an Invalidate command for the given pair, dropping any cached
    /// tokens. Best-effort — failures to enqueue are logged.
    pub async fn invalidate(&self, profile_did: String, service_endpoint_did: String) {
        if let Err(e) = self
            .tx
            .send(AuthenticationCommand::Invalidate {
                profile_did: Arc::new(profile_did),
                service_endpoint_did: Arc::new(service_endpoint_did),
            })
            .await
        {
            warn!(error = %e, "Failed to send Invalidate command");
        }
    }
}

/// Background task entry point. Owns `inner` for its lifetime — when this
/// future completes, the task exits, cancelling the authentications still in
/// progress.
async fn run(mut inner: AuthenticationCacheInner) {
    let inflight: Inflight = Arc::default();
    let mut authentications = JoinSet::new();
    loop {
        tokio::select! {
            command = inner.channel_rx.recv() => {
                if inner.handle_command(command, &inflight, &mut authentications).await {
                    break;
                }
            }
            Some(finished) = authentications.join_next(), if !authentications.is_empty() => {
                if let Err(e) = finished {
                    warn!(error = %e, "authentication task failed");
                }
            }
        }
    }
    authentications.shutdown().await;
    debug!("Exiting Authentication Task");
}

impl AuthenticationCacheInner {
    /// Returns `true` when the task should exit.
    async fn handle_command(
        &self,
        command: Option<AuthenticationCommand>,
        inflight: &Inflight,
        authentications: &mut JoinSet<()>,
    ) -> bool {
        match command {
            Some(AuthenticationCommand::Terminate) => {
                debug!("Terminating Authentication Task");
                true
            }
            Some(AuthenticationCommand::Authenticated {
                profile_did,
                service_endpoint_did,
                tx,
            }) => {
                let (key, _) = self
                    .authenticator
                    .login_key(&profile_did, &service_endpoint_did);
                let result = self.authenticator.cache.get(&key).await.map(|r| r.tokens);
                debug!(
                    profile = %profile_did,
                    service = %service_endpoint_did,
                    cached = result.is_some(),
                    "checked authentication state"
                );
                let _ = tx.send(result);
                false
            }
            Some(AuthenticationCommand::Authenticate {
                profile_did,
                service_endpoint_did,
                tx,
                retry_limit,
                timeout,
                force_refresh,
            }) => {
                // The signing choice is fixed here, for the whole handshake, so
                // the cache entry it fills is the one keyed by it.
                let (key, sign_by) = self
                    .authenticator
                    .login_key(&profile_did, &service_endpoint_did);
                let flight = (key, force_refresh);
                {
                    let Ok(mut waiting) = inflight.lock() else {
                        let _ = tx.send(Err(task_unavailable()));
                        return false;
                    };
                    if let Some(waiters) = waiting.get_mut(&flight) {
                        debug!(
                            profile = %profile_did,
                            service = %service_endpoint_did,
                            "joining the authentication in progress"
                        );
                        waiters.push(tx);
                        return false;
                    }
                    waiting.insert(flight, vec![tx]);
                }

                let authenticator = self.authenticator.clone();
                let inflight = inflight.clone();
                authentications.spawn(async move {
                    // Each caller keeps its own timeout, and the login ends
                    // before its next request once none waits. Dropped at once,
                    // it could leave a used refresh token in the cache, or a
                    // session nobody holds.
                    let stopped = AtomicBool::new(false);
                    let limit = timeout.saturating_add(TIME_TO_FINISH);
                    let before = authenticator.cache.get(&key).await;
                    let result = match tokio::time::timeout(
                        limit,
                        authenticator.authenticate(
                            key,
                            &profile_did,
                            &service_endpoint_did,
                            retry_limit,
                            force_refresh,
                            sign_by,
                            &|| still_wanted(&inflight, &flight, &stopped),
                        ),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(_) => {
                            warn!(
                                profile = %profile_did,
                                service = %service_endpoint_did,
                                "authentication did not finish within {limit:?}; cancelled"
                            );
                            if let Some(before) = before {
                                authenticator.forget(key, &before.tokens).await;
                            }
                            Err(DIDAuthError::Timeout(format!(
                                "{profile_did} to {service_endpoint_did}: authentication did \
                                 not finish within {limit:?}"
                            )))
                        }
                    };
                    // Its place is given up already, and may be taken by a
                    // later login for the same pair: leave that one's waiters.
                    if stopped.load(Ordering::Relaxed) {
                        debug!(
                            profile = %profile_did,
                            service = %service_endpoint_did,
                            "nobody waits for this authentication any more; stopped"
                        );
                        return;
                    }
                    let waiters = inflight
                        .lock()
                        .ok()
                        .and_then(|mut waiting| waiting.remove(&flight))
                        .unwrap_or_default();
                    for waiter in waiters {
                        let _ = waiter.send(result.clone());
                    }
                });
                false
            }
            Some(AuthenticationCommand::Invalidate {
                profile_did,
                service_endpoint_did,
            }) => {
                debug!(
                    profile = %profile_did,
                    service = %service_endpoint_did,
                    "invalidating authentication record"
                );
                // The unsigned record and the current signer's: either may
                // hold this pair's session. A record won under an earlier
                // signer is never read again and only waits to expire.
                let (signed, _) = self
                    .authenticator
                    .login_key(&profile_did, &service_endpoint_did);
                for key in [hash(&profile_did, &service_endpoint_did, None), signed] {
                    self.authenticator.cache.invalidate(&key).await;
                }
                false
            }
            None => {
                warn!("Authentication Task channel closed unexpectedly");
                true
            }
        }
    }
}

/// Does anyone still wait for the authentication `flight`? When everyone has
/// gone, its place is given up in the same step, so a request that comes later
/// starts an authentication of its own instead of joining one that is ending.
/// `stopped` records that, and the answer stays `false` from then on.
fn still_wanted(
    inflight: &Mutex<HashMap<(u64, bool), Vec<AuthResponder>>>,
    flight: &(u64, bool),
    stopped: &AtomicBool,
) -> bool {
    if stopped.load(Ordering::Relaxed) {
        return false;
    }
    let mut waiting = inflight
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let wanted = waiting
        .get(flight)
        .is_some_and(|waiters| waiters.iter().any(|waiter| !waiter.is_closed()));
    if !wanted {
        waiting.remove(flight);
        stopped.store(true, Ordering::Relaxed);
    }
    wanted
}

impl Authenticator {
    /// The cache key of the pair, and the signer its login uses: an unsigned
    /// login and logins signed by different keys never share an entry.
    fn login_key(&self, profile_did: &str, service_endpoint_did: &str) -> (u64, Option<String>) {
        let sign_by = self
            .login_signers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(profile_did)
            .cloned();
        (
            hash(profile_did, service_endpoint_did, sign_by.as_deref()),
            sign_by,
        )
    }

    /// Drop `tokens` from the cache, unless others took their place.
    async fn forget(&self, key: u64, tokens: &AuthorizationTokens) {
        self.cache
            .entry(key)
            .and_compute_with(|entry| {
                let same = entry.is_some_and(|entry| {
                    entry.into_value().tokens.refresh_token == tokens.refresh_token
                });
                std::future::ready(if same { Op::Remove } else { Op::Nop })
            })
            .await;
    }

    /// Authenticate the pair: the cached tokens when still good, else a
    /// refresh or a full handshake, whose tokens are cached.
    #[allow(clippy::too_many_arguments)]
    async fn authenticate(
        &self,
        key: u64,
        profile_did: &str,
        service_endpoint_did: &str,
        retry_limit: u8,
        force_refresh: bool,
        sign_by: Option<String>,
        wanted: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<AuthorizationTokens, DIDAuthError> {
        debug!(
            profile = %profile_did,
            service = %service_endpoint_did,
            force_refresh,
            "authenticating"
        );

        let mut auth = if let Some(record) = self.cache.get(&key).await {
            // `force_refresh` skips the "still valid → return cached" path and
            // forces a refresh, but still degrades to a full handshake if the
            // refresh token has itself expired.
            let check = if force_refresh {
                match refresh_check(&record.tokens) {
                    RefreshCheck::Expired => RefreshCheck::Expired,
                    _ => RefreshCheck::Refresh,
                }
            } else {
                refresh_check(&record.tokens)
            };
            match check {
                RefreshCheck::Ok => {
                    debug!("Cached tokens valid; returning");
                    return Ok(record.tokens);
                }
                RefreshCheck::Refresh => {
                    debug!("Refresh needed");
                    DIDAuthentication {
                        type_: record.type_,
                        tokens: Some(record.tokens.clone()),
                        authenticated: true,
                        custom_handlers: self.custom_handlers.clone(),
                        sign_by: sign_by.clone(),
                    }
                }
                RefreshCheck::Expired => {
                    debug!("Tokens expired; running fresh authentication");
                    DIDAuthentication::new()
                        .with_custom_handlers(self.custom_handlers.clone())
                        .with_sign_by(sign_by)
                }
            }
        } else {
            DIDAuthentication::new()
                .with_custom_handlers(self.custom_handlers.clone())
                .with_sign_by(sign_by)
        };

        check_auth_endpoint(
            service_endpoint_did,
            &self.did_resolver,
            self.allow_insecure_http_endpoints,
        )
        .await?;

        // A forced refresh has to say so. `authenticate` re-derives the
        // decision from the token's expiry and refreshes only inside the last
        // five seconds of its life — which is never true of a *proactive*
        // refresh, whose whole point is to run while the token is still good.
        // Asking through `authenticate` therefore returned the same token, and
        // the caller acted on a refresh that had not happened; a transport
        // that rebuilds its connection to carry the new token then rebuilt it
        // onto the old one, over and over, until the token actually expired.
        //
        // A failure of the refresh is not fatal: a login follows, which is what
        // an expired refresh token needs anyway.
        if let Err(e) = auth
            .authenticate_while_wanted(
                profile_did,
                service_endpoint_did,
                &self.did_resolver,
                &self.secrets_resolver,
                &self.client,
                i32::from(retry_limit),
                force_refresh,
                wanted,
            )
            .await
        {
            warn!(profile = %profile_did, service = %service_endpoint_did, error = %e, "authentication failed");
            return Err(e);
        }

        let Some(tokens) = auth.tokens else {
            return Err(DIDAuthError::AuthenticationAbort(
                "Internal Error: Authenticated ok, but no tokens".to_string(),
            ));
        };
        self.cache
            .insert(
                key,
                AuthenticationRecord {
                    tokens: tokens.clone(),
                    type_: auth.type_,
                },
            )
            .await;
        Ok(tokens)
    }
}

/// Refuse to authenticate against a target DID whose `#auth` service endpoint
/// fails [`check_service_endpoint`](crate::check_service_endpoint): the
/// challenge response and refresh token would be sent there.
///
/// A target that is not a DID, or a DID without an `#auth` service, is left to
/// the authentication flow (a custom handler may not use `#auth` at all).
async fn check_auth_endpoint(
    service_endpoint_did: &str,
    did_resolver: &DIDCacheClient,
    allow_insecure_http: bool,
) -> Result<(), DIDAuthError> {
    if !service_endpoint_did.starts_with("did:") {
        return Ok(());
    }
    let resolved = did_resolver.resolve(service_endpoint_did).await?;
    let Some(endpoint) = DIDAuthentication::find_service_endpoint(&resolved.doc) else {
        return Ok(());
    };
    crate::check_service_endpoint(&endpoint, allow_insecure_http).map_err(|e| {
        DIDAuthError::AuthenticationAbort(format!(
            "{service_endpoint_did}: refusing to authenticate: {e}"
        ))
    })
}

/// Hash key for the auth cache. Writes both DIDs through the hasher with a
/// length-prefix between them, avoiding the "ab|c" vs "a|bc" collision class
/// without allocating an intermediate string.
fn hash(profile_did: &str, service_endpoint_did: &str, signer: Option<&str>) -> u64 {
    let mut hasher = AHasher::default();
    hasher.write(profile_did.as_bytes());
    // length-prefix delimiter to disambiguate concatenations
    hasher.write_u64(profile_did.len() as u64);
    hasher.write(service_endpoint_did.as_bytes());
    hasher.write_u64(service_endpoint_did.len() as u64);
    // A login signed by one key is a different session from an unsigned one
    // and from one signed by another key: moving a profile to a new signer
    // (an ML-DSA key in place of an Ed25519 one, say) must not keep serving a
    // token the old key won.
    match signer {
        Some(signer) => {
            hasher.write_u8(1);
            hasher.write(signer.as_bytes());
        }
        None => hasher.write_u8(0),
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_did_authentication::{AuthenticationType, AuthorizationTokens};
    use moka::future::CacheBuilder;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// Cache evicts entries once the refresh-token expiry is reached. Uses
    /// real time because `moka` reads `std::time::Instant`; ~2 seconds.
    #[tokio::test]
    async fn cache_expires_at_refresh_token_lifetime() {
        let template = AuthenticationRecord {
            tokens: AuthorizationTokens::default(),
            type_: AuthenticationType::Unknown,
        };
        let cache = CacheBuilder::new(1)
            .expire_after(template)
            .build_with_hasher(ahash::RandomState::default());

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        cache
            .insert(
                1,
                AuthenticationRecord {
                    tokens: AuthorizationTokens {
                        access_token: "access".into(),
                        access_expires_at: now.as_secs() + 1,
                        refresh_token: "refresh".into(),
                        refresh_expires_at: now.as_secs() + 1,
                    },
                    type_: AuthenticationType::Unknown,
                },
            )
            .await;
        assert!(cache.contains_key(&1));

        tokio::time::sleep(Duration::from_secs(2)).await;
        cache.run_pending_tasks().await;

        assert!(!cache.contains_key(&1));
        assert!(cache.get(&1).await.is_none());
    }

    /// `expire_after_create` returns ZERO instead of panicking when the
    /// refresh token is already expired (regression test for #SECURITY-2).
    #[test]
    fn expire_after_create_handles_already_expired() {
        let template = AuthenticationRecord {
            tokens: AuthorizationTokens::default(),
            type_: AuthenticationType::Unknown,
        };
        let already_expired = AuthenticationRecord {
            tokens: AuthorizationTokens {
                access_token: "a".into(),
                access_expires_at: 1, // 1970
                refresh_token: "r".into(),
                refresh_expires_at: 1,
            },
            type_: AuthenticationType::Unknown,
        };
        let ttl = template.expire_after_create(&0u64, &already_expired, Instant::now());
        assert_eq!(ttl, Some(Duration::ZERO));
    }

    /// Hash is deterministic and order-sensitive.
    #[test]
    fn hash_is_order_sensitive() {
        let h1 = hash("did:a", "did:b", None);
        let h2 = hash("did:b", "did:a", None);
        let h3 = hash("did:a", "did:b", None);
        assert_eq!(h1, h3);
        assert_ne!(h1, h2);
    }

    /// Length-prefix prevents collisions of pathological concatenations.
    #[test]
    fn hash_avoids_concat_collision() {
        // "ab"+"c" vs "a"+"bc" must not collide.
        let h_ab_c = hash("ab", "c", None);
        let h_a_bc = hash("a", "bc", None);
        assert_ne!(h_ab_c, h_a_bc);
    }

    /// An unsigned login and logins signed by different keys of one profile
    /// are cached apart, and the endpoint and signer cannot run together.
    #[test]
    fn hash_keys_on_the_signer() {
        let unsigned = hash("did:a", "did:m", None);
        let ed25519 = hash("did:a", "did:m", Some("did:a#ed25519"));
        let ml_dsa = hash("did:a", "did:m", Some("did:a#ml-dsa-87"));
        assert_ne!(unsigned, ed25519);
        assert_ne!(ed25519, ml_dsa);
        assert_eq!(ed25519, hash("did:a", "did:m", Some("did:a#ed25519")));
        assert_ne!(
            hash("did:a", "did:mx", Some("y")),
            hash("did:a", "did:m", Some("xy"))
        );
    }

    /// The task side of the cache, driven by a custom authentication handler
    /// so no service is needed: a target ending in `slow` takes `SLOW`, one
    /// ending in `hang` never finishes, anything else answers at once.
    mod concurrency {
        use super::super::*;
        use affinidi_did_authentication::{CustomAuthHandler, CustomAuthHandlers};
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
        use std::{
            future::Future,
            pin::Pin,
            sync::atomic::{AtomicUsize, Ordering},
        };

        const SLOW: Duration = Duration::from_secs(3);

        #[derive(Default)]
        struct Handler {
            calls: AtomicUsize,
            cancelled: Arc<AtomicUsize>,
        }

        /// Counts a handshake dropped before it finished.
        struct CancelGuard(Arc<AtomicUsize>);

        impl Drop for CancelGuard {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn tokens() -> AuthorizationTokens {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            AuthorizationTokens {
                access_token: "access".into(),
                access_expires_at: now + 3600,
                refresh_token: "refresh".into(),
                refresh_expires_at: now + 7200,
            }
        }

        impl CustomAuthHandler for Handler {
            fn authenticate<'a>(
                &'a self,
                _profile_did: &'a str,
                endpoint_did: &'a str,
                _did_resolver: &'a DIDCacheClient,
                _client: &'a Client,
            ) -> Pin<Box<dyn Future<Output = Result<AuthorizationTokens, DIDAuthError>> + Send + 'a>>
            {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let cancelled = self.cancelled.clone();
                Box::pin(async move {
                    if endpoint_did.ends_with("hang") {
                        let guard = CancelGuard(cancelled);
                        std::future::pending::<()>().await;
                        std::mem::forget(guard);
                    } else if endpoint_did.ends_with("slow") {
                        tokio::time::sleep(SLOW).await;
                    }
                    Ok(tokens())
                })
            }
        }

        async fn cache(handler: Arc<Handler>) -> AuthenticationCache {
            let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            let (secrets, _task) = ThreadedSecretsResolver::new(None).await;
            let cache = AuthenticationCache::new(
                100,
                &resolver,
                secrets,
                &Client::new(),
                Some(CustomAuthHandlers::new().with_auth_handler(handler)),
            );
            cache.start();
            cache
        }

        async fn cache_and_authenticator() -> (AuthenticationCache, Arc<Authenticator>) {
            let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            let (secrets, _task) = ThreadedSecretsResolver::new(None).await;
            let cache = AuthenticationCache::new(100, &resolver, secrets, &Client::new(), None);
            let authenticator = cache
                .state
                .lock()
                .unwrap()
                .as_ref()
                .expect("not started yet")
                .authenticator
                .clone();
            cache.start();
            (cache, authenticator)
        }

        /// One slow service no longer holds up authentication to the others,
        /// nor the `authenticated()` probe.
        #[tokio::test]
        async fn a_slow_authentication_does_not_hold_up_the_others() {
            let handler = Arc::new(Handler::default());
            let cache = cache(handler.clone()).await;

            let slow = {
                let cache = cache.clone();
                tokio::spawn(async move {
                    cache
                        .authenticate(
                            "did:example:alice".into(),
                            "https://slow".into(),
                            1,
                            Some(Duration::from_secs(10)),
                        )
                        .await
                })
            };
            tokio::time::sleep(Duration::from_millis(100)).await;

            let started = std::time::Instant::now();
            cache
                .authenticate_default("did:example:alice".into(), "https://fast".into())
                .await
                .expect("the fast service authenticates");
            assert!(
                cache
                    .authenticated("did:example:alice".into(), "https://fast".into())
                    .await
                    .is_some()
            );
            assert!(started.elapsed() < SLOW / 2, "{:?}", started.elapsed());

            slow.await
                .unwrap()
                .expect("the slow service authenticates too");
        }

        /// Concurrent requests for one pair share one handshake.
        #[tokio::test]
        async fn concurrent_requests_for_one_pair_share_one_handshake() {
            let handler = Arc::new(Handler::default());
            let cache = cache(handler.clone()).await;

            let mut requests = Vec::new();
            for _ in 0..10 {
                let cache = cache.clone();
                requests.push(tokio::spawn(async move {
                    cache
                        .authenticate(
                            "did:example:alice".into(),
                            "https://slow".into(),
                            1,
                            Some(Duration::from_secs(10)),
                        )
                        .await
                }));
            }
            for request in requests {
                request.await.unwrap().expect("authenticated");
            }
            assert_eq!(handler.calls.load(Ordering::SeqCst), 1);

            // And the result is cached.
            cache
                .authenticate_default("did:example:alice".into(), "https://slow".into())
                .await
                .unwrap();
            assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
        }

        /// The caller is told its login timed out; a handler that never ends is
        /// cancelled later.
        #[tokio::test(start_paused = true)]
        async fn a_timed_out_authentication_is_cancelled() {
            let handler = Arc::new(Handler::default());
            let cancelled = handler.cancelled.clone();
            let cache = cache(handler.clone()).await;

            let err = cache
                .authenticate(
                    "did:example:alice".into(),
                    "https://hang".into(),
                    1,
                    Some(Duration::from_millis(200)),
                )
                .await
                .expect_err("never finishes");
            assert!(matches!(err, DIDAuthError::Timeout(_)), "{err:?}");
            assert!(err.is_retryable());

            tokio::time::sleep(TIME_TO_FINISH - Duration::from_secs(1)).await;
            assert_eq!(cancelled.load(Ordering::SeqCst), 0);
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(cancelled.load(Ordering::SeqCst), 1);
        }

        /// A signed and an unsigned login of one profile are cached apart: the
        /// choice never serves a token won the other way, and it is per profile.
        #[tokio::test]
        async fn a_signed_and_an_unsigned_login_do_not_share_a_token() {
            // The authenticator is shared with the running task, so records can
            // be placed under the keys it uses.
            let (cache, authenticator) = cache_and_authenticator().await;
            let (alice, bob, service) = ("did:example:alice", "did:example:bob", "https://fast");
            let tagged = |tag: &str| AuthenticationRecord {
                tokens: AuthorizationTokens {
                    access_token: tag.into(),
                    ..tokens()
                },
                type_: AuthenticationType::AffinidiMessaging,
            };
            let seen = |profile: &'static str| {
                let cache = cache.clone();
                async move {
                    cache
                        .authenticated(profile.into(), service.into())
                        .await
                        .map(|t| t.access_token)
                }
            };
            let place = |profile: &str, tag: &str| {
                let authenticator = authenticator.clone();
                let (key, _) = authenticator.login_key(profile, service);
                let record = tagged(tag);
                async move { authenticator.cache.insert(key, record).await }
            };

            place(alice, "unsigned").await;
            place(bob, "bob").await;
            assert_eq!(seen(alice).await.as_deref(), Some("unsigned"));

            cache.set_login_signer(alice, Some(alice));
            assert_eq!(
                seen(alice).await,
                None,
                "the unsigned token is not the signed one"
            );
            place(alice, "signed").await;
            assert_eq!(seen(alice).await.as_deref(), Some("signed"));
            // Per profile: bob is untouched by alice's choice.
            assert_eq!(seen(bob).await.as_deref(), Some("bob"));

            // Back to unsigned: the unsigned token is still there.
            cache.set_login_signer(alice, None);
            assert_eq!(seen(alice).await.as_deref(), Some("unsigned"));

            // Invalidating forgets both, whichever choice is current.
            cache.set_login_signer(alice, Some(alice));
            cache.invalidate(alice.into(), service.into()).await;
            assert_eq!(seen(alice).await, None, "the signed record is gone");
            cache.set_login_signer(alice, None);
            assert_eq!(seen(alice).await, None, "the unsigned record is gone");
            assert_eq!(seen(bob).await.as_deref(), Some("bob"));
        }

        /// A custom handler cannot sign, so a signer set for the profile fails
        /// the login before the handler runs, and nothing is cached.
        #[tokio::test]
        async fn a_custom_handler_with_a_login_signer_errors() {
            let handler = Arc::new(Handler::default());
            let cache = cache(handler.clone()).await;
            let alice = "did:example:alice";
            cache.set_login_signer(alice, Some(alice));
            let err = cache
                .authenticate_default(alice.into(), "https://fast".into())
                .await
                .expect_err("cannot be signed");
            assert!(matches!(err, DIDAuthError::DIDComm(_)), "{err:?}");
            assert_eq!(handler.calls.load(Ordering::SeqCst), 0);
            assert!(
                cache
                    .authenticated(alice.into(), "https://fast".into())
                    .await
                    .is_none()
            );
        }

        /// The choice reaches `DIDAuthentication`: a login that must be signed
        /// fails at signing for want of a signing secret, where the same
        /// profile's unsigned login gets past that point.
        #[tokio::test]
        async fn a_requested_login_signer_reaches_did_authentication() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let mut request = [0u8; 8192];
                    let _ = socket.read(&mut request).await;
                    let body = r#"{"sessionId":"s-1","data":{"challenge":"c-1"}}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            });

            let alice = "did:example:alice";
            let signing = affinidi_secrets_resolver::secrets::Secret::generate_ed25519(None, None);
            let doc: affinidi_did_common::Document = serde_json::from_value(serde_json::json!({
                "id": alice,
                "verificationMethod": [{
                    "id": format!("{alice}#key-1"),
                    "type": "Multikey",
                    "controller": alice,
                    "publicKeyMultibase": signing.get_public_keymultibase().unwrap(),
                }],
                "authentication": [format!("{alice}#key-1")],
            }))
            .unwrap();
            let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            resolver.add_did_document(alice, doc).await;
            let (secrets, _task) = ThreadedSecretsResolver::new(None).await;
            let cache = AuthenticationCache::new(10, &resolver, secrets, &Client::new(), None);
            cache.start();

            let unsigned = cache
                .authenticate(alice.into(), url.clone(), 1, Some(Duration::from_secs(5)))
                .await
                .expect_err("no keys at all");
            assert!(
                !unsigned.to_string().contains("signing the message"),
                "{unsigned}"
            );

            cache.set_login_signer(alice, Some(alice));
            let signed = cache
                .authenticate(alice.into(), url, 1, Some(Duration::from_secs(5)))
                .await
                .expect_err("no signing secret");
            assert!(matches!(signed, DIDAuthError::DIDComm(_)), "{signed:?}");
            assert!(
                signed.to_string().contains("signing the message"),
                "{signed}"
            );
        }

        /// A login service on a loopback port that holds back its answers to
        /// one path until it is released.
        struct LoginService {
            asked: Mutex<Vec<String>>,
            held: &'static str,
            release: tokio::sync::Semaphore,
            refuse_refresh: bool,
        }

        const ALICE: &str = "did:web:alice.example";
        const SERVICE: &str = "did:web:service.example";

        impl LoginService {
            async fn answer(&self, mut socket: tokio::net::TcpStream) {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut request = vec![0u8; 65536];
                let n = socket.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..n]).into_owned();
                let path = match request.split(' ').nth(1) {
                    Some("/authenticate") => "/",
                    Some(path) => path.trim_start_matches("/authenticate"),
                    None => "",
                }
                .to_string();
                self.asked.lock().unwrap().push(path.clone());
                if path == self.held {
                    self.release.acquire().await.unwrap().forget();
                }
                let session = |token: &str| {
                    let AuthorizationTokens {
                        access_expires_at,
                        refresh_expires_at,
                        ..
                    } = tokens();
                    serde_json::json!({"sessionId": "s", "data": {
                        "access_token": token,
                        "access_expires_at": access_expires_at,
                        "refresh_token": format!("{token}-refresh"),
                        "refresh_expires_at": refresh_expires_at,
                    }})
                    .to_string()
                };
                let (status, body) = match path.as_str() {
                    "/challenge" => (
                        "200 OK",
                        r#"{"sessionId":"s","data":{"challenge":"c"}}"#.to_string(),
                    ),
                    "/refresh" if self.refuse_refresh => ("400 Bad Request", String::new()),
                    "/refresh" => ("200 OK", session("refreshed")),
                    _ => ("200 OK", session("login")),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }

            fn asked(&self) -> Vec<String> {
                self.asked.lock().unwrap().clone()
            }
        }

        async fn eventually(what: &str, mut done: impl AsyncFnMut() -> bool) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !done().await {
                assert!(Instant::now() < deadline, "{what}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        /// A cache in which alice can log in to a [`LoginService`].
        async fn cache_with_service(
            held: &'static str,
            refuse_refresh: bool,
        ) -> (AuthenticationCache, Arc<Authenticator>, Arc<LoginService>) {
            use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};

            let service = Arc::new(LoginService {
                asked: Mutex::default(),
                held,
                release: tokio::sync::Semaphore::new(0),
                refuse_refresh,
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let serving = service.clone();
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let serving = serving.clone();
                    tokio::spawn(async move { serving.answer(socket).await });
                }
            });

            let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            let (secrets, _task) = ThreadedSecretsResolver::new(None).await;
            for did in [ALICE, SERVICE] {
                let key = Secret::generate_x25519(Some(&format!("{did}#x")), None).unwrap();
                let doc = serde_json::from_value(serde_json::json!({
                    "id": did,
                    "verificationMethod": [{
                        "id": format!("{did}#x"),
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": key.get_public_multikey().unwrap(),
                    }],
                    "keyAgreement": [format!("{did}#x")],
                    "service": [{
                        "id": format!("{did}#auth"),
                        "type": "Authentication",
                        "serviceEndpoint": format!("{url}/authenticate"),
                    }],
                }))
                .unwrap();
                resolver.add_did_document(did, doc).await;
                if did == ALICE {
                    secrets.insert(key).await;
                }
            }
            let cache = AuthenticationCache::with_endpoint_policy(
                100,
                &resolver,
                secrets,
                &Client::new(),
                None,
                true,
            );
            let authenticator = cache
                .state
                .lock()
                .unwrap()
                .as_ref()
                .expect("not started yet")
                .authenticator
                .clone();
            cache.start();
            (cache, authenticator, service)
        }

        fn log_in(
            cache: &AuthenticationCache,
        ) -> JoinHandle<Result<AuthorizationTokens, DIDAuthError>> {
            let cache = cache.clone();
            tokio::spawn(async move {
                cache
                    .authenticate_default(ALICE.into(), SERVICE.into())
                    .await
            })
        }

        /// Cache tokens of alice's that need a refresh.
        async fn hold_expired_tokens(authenticator: &Authenticator) {
            let (key, _) = authenticator.login_key(ALICE, SERVICE);
            let record = AuthenticationRecord {
                tokens: AuthorizationTokens {
                    access_token: "old".into(),
                    access_expires_at: 1,
                    ..tokens()
                },
                type_: AuthenticationType::AffinidiMessaging,
            };
            authenticator.cache.insert(key, record).await;
        }

        async fn cached_token(cache: &AuthenticationCache) -> Option<String> {
            cache
                .authenticated(ALICE.into(), SERVICE.into())
                .await
                .map(|t| t.access_token)
        }

        /// Nobody waits any more once the challenge arrives: it is not
        /// answered, so no session is opened, and a later login is not
        /// disturbed by the one that ended.
        #[tokio::test]
        async fn a_login_nobody_waits_for_does_not_answer_the_challenge() {
            let (cache, _, service) = cache_with_service("/challenge", false).await;
            let stopped = log_in(&cache);
            eventually("the challenge is asked for", async || {
                service.asked() == ["/challenge"]
            })
            .await;
            stopped.abort();
            let _ = stopped.await;
            service.release.add_permits(1);
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(service.asked(), ["/challenge"]);
            assert_eq!(cached_token(&cache).await, None);

            service.release.add_permits(1);
            let tokens = log_in(&cache).await.unwrap().expect("logged in");
            assert_eq!(tokens.access_token, "login");
            assert_eq!(service.asked(), ["/challenge", "/challenge", "/"]);
        }

        /// One caller leaving does not end the login another waits for.
        #[tokio::test]
        async fn a_login_goes_on_while_one_caller_waits() {
            let (cache, _, service) = cache_with_service("/challenge", false).await;
            let leaves = log_in(&cache);
            eventually("the challenge is asked for", async || {
                service.asked() == ["/challenge"]
            })
            .await;
            let stays = log_in(&cache);
            // Answered by the same task, so the request before it has joined.
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(cached_token(&cache).await, None);
            leaves.abort();
            let _ = leaves.await;
            service.release.add_permits(1);
            assert_eq!(stays.await.unwrap().unwrap().access_token, "login");
            assert_eq!(service.asked(), ["/challenge", "/"]);
        }

        /// The answer to the challenge was sent before the caller left: the
        /// session it opens is kept for the next one.
        #[tokio::test]
        async fn an_answer_in_flight_is_waited_for() {
            let (cache, _, service) = cache_with_service("/", false).await;
            let stopped = log_in(&cache);
            eventually("the challenge is answered", async || {
                service.asked() == ["/challenge", "/"]
            })
            .await;
            stopped.abort();
            let _ = stopped.await;
            service.release.add_permits(1);
            eventually("the session is cached", async || {
                cached_token(&cache).await.as_deref() == Some("login")
            })
            .await;
        }

        /// The refresh was sent before the caller left: the refresh token is
        /// used up, so its successor has to reach the cache, or a new login's
        /// tokens when the refresh is refused.
        #[tokio::test]
        async fn a_refresh_in_flight_is_waited_for() {
            for (refuse, token) in [(false, "refreshed"), (true, "login")] {
                let (cache, authenticator, service) = cache_with_service("/refresh", refuse).await;
                hold_expired_tokens(&authenticator).await;

                let stopped = log_in(&cache);
                eventually("the refresh is sent", async || {
                    service.asked() == ["/refresh"]
                })
                .await;
                stopped.abort();
                let _ = stopped.await;
                service.release.add_permits(1);
                eventually("the new tokens are cached", async || {
                    cached_token(&cache).await.as_deref() == Some(token)
                })
                .await;
            }
        }

        /// Alice's login with a timeout that runs out, once `asked` was asked.
        async fn time_out(cache: &AuthenticationCache, service: &LoginService, asked: &[&str]) {
            let timeout = Some(Duration::from_millis(300));
            let err = cache
                .authenticate(ALICE.into(), SERVICE.into(), 3, timeout)
                .await
                .expect_err("not answered in time");
            assert!(matches!(err, DIDAuthError::Timeout(_)), "{err:?}");
            assert_eq!(service.asked(), asked);
        }

        /// A request sent before the timeout is still waited for after it, and
        /// what it won is kept for the next caller.
        #[tokio::test]
        async fn an_answer_after_the_timeout_is_kept() {
            for (held, refuse, asked, token) in [
                ("/", false, &["/challenge", "/"][..], "login"),
                ("/refresh", false, &["/refresh"], "refreshed"),
                ("/refresh", true, &["/refresh"], "login"),
            ] {
                let (cache, authenticator, service) = cache_with_service(held, refuse).await;
                if held == "/refresh" {
                    hold_expired_tokens(&authenticator).await;
                }
                time_out(&cache, &service, asked).await;
                service.release.add_permits(1);
                eventually("the new tokens are cached", async || {
                    cached_token(&cache).await.as_deref() == Some(token)
                })
                .await;
            }
        }

        /// A call that joined a login has its own timeout, not that of the call
        /// that started it.
        #[tokio::test]
        async fn a_caller_that_joined_is_not_timed_out_by_the_first() {
            let (cache, _, service) = cache_with_service("/challenge", false).await;
            let first = {
                let (cache, service) = (cache.clone(), service.clone());
                tokio::spawn(async move { time_out(&cache, &service, &["/challenge"]).await })
            };
            eventually("the challenge is asked for", async || {
                service.asked() == ["/challenge"]
            })
            .await;
            let joined = log_in(&cache);
            first.await.unwrap();
            service.release.add_permits(1);
            assert_eq!(joined.await.unwrap().unwrap().access_token, "login");
            assert_eq!(service.asked(), ["/challenge", "/"]);
        }

        /// After the timeout no login is begun: a challenge that comes later is
        /// not answered.
        #[tokio::test]
        async fn a_challenge_after_the_timeout_is_not_answered() {
            let (cache, _, service) = cache_with_service("/challenge", false).await;
            time_out(&cache, &service, &["/challenge"]).await;
            service.release.add_permits(1);
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(service.asked(), ["/challenge"]);
            assert_eq!(cached_token(&cache).await, None);
        }

        /// A refresh that is never answered may have used the refresh token,
        /// so it is not shown again. Newer tokens are not touched.
        #[tokio::test]
        async fn a_refresh_never_answered_drops_the_tokens() {
            for newer in [false, true] {
                let (cache, authenticator, service) = cache_with_service("/refresh", false).await;
                hold_expired_tokens(&authenticator).await;
                time_out(&cache, &service, &["/refresh"]).await;
                assert_eq!(cached_token(&cache).await.as_deref(), Some("old"));
                if newer {
                    let (key, _) = authenticator.login_key(ALICE, SERVICE);
                    let record = AuthenticationRecord {
                        tokens: AuthorizationTokens {
                            access_token: "newer".into(),
                            refresh_token: "newer-refresh".into(),
                            ..tokens()
                        },
                        type_: AuthenticationType::AffinidiMessaging,
                    };
                    authenticator.cache.insert(key, record).await;
                }
                tokio::time::pause();
                tokio::time::sleep(TIME_TO_FINISH + Duration::from_secs(1)).await;
                tokio::time::resume();
                let left = newer.then_some("newer");
                assert_eq!(cached_token(&cache).await.as_deref(), left);

                let tokens = log_in(&cache).await.unwrap().expect("logged in");
                assert_eq!(tokens.access_token, left.unwrap_or("login"));
            }
        }

        /// After `terminate`, a request is told the task is gone.
        #[tokio::test]
        async fn a_terminated_cache_reports_the_task_unavailable() {
            let cache = cache(Arc::new(Handler::default())).await;
            cache.terminate().await;
            let err = cache
                .authenticate_default("did:example:alice".into(), "https://fast".into())
                .await
                .expect_err("terminated");
            assert!(matches!(err, DIDAuthError::TaskUnavailable(_)), "{err:?}");
        }
    }
}
