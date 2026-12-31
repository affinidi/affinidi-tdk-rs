/*!
 * DID Authentication Library
 *
 * **DID Authentication steps:**
 * Step 1. Get the challenge from a authentication service
 * Step 2. Create a DIDComm message with the challenge in the body
 * Step 3. Sign and Encrypt the DIDComm message, send to the authentication service
 * Step 4. Receive the tokens from the authentication service
 *
 * NOTE: This library currently supports two different implementations of DID Auth
 * 1. Affinidi Messaging
 * 2. MeetingPlace
 *
 * This needs to be refactored in the future when the services align on implementation
 */

use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
use affinidi_did_common::{
    Document,
    document::DocumentExt,
    key_negotiation::{DEFAULT_CURVE_PREFERENCE, negotiate_authcrypt},
};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_messaging_didcomm::message::{Message, pack};
use affinidi_secrets_resolver::SecretsResolver;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use errors::{DIDAuthError, HttpStatusError, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::{Duration, Instant, SystemTime};
use tracing::{Instrument, Level, debug, error, info, span, trace, warn};
use uuid::Uuid;

pub mod custom_auth;
pub mod errors;
pub mod signing;

pub use custom_auth::{CustomAuthHandler, CustomAuthHandlers, CustomRefreshHandler};

/// The authorization tokens received in the fourth step of the DID authentication process
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct AuthorizationTokens {
    pub access_token: String,
    pub access_expires_at: u64,
    pub refresh_token: String,
    pub refresh_expires_at: u64,
}

impl std::fmt::Debug for AuthorizationTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizationTokens")
            .field("access_token", &"[REDACTED]")
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_token", &"[REDACTED]")
            .field("refresh_expires_at", &self.refresh_expires_at)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(untagged)]
enum DidChallenges {
    /// Affinidi Messaging Challenge
    Complex(HTTPResponse<DidChallenge>),

    /// Affinidi MeetingPlace Challenge
    Simple(DidChallenge),
}

impl DidChallenges {
    pub fn challenge(&self) -> &str {
        match self {
            DidChallenges::Simple(s) => &s.challenge,
            DidChallenges::Complex(c) => &c.data.challenge,
        }
    }
}

/// Authentication Challenge
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
struct DidChallenge {
    /// Challenge string from the authentication service
    pub challenge: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(untagged)]
enum TokensType {
    AffinidiMessaging(HTTPResponse<AuthorizationTokens>),
    MeetingPlace(MPAuthorizationTokens),
}

impl TokensType {
    pub fn tokens(&self) -> Result<AuthorizationTokens> {
        match self {
            TokensType::AffinidiMessaging(c) => Ok(c.data.clone()),
            TokensType::MeetingPlace(m) => {
                let tokens = AuthorizationTokens {
                    access_token: m.access_token.clone(),
                    access_expires_at: unix_secs_from_rfc3339(
                        "access_expires_at",
                        &m.access_expires_at,
                    )?,
                    refresh_token: m.refresh_token.clone(),
                    refresh_expires_at: unix_secs_from_rfc3339(
                        "refresh_expires_at",
                        &m.refresh_expires_at,
                    )?,
                };
                Ok(tokens)
            }
        }
    }
}

/// Parses an RFC 3339 expiry into seconds since the epoch. A timestamp
/// before 1970 is an error rather than a wrapped (far-future) value.
fn unix_secs_from_rfc3339(field: &str, value: &str) -> Result<u64> {
    let timestamp = affinidi_time::parse_rfc3339(value)
        .map(affinidi_time::unix_seconds)
        .map_err(|_| {
            DIDAuthError::InvalidResponse(format!("{field} is not a valid RFC 3339 timestamp"))
        })?;
    u64::try_from(timestamp)
        .map_err(|_| DIDAuthError::InvalidResponse(format!("{field} is before the Unix epoch")))
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct HTTPResponse<T> {
    #[serde(alias = "sessionId")]
    pub session_id: String,
    pub data: T,
}

/// The authorization tokens received in the fourth step of the DID authentication process
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct MPAuthorizationTokens {
    pub access_token: String,
    pub access_expires_at: String,
    pub refresh_token: String,
    pub refresh_expires_at: String,
}

impl std::fmt::Debug for MPAuthorizationTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MPAuthorizationTokens")
            .field("access_token", &"[REDACTED]")
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_token", &"[REDACTED]")
            .field("refresh_expires_at", &self.refresh_expires_at)
            .finish()
    }
}

/// Refresh tokens response from the authentication service.
/// Includes rotated refresh token (one-time use).
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct AuthRefreshResponse {
    pub access_token: String,
    pub access_expires_at: u64,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub refresh_expires_at: u64,
}

impl std::fmt::Debug for AuthRefreshResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthRefreshResponse")
            .field("access_token", &"[REDACTED]")
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_token", &"[REDACTED]")
            .field("refresh_expires_at", &self.refresh_expires_at)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub enum AuthenticationType {
    AffinidiMessaging,
    MeetingPlace,
    Unknown,
}

impl AuthenticationType {
    fn is_affinidi_messaging(&self) -> bool {
        matches!(self, AuthenticationType::AffinidiMessaging)
    }
}

/// The DID Authentication struct
#[derive(Clone)]
pub struct DIDAuthentication {
    /// There are two different DID authentication methods that need to be supported for now
    /// Set to true if
    pub type_: AuthenticationType,

    /// Authorization tokens received from the authentication service
    pub tokens: Option<AuthorizationTokens>,

    /// true if authenticated, false otherwise
    pub authenticated: bool,

    /// Custom authentication handlers
    pub custom_handlers: Option<CustomAuthHandlers>,

    /// When set, the challenge response and the refresh request are signed
    /// (a DIDComm signed message, JWS) with this DID's, or this DID URL's,
    /// signing key before they are encrypted. See [`Self::with_sign_by`].
    /// `None`: not signed.
    pub sign_by: Option<String>,
}

impl std::fmt::Debug for DIDAuthentication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DIDAuthentication")
            .field("type_", &self.type_)
            .field("tokens", &self.tokens)
            .field("authenticated", &self.authenticated)
            .field("custom_handlers", &self.custom_handlers.is_some())
            .field("sign_by", &self.sign_by)
            .finish()
    }
}

impl Default for DIDAuthentication {
    fn default() -> Self {
        Self {
            type_: AuthenticationType::Unknown,
            tokens: None,
            authenticated: false,
            custom_handlers: None,
            sign_by: None,
        }
    }
}

impl DIDAuthentication {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set custom authentication handlers
    pub fn with_custom_handlers(mut self, handlers: Option<CustomAuthHandlers>) -> Self {
        self.custom_handlers = handlers;
        self
    }

    /// Sign the challenge response and the refresh request before they are
    /// encrypted (sign, then encrypt), so the service authenticates the client
    /// by its signing key as well as by its key-agreement key.
    ///
    /// `Some(did)` signs with the first `authentication` key of that DID this
    /// agent holds a secret for (an `assertionMethod`-only key is not used:
    /// the service verifies a login against `authentication` only);
    /// `Some(did_url)` signs with exactly that key. The DID must be the one
    /// authenticating. The JWS `alg` follows the key: `EdDSA`, `ES256`,
    /// `ES256K`, or with the `post-quantum` feature `ML-DSA-44` / `ML-DSA-65`
    /// / `ML-DSA-87`. A DID with no usable signing secret is an error; the
    /// login is never sent unsigned instead.
    ///
    /// Not supported with [`CustomAuthHandlers`]: a custom authentication or
    /// refresh handler does its own login, which this crate cannot sign, so
    /// with `sign_by` set it fails with [`DIDAuthError::DIDComm`] before the
    /// handler runs rather than produce an unsigned login.
    ///
    /// Default: `None`. Opt in only against a service that verifies the
    /// signature: an affinidi-messaging-mediator older than 0.62 cannot
    /// verify an ML-DSA one.
    pub fn with_sign_by(mut self, sign_by: Option<String>) -> Self {
        self.sign_by = sign_by;
        self
    }

    /// A custom handler logs in by its own means, so a requested signature
    /// cannot be applied: refuse rather than cache an unsigned login as signed.
    fn refuse_unsignable_custom_handler(&self, what: &str) -> Result<()> {
        match &self.sign_by {
            Some(sign_by) => Err(DIDAuthError::DIDComm(format!(
                "sign_by ({sign_by}) is set, but a custom {what} handler logs in without this \
                 crate and cannot sign it"
            ))),
            None => Ok(()),
        }
    }

    /// Find the [serviceEndpoint](https://www.w3.org/TR/did-1.0/#services) with type `Authentication` from a DID Document
    /// # Arguments
    /// * `doc` - The DID Document to search
    ///
    /// # Returns
    /// URI of the service endpoint if it exists
    pub fn find_service_endpoint(doc: &Document) -> Option<String> {
        if let Some(service) = doc.service.iter().find(|s| {
            if let Some(id) = &s.id {
                id.as_str().ends_with("#auth")
            } else {
                false
            }
        }) {
            service.service_endpoint.get_uri()
        } else {
            None
        }
    }

    /// Authenticate with the Affinidi services
    /// This will retry authentication if it fails
    /// If already authenticated, short-circuits and returns immediately
    ///
    /// # Arguments
    /// * `profile_did` - The DID of the profile to authenticate
    /// * `endpoint_did` - The DID of the service endpoint to authenticate against
    /// * `did_resolver` - The DID Resolver Cache Client
    /// * `secrets_resolver` - The Secrets Resolver
    /// * `client` - The HTTP Client to use for requests
    /// * `retry_limit` - The number of times to retry authentication (-1 = no
    ///   attempt limit, still bounded by [`DEFAULT_MAX_RETRY_ELAPSED`])
    ///
    /// Only errors for which [`DIDAuthError::is_retryable`] holds are retried;
    /// any other is returned at once, from the attempt that hit it.
    ///
    /// The whole retry loop is bounded by [`DEFAULT_MAX_RETRY_ELAPSED`] in every
    /// mode; use [`authenticate_with_max_elapsed`](Self::authenticate_with_max_elapsed)
    /// to choose another bound.
    ///
    /// # No attempt limit (`retry_limit = -1`)
    ///
    /// `-1` retries for as long as the service keeps failing retryably **and**
    /// the maximum elapsed time has not run out: a service that keeps answering
    /// `408`/`5xx` (or keeps timing out) is retried every 10 s once the backoff
    /// has grown, until the next wait would take the call past the bound, and
    /// the call then returns [`DIDAuthError::RetriesExhausted`] wrapping the last
    /// error. Waits on rate limiters (`429`) stay bounded by
    /// [`MAX_RATE_LIMIT_WAIT`] in every mode.
    ///
    /// # Returns
    /// Ok if successful, Err if failed
    /// AuthorizationTokens are contained in self
    pub async fn authenticate<S>(
        &mut self,
        profile_did: &str,
        endpoint_did: &str,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
        client: &Client,
        retry_limit: i32,
    ) -> Result<()>
    where
        S: SecretsResolver,
    {
        self.authenticate_with_max_elapsed(
            profile_did,
            endpoint_did,
            did_resolver,
            secrets_resolver,
            client,
            retry_limit,
            DEFAULT_MAX_RETRY_ELAPSED,
        )
        .await
    }

    /// [`authenticate`](Self::authenticate), with the retry loop bounded by
    /// `max_elapsed` instead of [`DEFAULT_MAX_RETRY_ELAPSED`].
    ///
    /// The bound applies in every mode, `retry_limit = -1` included: a retry
    /// whose backoff would end past `max_elapsed` (measured from the call's
    /// start) is not made, and the call returns
    /// [`DIDAuthError::RetriesExhausted`] wrapping the last attempt's error.
    /// A single attempt in progress is bounded by `client`'s own timeouts, not
    /// cut short. A finite `retry_limit` that is reached first ends the loop as
    /// before.
    #[allow(clippy::too_many_arguments)]
    pub async fn authenticate_with_max_elapsed<S>(
        &mut self,
        profile_did: &str,
        endpoint_did: &str,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
        client: &Client,
        retry_limit: i32,
        max_elapsed: Duration,
    ) -> Result<()>
    where
        S: SecretsResolver,
    {
        self.authenticate_until_stopped(
            profile_did,
            endpoint_did,
            did_resolver,
            secrets_resolver,
            client,
            retry_limit,
            max_elapsed,
            &mut StopCheck::new(&|| true),
        )
        .await
    }

    /// [`authenticate`](Self::authenticate) for a caller that may lose
    /// interest: `wanted` is asked right before each step the service would
    /// act on, and once it answers `false` the login ends with
    /// [`DIDAuthError::Stopped`] and that step is not taken.
    ///
    /// Use this rather than dropping the future of a login. Dropped while a
    /// refresh is in flight, the caller keeps a refresh token that may have
    /// been used already, and showing a one-time token again ends the session.
    /// Dropped while the answer to a challenge is in flight, it leaves a
    /// session at the service that nobody holds. So a request that was sent is
    /// always waited for, and after a refresh was sent `wanted` is not asked
    /// again: the login goes on until there are tokens to replace the old
    /// ones, or it fails.
    ///
    /// With `force_refresh`, tokens held in `self` are refreshed even while
    /// they are valid (see [`refresh_tokens`](Self::refresh_tokens)), and a
    /// login follows if that fails.
    ///
    /// `wanted` is not asked when the tokens held are valid and nothing has to
    /// be sent. It must not block.
    #[allow(clippy::too_many_arguments)]
    pub async fn authenticate_while_wanted<S>(
        &mut self,
        profile_did: &str,
        endpoint_did: &str,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
        client: &Client,
        retry_limit: i32,
        force_refresh: bool,
        wanted: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<()>
    where
        S: SecretsResolver,
    {
        let mut stop = StopCheck::new(wanted);
        if force_refresh {
            match self
                ._refresh_authentication(
                    profile_did,
                    endpoint_did,
                    did_resolver,
                    secrets_resolver,
                    client,
                    true,
                    &mut stop,
                )
                .await
            {
                Ok(()) => return Ok(()),
                Err(err @ DIDAuthError::Stopped) => return Err(err),
                Err(err) => {
                    debug!("Refresh failed ({err}); authenticating");
                    // Else the tokens held, which may be valid still, would be
                    // returned as if they were new.
                    self.authenticated = false;
                }
            }
        }
        self.authenticate_until_stopped(
            profile_did,
            endpoint_did,
            did_resolver,
            secrets_resolver,
            client,
            retry_limit,
            DEFAULT_MAX_RETRY_ELAPSED,
            &mut stop,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn authenticate_until_stopped<S>(
        &mut self,
        profile_did: &str,
        endpoint_did: &str,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
        client: &Client,
        retry_limit: i32,
        max_elapsed: Duration,
        stop: &mut StopCheck<'_>,
    ) -> Result<()>
    where
        S: SecretsResolver,
    {
        // Check if custom authentication handler is provided
        // If so, use it to authenticate
        if let Some(handlers) = &self.custom_handlers
            && let Some(auth_handler) = &handlers.auth_handler
        {
            self.refuse_unsignable_custom_handler("authentication")?;
            // What the handler sends is its own business, so it runs to its end.
            stop.check()?;
            debug!("Using custom authentication handler");
            let tokens = auth_handler
                .authenticate(profile_did, endpoint_did, did_resolver, client)
                .await?;

            self.authenticated = true;
            self.tokens = Some(tokens);
            self.type_ = AuthenticationType::AffinidiMessaging;
            return Ok(());
        }

        // Authenticate using default logic
        let started = Instant::now();
        let mut retry_count: u32 = 0;
        let mut timer = 1;
        let mut rate_limit_waited = Duration::ZERO;
        loop {
            match self
                ._authenticate(
                    profile_did,
                    endpoint_did,
                    did_resolver,
                    secrets_resolver,
                    client,
                    stop,
                )
                .await
            {
                Ok(_) => {
                    return Ok(());
                }
                // Trying again will fail the same way: report the cause now
                // rather than after the backoff (or, with an unlimited retry
                // limit, never).
                Err(err) if !err.is_retryable() => {
                    debug!(
                        "DID ({}): Attempt #{}. Not retryable: {}",
                        profile_did,
                        retry_count + 1,
                        err
                    );
                    return Err(err);
                }
                Err(err) => {
                    retry_count += 1;
                    // Keep the last attempt's error: a caller told only "retries
                    // reached" cannot tell a rate limiter from a broken service.
                    let exhausted = |last| DIDAuthError::RetriesExhausted {
                        attempts: retry_count,
                        last: Box::new(last),
                    };
                    // `-1` is unlimited; any other negative stops after one
                    // attempt, as it always has.
                    if retry_limit != -1 && i64::from(retry_count) >= i64::from(retry_limit) {
                        return Err(exhausted(err));
                    }
                    if retry_limit == -1 && retry_count == 1 {
                        warn!(
                            "DID ({}): retry_limit = -1: retrying authentication without an attempt \
                             limit, until {:?} has elapsed",
                            profile_did, max_elapsed
                        );
                    }

                    let Some(delay) = retry_delay(&err, timer, &mut rate_limit_waited) else {
                        warn!(
                            "DID ({}): Attempt #{}. Rate limited beyond the retry budget, giving up: {}",
                            profile_did, retry_count, err
                        );
                        return Err(exhausted(err));
                    };

                    // The overall bound: never start a wait that would end past it.
                    if started.elapsed().saturating_add(delay) > max_elapsed {
                        warn!(
                            "DID ({}): Attempt #{}. Giving up: retrying would exceed the maximum \
                             elapsed time of {:?}: {}",
                            profile_did, retry_count, max_elapsed, err
                        );
                        return Err(exhausted(err));
                    }

                    stop.check()?;
                    error!(
                        "DID ({}): Attempt #{}. Error authenticating: {:?} :: Sleeping for ({:?})",
                        profile_did, retry_count, err, delay
                    );
                    tokio::time::sleep(delay).await;
                    if timer < 10 {
                        timer += 1;
                    }
                }
            }
        }
    }

    async fn _authenticate<S>(
        &mut self,
        profile_did: &str,
        endpoint_did: &str,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
        client: &Client,
        stop: &mut StopCheck<'_>,
    ) -> Result<()>
    where
        S: SecretsResolver,
    {
        let _span = span!(Level::DEBUG, "authenticate",);
        async move {
            if self.authenticated && self.type_.is_affinidi_messaging() {
                // Check if we need to refresh the token
                match self
                    ._refresh_authentication(
                        profile_did,
                        endpoint_did,
                        did_resolver,
                        secrets_resolver,
                        client,
                        false,
                        stop,
                    )
                    .await
                {
                    Ok(_) => {
                        return Ok(());
                    }
                    Err(err @ DIDAuthError::Stopped) => return Err(err),
                    Err(err) => {
                        error!("Error refreshing token: {:?}", err);
                        info!("Attempting to re-authenticate");
                    }
                }
            }

            let endpoint = self
                ._get_endpoint_address(endpoint_did, did_resolver)
                .await?;

            stop.check()?;
            debug!("Retrieving authentication challenge...");

            // Step 1. Get the challenge
            let step1_response = _http_post::<DidChallenges>(
                client,
                &[&endpoint, "/challenge"].concat(),
                &json!({ "did": profile_did }).to_string(),
            )
            .await?;

            match step1_response {
                DidChallenges::Simple(_) => {
                    self.type_ = AuthenticationType::MeetingPlace;
                }
                DidChallenges::Complex(_) => {
                    self.type_ = AuthenticationType::AffinidiMessaging;
                }
            }

            debug!("Challenge received");
            trace_sensitive("Challenge received", &format!("{step1_response:#?}"));

            // Step 2. Sign the challenge

            let auth_response =
                self._create_auth_challenge_response(profile_did, endpoint_did, &step1_response)?;
            trace_sensitive(
                "Auth response message",
                &serde_json::to_string_pretty(&auth_response).unwrap_or_default(),
            );

            let auth_msg = _pack_encrypted_for_did(
                &auth_response,
                profile_did,
                endpoint_did,
                did_resolver,
                secrets_resolver,
                self.sign_by.as_deref(),
            )
            .await?;

            trace_sensitive("Packed auth message", &format!("{auth_msg:#?}"));

            let step2_body = if let DidChallenges::Complex(_) = step1_response {
                auth_msg
            } else {
                json!({"challenge_response":
                    BASE64_URL_SAFE_NO_PAD.encode(&auth_msg)
                })
                .to_string()
            };

            // The answer opens a session: the last point to stop at.
            stop.check()?;
            let step2_response =
                _http_post::<TokensType>(client, &[&endpoint, ""].concat(), &step2_body).await?;

            debug!("Tokens received");
            trace_sensitive("Tokens received", &format!("{step2_response:#?}"));

            debug!("Successfully authenticated");

            self.authenticated = true;
            self.tokens = Some(step2_response.tokens()?);
            Ok(())
        }
        .instrument(_span)
        .await
    }

    /// Helper function to get the right endpoint address
    /// Returns the endpoint if it's a URL, or resolves the DID to get the endpoint
    /// # Returns
    /// The endpoint address or a AuthenticationAbort error (hard abort)
    async fn _get_endpoint_address(
        &self,
        endpoint_did: &str,
        did_resolver: &DIDCacheClient,
    ) -> Result<String> {
        if endpoint_did.starts_with("did:") {
            let doc = did_resolver.resolve(endpoint_did).await?;
            if let Some(endpoint) = DIDAuthentication::find_service_endpoint(&doc.doc) {
                Ok(endpoint)
            } else {
                Err(DIDAuthError::AuthenticationAbort(
                    "No service endpoint found. DID doesn't contain a #auth service".into(),
                ))
            }
        } else {
            Ok(endpoint_did.to_string())
        }
    }

    /// Refresh the JWT access token
    /// # Arguments
    ///   * `refresh_token` - The refresh token to be used
    /// # Returns
    /// A packed DIDComm message to be sent
    async fn _create_refresh_request<S>(
        &self,
        profile_did: &str,
        endpoint_did: &str,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
    ) -> Result<String>
    where
        S: SecretsResolver,
    {
        let refresh_token = if let Some(tokens) = &self.tokens {
            &tokens.refresh_token
        } else {
            return Err(DIDAuthError::NoTokens(
                "No tokens found to refresh".to_owned(),
            ));
        };

        let now = unix_now_secs();

        let refresh_message = Message::build(
            Uuid::new_v4().to_string(),
            "https://affinidi.com/atm/1.0/authenticate/refresh".to_string(),
            json!({"refresh_token": refresh_token}),
        )
        .to(endpoint_did.to_string())
        .from(profile_did.to_owned())
        .created_time(now)
        .expires_time(now + 60)
        .finalize();

        _pack_encrypted_for_did(
            &refresh_message,
            profile_did,
            endpoint_did,
            did_resolver,
            secrets_resolver,
            self.sign_by.as_deref(),
        )
        .await
        .map_err(|err| {
            DIDAuthError::Authentication(format!(
                "Couldn't pack authentication refresh message: {err:?}"
            ))
        })
    }

    /// Mint a new access token now, even though the current one is still
    /// valid — a **proactive** refresh.
    ///
    /// [`Self::authenticate`] deliberately does not do this: it refreshes only
    /// when [`refresh_check`] says it must, which is inside the last five
    /// seconds of the token's life, so an ordinary call on a healthy token
    /// costs nothing. A caller that wants to get ahead of expiry — a transport
    /// rebuilding its connection so the new socket carries a fresh token, say —
    /// wants the opposite, and had no way to ask for it.
    ///
    /// If the *refresh* token has itself expired there is nothing to refresh
    /// with; this returns an error and the caller should run a full
    /// [`Self::authenticate`].
    ///
    /// # Returns
    /// Ok if a new token was obtained; the tokens are in `self`.
    pub async fn refresh_tokens<S>(
        &mut self,
        profile_did: &str,
        endpoint_did: &str,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
        client: &Client,
    ) -> Result<()>
    where
        S: SecretsResolver,
    {
        self._refresh_authentication(
            profile_did,
            endpoint_did,
            did_resolver,
            secrets_resolver,
            client,
            true,
            &mut StopCheck::new(&|| true),
        )
        .await
    }

    /// Refresh the access tokens as required.
    ///
    /// `force_refresh` promotes a "still valid, nothing to do" answer into a
    /// real refresh; it cannot rescue an expired *refresh* token, which still
    /// falls through to a full handshake.
    #[allow(clippy::too_many_arguments)]
    async fn _refresh_authentication<S>(
        &mut self,
        profile_did: &str,
        endpoint_did: &str,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
        client: &Client,
        force_refresh: bool,
        stop: &mut StopCheck<'_>,
    ) -> Result<()>
    where
        S: SecretsResolver,
    {
        let Some(tokens) = &self.tokens else {
            return Err(DIDAuthError::NoTokens(
                "No tokens found to refresh".to_owned(),
            ));
        };

        let check = refresh_decision(refresh_check(tokens), force_refresh);
        if check == RefreshCheck::Refresh && force_refresh {
            debug!("Access token still valid, but a refresh was requested");
        }

        match check {
            RefreshCheck::Ok => {
                // Tokens are valid, do not need to refresh
                Ok(())
            }
            RefreshCheck::Refresh => {
                // Access token has expired, refresh it
                // Check if custom refresh handler is provided
                // If so, use it to refresh
                if let Some(handlers) = &self.custom_handlers
                    && let Some(refresh_handler) = &handlers.refresh_handler
                {
                    self.refuse_unsignable_custom_handler("refresh")?;
                    stop.before_refresh()?;
                    debug!("Using custom refresh handler");
                    let new_tokens = refresh_handler
                        .refresh(profile_did, endpoint_did, tokens, did_resolver, client)
                        .await?;

                    self.tokens = Some(new_tokens);
                    debug!("JWT successfully refreshed using custom handler");
                    return Ok(());
                }

                // Refresh using default logic
                debug!("Refreshing tokens");
                let refresh_msg = self
                    ._create_refresh_request(
                        profile_did,
                        endpoint_did,
                        did_resolver,
                        secrets_resolver,
                    )
                    .await?;

                let endpoint = self
                    ._get_endpoint_address(endpoint_did, did_resolver)
                    .await?;

                stop.before_refresh()?;
                let new_tokens = _http_post::<HTTPResponse<AuthRefreshResponse>>(
                    client,
                    &[&endpoint, "/refresh"].concat(),
                    &refresh_msg,
                )
                .await?;

                let Some(tokens) = &mut self.tokens else {
                    return Err(DIDAuthError::NoTokens(
                        "No tokens found to refresh".to_owned(),
                    ));
                };

                tokens.access_token = new_tokens.data.access_token;
                tokens.access_expires_at = new_tokens.data.access_expires_at;
                // Update rotated refresh token if provided
                if !new_tokens.data.refresh_token.is_empty() {
                    tokens.refresh_token = new_tokens.data.refresh_token;
                    tokens.refresh_expires_at = new_tokens.data.refresh_expires_at;
                }

                debug!("JWT successfully refreshed");
                Ok(())
            }
            RefreshCheck::Expired => {
                // Access and refresh tokens have expired, need to re-authenticate
                Err(DIDAuthError::NoTokens(
                    "Access and refresh tokens have expired".to_owned(),
                ))
            }
        }
    }

    /// Creates an Affinidi Trusted Messaging Authentication Challenge Response Message
    /// # Arguments
    /// * `body` - The challenge body
    /// # Returns
    /// A DIDComm message to be sent
    ///
    /// Notes:
    /// - This message will expire after 60 seconds
    fn _create_auth_challenge_response(
        &self,
        profile_did: &str,
        endpoint_did: &str,
        body: &DidChallenges,
    ) -> Result<Message> {
        let now = unix_now_secs();

        let body = if let DidChallenges::Complex(c) = body {
            json!({"challenge": c.data.challenge, "session_id": c.session_id})
        } else {
            json!({"challenge": body.challenge()})
        };

        Ok(Message::build(
            Uuid::new_v4().to_string(),
            "https://affinidi.com/atm/1.0/authenticate".to_owned(),
            body,
        )
        .to(endpoint_did.to_string())
        .from(profile_did.to_owned())
        .created_time(now)
        .expires_time(now + 60)
        .finalize())
    }
}

/// Asks a login's caller, between two steps, whether it still wants the login.
struct StopCheck<'a> {
    wanted: &'a (dyn Fn() -> bool + Send + Sync),
    /// A refresh was sent, so the refresh token held may be used up. Stopping
    /// before there are new tokens would leave the caller with that one.
    refresh_sent: bool,
}

impl<'a> StopCheck<'a> {
    fn new(wanted: &'a (dyn Fn() -> bool + Send + Sync)) -> Self {
        Self {
            wanted,
            refresh_sent: false,
        }
    }

    fn check(&self) -> Result<()> {
        if self.refresh_sent || (self.wanted)() {
            Ok(())
        } else {
            debug!("the login is no longer wanted; stopping");
            Err(DIDAuthError::Stopped)
        }
    }

    /// [`Self::check`], right before a refresh is sent.
    fn before_refresh(&mut self) -> Result<()> {
        self.check()?;
        self.refresh_sent = true;
        Ok(())
    }
}

/// Log a sensitive authentication artifact (challenge, token, packed message,
/// HTTP body) at `TRACE` only — never `DEBUG` — so operational debug logs never
/// contain raw tokens or challenges. Enabling `TRACE` is an explicit opt-in for
/// deep debugging.
fn trace_sensitive(label: &str, value: &str) {
    trace!("{label}:\n{value}");
}

async fn _http_post<T>(client: &Client, url: &str, body: &str) -> Result<T>
where
    T: for<'de> Deserialize<'de>,
{
    debug!("POSTing to {}", url);
    trace_sensitive("HTTP POST body", body);
    let response = client
        .post(url)
        .header("Content-Type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| DIDAuthError::Authentication(format!("HTTP POST failed ({url}): {e:?}")))?;

    let response_status = response.status();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let rate_limit_source = header(HttpStatusError::RATE_LIMIT_SOURCE_HEADER);
    let retry_after = header(reqwest::header::RETRY_AFTER.as_str());
    let response_body = response
        .text()
        .await
        .map_err(|e| DIDAuthError::Authentication(format!("Couldn't get HTTP body: {e:?}")))?;

    debug!("POST {url} -> status {response_status}");
    trace_sensitive("HTTP response body", &response_body);
    if !response_status.is_success() {
        if response_status.as_u16() == 401 {
            return Err(DIDAuthError::ACLDenied("Authentication Denied".into()));
        } else {
            // The status, and for a 429 who refused and when to come back, stay
            // data: the retry loop honours `Retry-After`, and a caller can tell
            // a rate limiter from a broken service.
            return Err(HttpStatusError::from_parts(
                "authentication request",
                response_status.as_u16(),
                rate_limit_source.as_deref(),
                retry_after.as_deref(),
                response_body,
            )
            .with_url(url)
            .into());
        }
    }

    serde_json::from_str::<T>(&response_body).map_err(|e| {
        DIDAuthError::InvalidResponse(format!("Couldn't deserialize AuthorizationResponse: {e}"))
    })
}

/// Bridge helper: pack a DIDComm message encrypted for a recipient DID.
///
/// Resolves both DIDs to get key agreement keys, looks up the sender's
/// private key from the secrets resolver, and calls authcrypt.
///
/// Key selection: resolves the sender's key agreement curve first, then
/// picks the first recipient key agreement key on the **same curve**.
/// This avoids curve mismatches when the recipient advertises multiple
/// key agreement keys across different curves (e.g. secp256k1 + X25519).
///
/// With the `post-quantum` feature, the message uses hybrid post-quantum
/// authcrypt when both DID documents opt in (an ML-KEM key in
/// `keyAgreement` plus the `didcomm/v2;env=pq-hybrid` accept profile), with
/// the recipient's strongest ML-KEM key (1024, then 768); standard DIDComm
/// v2.1 otherwise, as in the messaging SDK.
///
/// With `sign_by`, the message is signed first (a JWS, see
/// [`signing::sign_as`]) and the JWS is what gets encrypted, in both the
/// classical and the hybrid envelope. Without it the bytes packed are the
/// message itself.
async fn _pack_encrypted_for_did<S>(
    msg: &Message,
    sender_did: &str,
    recipient_did: &str,
    did_resolver: &DIDCacheClient,
    secrets_resolver: &S,
    sign_by: Option<&str>,
) -> Result<String>
where
    S: SecretsResolver,
{
    // 1. Resolve the sender DID and enumerate its *usable* key-agreement
    //    keys — those we hold a secret for, on a supported curve.
    //    Bidirectional negotiation needs the whole set (sender curve order
    //    is irrelevant; selection follows the documented curve preference),
    //    not just `first()`.
    let sender_doc = did_resolver
        .resolve(sender_did)
        .await
        .map_err(DIDAuthError::from)?;
    let sender_ka_kids = sender_doc.doc.find_key_agreement(None);

    // Sign before encrypting, and fail before anything is sent when the
    // signer cannot sign: a requested signature is never silently dropped.
    let signed = match sign_by {
        Some(sign_by) => {
            let payload = msg
                .to_json()
                .map_err(|e| DIDAuthError::DIDComm(format!("pack failed: {e}")))?;
            Some(
                signing::sign_as(
                    &payload,
                    sign_by,
                    sender_did,
                    &sender_doc.doc,
                    secrets_resolver,
                )
                .await?
                .0,
            )
        }
        None => None,
    };

    let mut sender_keys: Vec<(&str, PrivateKeyAgreement, Curve)> = Vec::new();
    for &kid in &sender_ka_kids {
        let Some(secret) = secrets_resolver.get_secret(kid).await else {
            continue;
        };
        let Some(curve) = secret.get_key_type().key_agreement_curve() else {
            continue;
        };
        match PrivateKeyAgreement::from_raw_bytes(curve, secret.get_private_bytes()) {
            Ok(private) => sender_keys.push((kid, private, curve)),
            Err(e) => debug!("skipping unusable sender key {kid}: {e}"),
        }
    }
    if sender_keys.is_empty() {
        return Err(DIDAuthError::DIDComm(
            "sender has no usable key agreement key".into(),
        ));
    }
    let sender_curves: Vec<Curve> = sender_keys.iter().map(|(_, _, c)| *c).collect();

    // 2. Resolve the recipient DID and negotiate the best shared-curve pair.
    let recipient_doc = did_resolver
        .resolve(recipient_did)
        .await
        .map_err(DIDAuthError::from)?;
    let recipient_ka_kids = recipient_doc.doc.find_key_agreement(None);

    let pairing = negotiate_authcrypt(
        &sender_curves,
        &recipient_doc.doc,
        &recipient_ka_kids,
        &DEFAULT_CURVE_PREFERENCE,
    )
    .map_err(|e| DIDAuthError::DIDComm(e.to_string()))?;

    // The negotiated curve was drawn from `sender_curves`, so a matching sender
    // key should always be present; return an error rather than panicking if a
    // future change to the negotiation ever breaks that invariant.
    let (sender_kid, sender_private, _) = sender_keys
        .iter()
        .find(|(_, _, c)| *c == pairing.curve)
        .ok_or_else(|| {
            DIDAuthError::DIDComm(
                "internal error: negotiated curve has no matching sender key".into(),
            )
        })?;

    // 3. Pack with authcrypt, hybrid post-quantum only when both documents
    //    opt in: a sender that never opted in stays classical.
    #[cfg(feature = "post-quantum")]
    if let Some((pq_kid, pq_public)) = affinidi_did_common::key_negotiation::recipient_ml_kem_key(
        &recipient_doc.doc,
        &recipient_ka_kids,
    )
    .filter(|_| {
        affinidi_did_common::key_negotiation::recipient_ml_kem_key(&sender_doc.doc, &sender_ka_kids)
            .is_some()
    }) {
        debug!("hybrid post-quantum authcrypt to {pq_kid}");
        let plaintext = match &signed {
            Some(jws) => jws.as_bytes().to_vec(),
            None => msg
                .to_json()
                .map_err(|e| DIDAuthError::DIDComm(format!("pack failed: {e}")))?,
        };
        return affinidi_messaging_didcomm::jwe::encrypt::authcrypt_pq_for(
            &plaintext,
            sender_kid,
            sender_private,
            &[affinidi_messaging_didcomm::jwe::encrypt::PqRecipient {
                kid: pairing.recipient_kid,
                public: &pairing.recipient_pub,
                pq_kid,
                pq_public: &pq_public,
            }],
        )
        .map_err(|e| DIDAuthError::DIDComm(format!("pack failed: {e}")));
    }

    match &signed {
        Some(jws) => affinidi_messaging_didcomm::jwe::encrypt::authcrypt(
            jws.as_bytes(),
            sender_kid,
            sender_private,
            &[(pairing.recipient_kid, &pairing.recipient_pub)],
        ),
        None => pack::pack_encrypted_authcrypt(
            msg,
            sender_kid,
            sender_private,
            &[(pairing.recipient_kid, &pairing.recipient_pub)],
        ),
    }
    .map_err(|e| DIDAuthError::DIDComm(format!("pack failed: {e}")))
}

/// The longest [`DIDAuthentication::authenticate`] keeps retrying, in every
/// mode (`retry_limit = -1` included), before it returns
/// [`DIDAuthError::RetriesExhausted`] wrapping the last error.
///
/// Fifteen minutes rides out a service restart or a short outage while still
/// ending, so a caller that forgets its own timeout cannot hang on a failing
/// (or hostile) service forever. Choose another bound with
/// [`DIDAuthentication::authenticate_with_max_elapsed`].
pub const DEFAULT_MAX_RETRY_ELAPSED: Duration = Duration::from_secs(15 * 60);

/// The most [`DIDAuthentication::authenticate`] spends waiting on rate limiters
/// across all its retries — and so also the longest single `Retry-After` it
/// will wait out.
///
/// Bounded because its callers are: the TDK's authentication task gives the
/// whole call 10 s by default, and a wait that outlives the caller turns a
/// precise "rate-limited by the mediator, retry in 30 s" into a bare timeout.
/// Past the budget the loop stops and returns the `429` (inside
/// [`DIDAuthError::RetriesExhausted`]) for the caller to act on.
pub const MAX_RATE_LIMIT_WAIT: Duration = Duration::from_secs(5);

/// How long to wait before the next attempt after `err`, or `None` to give up.
///
/// An ordinary failure waits the backoff `timer` (seconds). A rate-limited one
/// (`429`) waits at least `Retry-After` — retrying sooner only spends another
/// request against the same limiter — and that wait counts against
/// [`MAX_RATE_LIMIT_WAIT`]: when it would take the running total
/// (`rate_limit_waited`) past the budget, give up instead.
fn retry_delay(
    err: &DIDAuthError,
    timer: u64,
    rate_limit_waited: &mut Duration,
) -> Option<Duration> {
    let backoff = Duration::from_secs(timer);
    let Some(status) = err.http_status().filter(|s| s.is_rate_limited()) else {
        return Some(backoff);
    };
    let delay = status
        .retry_after()
        .map_or(backoff, |wait| wait.max(backoff));
    let total = *rate_limit_waited + delay;
    if total > MAX_RATE_LIMIT_WAIT {
        return None;
    }
    *rate_limit_waited = total;
    Some(delay)
}

/// Apply a caller's `force_refresh` to what [`refresh_check`] concluded.
///
/// `refresh_check` answers "must this be refreshed?", which is only true inside
/// the last five seconds of the access token's life. A caller doing a
/// **proactive** refresh is asking a different question — it wants a new token
/// precisely while the old one is still good — and had no way to say so: the
/// intent was accepted at the task boundary and then discarded here, so the
/// refresh silently did nothing and the caller acted on a token that had not
/// changed. See [`DIDAuthentication::refresh_tokens`].
///
/// Force overrides only `Ok`. `Expired` means the *refresh* token is gone too,
/// which no amount of forcing can mend — that still needs a full handshake.
fn refresh_decision(check: RefreshCheck, force_refresh: bool) -> RefreshCheck {
    match (check, force_refresh) {
        (RefreshCheck::Ok, true) => RefreshCheck::Refresh,
        (check, _) => check,
    }
}

/// Possible responses from checking authentication JWT tokens
#[derive(PartialEq, Debug)]
pub enum RefreshCheck {
    /// Tokens are valid, do not need to bre refreshed
    Ok,
    /// Access Token has expired and needs to be refreshed
    Refresh,
    /// Access and Refresh Tokens have expired, need to re-authenticate from scratch
    Expired,
}

/// How many seconds before `access_expires_at` an access token is treated as
/// due for a refresh.
const ACCESS_REFRESH_MARGIN_SECS: u64 = 5;

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Checks if the tokens need to be refreshed?
pub fn refresh_check(tokens: &AuthorizationTokens) -> RefreshCheck {
    refresh_check_at(tokens, unix_now_secs())
}

/// `refresh_check` against a given clock reading (seconds since the epoch).
///
/// An access token is due for a refresh once `now` is within
/// `ACCESS_REFRESH_MARGIN_SECS` of its expiry. The comparison adds the margin
/// to `now` (saturating) rather than subtracting it from the expiry, so an
/// expiry smaller than the margin (including the `0` of
/// `AuthorizationTokens::default()`) reads as expired instead of wrapping.
fn refresh_check_at(tokens: &AuthorizationTokens, now: u64) -> RefreshCheck {
    let access_due = tokens.access_expires_at <= now.saturating_add(ACCESS_REFRESH_MARGIN_SECS);
    let refresh_expired = tokens.refresh_expires_at <= now;

    debug!(
        "checking auth expiry: now({}), access_expires_at({}), delta({}), expired?({}), refresh_expires_at({}), delta({}), expired?({})",
        now,
        tokens.access_expires_at,
        i128::from(tokens.access_expires_at) - i128::from(now),
        access_due,
        tokens.refresh_expires_at,
        i128::from(tokens.refresh_expires_at) - i128::from(now),
        refresh_expired
    );

    match (access_due, refresh_expired) {
        (false, _) => RefreshCheck::Ok,
        (true, false) => RefreshCheck::Refresh,
        (true, true) => RefreshCheck::Expired,
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        ACCESS_REFRESH_MARGIN_SECS, AuthorizationTokens, RefreshCheck, refresh_check,
        refresh_check_at, refresh_decision, unix_now_secs, unix_secs_from_rfc3339,
    };

    /// Sensitive auth artifacts must be logged via `trace_sensitive` (TRACE),
    /// never at DEBUG, so operational debug logs can't leak tokens/challenges.
    #[test]
    fn sensitive_artifacts_are_not_logged_at_debug() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(BufWriter(buf.clone()))
            .finish();

        let secret = "SUPER_SECRET_JWT.header.payload.sig";
        tracing::subscriber::with_default(subscriber, || {
            crate::trace_sensitive("Tokens received", secret);
            tracing::debug!("Tokens received");
        });

        let logged = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            !logged.contains(secret),
            "sensitive value must not appear at DEBUG level; got:\n{logged}"
        );
        assert!(
            logged.contains("Tokens received"),
            "the non-sensitive breadcrumb should still be logged at DEBUG"
        );
    }

    #[test]
    fn refresh_check_valid() {
        let now = unix_now_secs();
        let tokens = AuthorizationTokens {
            access_expires_at: now + 900,
            refresh_expires_at: now + 1800,
            ..Default::default()
        };

        assert_eq!(refresh_check(&tokens), RefreshCheck::Ok);
    }

    #[test]
    fn refresh_check_refresh() {
        let now = unix_now_secs();
        let tokens = AuthorizationTokens {
            access_expires_at: now,
            refresh_expires_at: now + 1800,
            ..Default::default()
        };

        assert_eq!(refresh_check(&tokens), RefreshCheck::Refresh);
    }

    #[test]
    fn refresh_check_expired() {
        let now = unix_now_secs();
        let tokens = AuthorizationTokens {
            access_expires_at: now,
            refresh_expires_at: now,
            ..Default::default()
        };

        assert_eq!(refresh_check(&tokens), RefreshCheck::Expired);
    }

    fn tokens_expiring(access_expires_at: u64, refresh_expires_at: u64) -> AuthorizationTokens {
        AuthorizationTokens {
            access_expires_at,
            refresh_expires_at,
            ..Default::default()
        }
    }

    #[test]
    fn default_tokens_are_expired() {
        assert_eq!(
            refresh_check(&AuthorizationTokens::default()),
            RefreshCheck::Expired
        );
    }

    #[test]
    fn an_access_expiry_below_the_margin_is_due() {
        let now = 1_000_000;
        for access_expires_at in 0..=ACCESS_REFRESH_MARGIN_SECS {
            assert_eq!(
                refresh_check_at(&tokens_expiring(access_expires_at, now + 1800), now),
                RefreshCheck::Refresh,
                "access_expires_at = {access_expires_at}"
            );
            assert_eq!(
                refresh_check_at(&tokens_expiring(access_expires_at, 0), now),
                RefreshCheck::Expired,
                "access_expires_at = {access_expires_at}"
            );
        }
    }

    #[test]
    fn small_expiries_at_a_small_clock() {
        for now in 0..=ACCESS_REFRESH_MARGIN_SECS + 1 {
            for access_expires_at in 0..=ACCESS_REFRESH_MARGIN_SECS * 3 {
                let expected = if access_expires_at <= now + ACCESS_REFRESH_MARGIN_SECS {
                    RefreshCheck::Refresh
                } else {
                    RefreshCheck::Ok
                };
                assert_eq!(
                    refresh_check_at(&tokens_expiring(access_expires_at, u64::MAX), now),
                    expected,
                    "now = {now}, access_expires_at = {access_expires_at}"
                );
            }
        }
    }

    #[test]
    fn the_margin_boundary() {
        let now = 1_000_000;
        let refresh_expires_at = now + 1800;
        assert_eq!(
            refresh_check_at(
                &tokens_expiring(now + ACCESS_REFRESH_MARGIN_SECS, refresh_expires_at),
                now
            ),
            RefreshCheck::Refresh
        );
        assert_eq!(
            refresh_check_at(
                &tokens_expiring(now + ACCESS_REFRESH_MARGIN_SECS + 1, refresh_expires_at),
                now
            ),
            RefreshCheck::Ok
        );
    }

    #[test]
    fn extreme_values_do_not_overflow() {
        assert_eq!(
            refresh_check_at(&tokens_expiring(u64::MAX, u64::MAX), u64::MAX),
            RefreshCheck::Expired
        );
        assert_eq!(
            refresh_check_at(&tokens_expiring(u64::MAX, u64::MAX), u64::MAX - 1),
            RefreshCheck::Refresh
        );
        assert_eq!(
            refresh_check_at(&tokens_expiring(u64::MAX, u64::MAX), 0),
            RefreshCheck::Ok
        );
        assert_eq!(
            refresh_check_at(&tokens_expiring(1 << 63, u64::MAX), 0),
            RefreshCheck::Ok
        );
        assert_eq!(
            refresh_check_at(&tokens_expiring(0, 0), u64::MAX),
            RefreshCheck::Expired
        );
    }

    #[test]
    fn rfc3339_expiries_before_the_epoch_are_rejected() {
        assert_eq!(
            unix_secs_from_rfc3339("access_expires_at", "1970-01-01T00:00:00Z").unwrap(),
            0
        );
        assert_eq!(
            unix_secs_from_rfc3339("access_expires_at", "2026-01-01T00:00:00Z").unwrap(),
            1_767_225_600
        );
        assert!(unix_secs_from_rfc3339("access_expires_at", "1969-12-31T23:59:59Z").is_err());
        let err = unix_secs_from_rfc3339("refresh_expires_at", "not a date").unwrap_err();
        assert!(err.to_string().contains("refresh_expires_at"), "{err}");
        assert!(!err.to_string().contains("not a date"), "{err}");
        // A bad expiry is in the service's answer: asking again gets the same.
        assert!(
            matches!(err, crate::errors::DIDAuthError::InvalidResponse(_)),
            "{err:?}"
        );
        assert!(!err.is_retryable());
        let before = unix_secs_from_rfc3339("access_expires_at", "1969-12-31T23:59:59Z");
        assert!(matches!(
            before,
            Err(crate::errors::DIDAuthError::InvalidResponse(_))
        ));
    }

    /// A forced refresh of a still-valid token actually refreshes.
    ///
    /// This is the regression that produced a reconnect storm. The websocket
    /// transport refreshes proactively at 80% of the token's life and then
    /// rebuilds the socket on the new token. `refresh_check` said `Ok` (the
    /// token had ~180 s left), the force was dropped, and the socket was
    /// rebuilt on the *same* token — so the next deadline was 80% of what
    /// remained, and again, and again: teardowns at T-180 s, T-36 s, T-7 s and
    /// finally T+expired, where the refresh at last ran for real. Four
    /// reconnects per token instead of one, per profile.
    #[test]
    fn a_forced_refresh_of_a_valid_token_refreshes() {
        assert_eq!(
            refresh_decision(RefreshCheck::Ok, true),
            RefreshCheck::Refresh
        );
    }

    /// Without a force, a valid token is left alone — every ordinary
    /// `authenticate` call takes this path, and refreshing on each one would
    /// trade a reconnect storm for a request storm.
    #[test]
    fn an_unforced_valid_token_is_left_alone() {
        assert_eq!(refresh_decision(RefreshCheck::Ok, false), RefreshCheck::Ok);
    }

    /// Force cannot rescue an expired refresh token: there is nothing left to
    /// refresh *with*, so this still has to fall through to a full handshake.
    #[test]
    fn force_does_not_override_an_expired_refresh_token() {
        assert_eq!(
            refresh_decision(RefreshCheck::Expired, true),
            RefreshCheck::Expired
        );
    }

    /// A token already due a refresh is unaffected by the flag either way.
    #[test]
    fn a_due_refresh_is_unchanged_by_the_flag() {
        for force in [true, false] {
            assert_eq!(
                refresh_decision(RefreshCheck::Refresh, force),
                RefreshCheck::Refresh
            );
        }
    }

    mod http_status {
        use crate::errors::{DIDAuthError, HttpStatusError};
        use crate::{DIDAuthentication, MAX_RATE_LIMIT_WAIT, retry_delay};
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
        use affinidi_secrets_resolver::SimpleSecretsResolver;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn rate_limited(retry_after: Option<u64>) -> DIDAuthError {
            HttpStatusError::from_parts(
                "authentication request",
                429,
                Some("mediator"),
                retry_after.map(|s| s.to_string()).as_deref(),
                "",
            )
            .into()
        }

        /// Serve `response` to every request on a loopback port. Returns the
        /// base URL and a count of requests served.
        async fn serve(response: &'static str) -> (String, Arc<AtomicUsize>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let served = Arc::new(AtomicUsize::new(0));
            let counter = served.clone();
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let mut request = [0u8; 8192];
                    let _ = socket.read(&mut request).await;
                    counter.fetch_add(1, Ordering::SeqCst);
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            });
            (url, served)
        }

        async fn authenticate(endpoint: &str, retry_limit: i32) -> DIDAuthError {
            let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            let secrets = SimpleSecretsResolver::new(&[]).await;
            DIDAuthentication::new()
                .authenticate(
                    "did:example:alice",
                    endpoint,
                    &resolver,
                    &secrets,
                    &reqwest::Client::new(),
                    retry_limit,
                )
                .await
                .unwrap_err()
        }

        #[test]
        fn ordinary_failures_use_the_backoff() {
            let mut waited = Duration::ZERO;
            let err = DIDAuthError::Authentication("boom".into());
            assert_eq!(
                retry_delay(&err, 3, &mut waited),
                Some(Duration::from_secs(3))
            );
            let err = DIDAuthError::from(HttpStatusError::new("x", 503));
            assert_eq!(
                retry_delay(&err, 1, &mut waited),
                Some(Duration::from_secs(1))
            );
            assert_eq!(waited, Duration::ZERO);
        }

        /// A 429 waits at least `Retry-After`, never less than the backoff, and
        /// the waits are budgeted.
        #[test]
        fn a_429_waits_retry_after_within_the_budget() {
            let mut waited = Duration::ZERO;
            assert_eq!(
                retry_delay(&rate_limited(Some(3)), 1, &mut waited),
                Some(Duration::from_secs(3))
            );
            assert_eq!(
                retry_delay(&rate_limited(Some(0)), 2, &mut waited),
                Some(Duration::from_secs(2))
            );
            assert_eq!(waited, MAX_RATE_LIMIT_WAIT);
            // Budget spent: give up rather than retry into the limiter.
            assert_eq!(retry_delay(&rate_limited(None), 1, &mut waited), None);
            // One wait longer than the whole budget is not attempted at all.
            assert_eq!(
                retry_delay(&rate_limited(Some(30)), 1, &mut Duration::default()),
                None
            );
        }

        #[test]
        fn http_status_is_seen_through_retries_exhausted() {
            let err = DIDAuthError::RetriesExhausted {
                attempts: 3,
                last: Box::new(rate_limited(Some(2))),
            };
            assert!(err.is_rate_limited());
            assert_eq!(
                err.http_status().unwrap().rate_limit_source.as_deref(),
                Some("mediator")
            );
            let text = err.to_string();
            assert!(
                text.contains("Maximum number of authentication retries reached (3 attempt(s))")
                    && text.contains("rate-limited by mediator"),
                "{text}"
            );
            assert!(!DIDAuthError::Authentication("x".into()).is_rate_limited());
        }

        /// The loop keeps the 429 (and who sent it) and waits `Retry-After`
        /// between attempts, rather than reporting only "retries reached".
        #[tokio::test]
        async fn the_retry_loop_preserves_a_429_and_waits_retry_after() {
            let (url, served) = serve(
                "HTTP/1.1 429 Too Many Requests\r\n\
                 x-rate-limit-source: mediator\r\n\
                 retry-after: 2\r\n\
                 content-type: application/json\r\n\
                 content-length: 108\r\n\
                 connection: close\r\n\r\n\
                 {\"error\":\"rate_limited\",\"limiter\":\"mediator\",\"message\":\"Rate limit exceeded. Try later.\",\"retryAfterSecs\":2}",
            )
            .await;

            let started = Instant::now();
            let err = authenticate(&url, 2).await;
            let elapsed = started.elapsed();

            assert_eq!(served.load(Ordering::SeqCst), 2);
            assert!(elapsed >= Duration::from_secs(2), "waited only {elapsed:?}");
            let DIDAuthError::RetriesExhausted { attempts, last } = &err else {
                panic!("expected RetriesExhausted, got {err:?}");
            };
            assert_eq!(*attempts, 2);
            assert!(matches!(**last, DIDAuthError::HttpStatus(_)), "{last:?}");
            assert!(err.is_rate_limited());
            let status = err.http_status().unwrap();
            assert_eq!(status.status, 429);
            assert_eq!(status.rate_limit_source.as_deref(), Some("mediator"));
            assert_eq!(status.retry_after_secs, Some(2));
            assert_eq!(
                status.url.as_deref(),
                Some(format!("{url}/challenge").as_str())
            );
        }

        /// A 429 asking for more than the budget ends the loop at once.
        #[tokio::test]
        async fn a_long_retry_after_is_returned_not_waited_out() {
            let (url, served) = serve(
                "HTTP/1.1 429 Too Many Requests\r\n\
                 x-rate-limit-source: mediator\r\n\
                 retry-after: 60\r\n\
                 content-length: 0\r\n\
                 connection: close\r\n\r\n",
            )
            .await;

            let started = Instant::now();
            let err = authenticate(&url, 5).await;
            assert!(started.elapsed() < Duration::from_secs(1));
            assert_eq!(served.load(Ordering::SeqCst), 1);
            assert!(matches!(
                err,
                DIDAuthError::RetriesExhausted { attempts: 1, .. }
            ));
            assert_eq!(err.http_status().unwrap().retry_after_secs, Some(60));
        }

        /// `retry_limit = -1` does not lift the rate-limit budget: a 429
        /// asking for more than [`MAX_RATE_LIMIT_WAIT`] still ends the loop at
        /// once rather than being retried without end.
        #[tokio::test]
        async fn unlimited_retries_still_honour_the_rate_limit_budget() {
            let (url, served) = serve(
                "HTTP/1.1 429 Too Many Requests\r\n\
                 retry-after: 60\r\n\
                 content-length: 0\r\n\
                 connection: close\r\n\r\n",
            )
            .await;

            let started = Instant::now();
            let err = authenticate(&url, -1).await;
            assert!(started.elapsed() < Duration::from_secs(1));
            assert_eq!(served.load(Ordering::SeqCst), 1);
            assert!(matches!(
                err,
                DIDAuthError::RetriesExhausted { attempts: 1, .. }
            ));
        }

        /// `retry_limit = -1` against a service that always answers 503 ends
        /// once the next wait would pass the maximum elapsed time, with the
        /// 503 inside `RetriesExhausted`.
        #[tokio::test]
        async fn no_attempt_limit_is_bounded_by_max_elapsed() {
            let (url, served) = serve(
                "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            )
            .await;
            let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            let secrets = SimpleSecretsResolver::new(&[]).await;
            let started = Instant::now();
            // Waits are 1 s, then 2 s: the second would end at ~3 s > 2.5 s.
            let err = tokio::time::timeout(
                Duration::from_secs(10),
                DIDAuthentication::new().authenticate_with_max_elapsed(
                    "did:example:alice",
                    &url,
                    &resolver,
                    &secrets,
                    &reqwest::Client::new(),
                    -1,
                    Duration::from_millis(2500),
                ),
            )
            .await
            .expect("bounded by max elapsed")
            .unwrap_err();
            assert!(started.elapsed() < Duration::from_millis(2500));
            assert_eq!(served.load(Ordering::SeqCst), 2);
            let DIDAuthError::RetriesExhausted { attempts, last } = &err else {
                panic!("expected RetriesExhausted, got {err:?}");
            };
            assert_eq!(*attempts, 2);
            assert_eq!(last.http_status().unwrap().status, 503);
        }

        /// A finite limit reached before the bound ends the loop as before.
        #[tokio::test]
        async fn a_finite_limit_is_unchanged_by_max_elapsed() {
            let (url, served) = serve(
                "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            )
            .await;
            let err = authenticate(&url, 2).await;
            assert_eq!(served.load(Ordering::SeqCst), 2);
            assert!(
                matches!(err, DIDAuthError::RetriesExhausted { attempts: 2, .. }),
                "{err:?}"
            );
        }

        /// A 429 with no source header (a proxy) is still typed, unattributed.
        #[tokio::test]
        async fn an_unlabelled_429_is_typed_and_unattributed() {
            let (url, _) = serve(
                "HTTP/1.1 429 Too Many Requests\r\ncontent-length: 4\r\nconnection: close\r\n\r\nslow",
            )
            .await;
            let err = authenticate(&url, 1).await;
            assert!(err.is_rate_limited());
            let status = err.http_status().unwrap();
            assert_eq!(status.rate_limit_source, None);
            assert_eq!(status.retry_after_secs, None);
            assert_eq!(status.body, "slow");
        }

        #[tokio::test]
        async fn other_statuses_are_typed_and_not_rate_limited() {
            let (url, _) = serve(
                "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\nconnection: close\r\n\r\nbusy",
            )
            .await;
            let err = authenticate(&url, 1).await;
            assert!(!err.is_rate_limited());
            assert_eq!(err.http_status().unwrap().status, 503);
        }

        /// The challenge request body is JSON built by a serializer, not by
        /// string formatting.
        #[tokio::test]
        async fn challenge_request_body_is_serialized_json() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut received = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let read = socket.read(&mut buffer).await.unwrap();
                    received.extend_from_slice(&buffer[..read]);
                    if read == 0 || received.ends_with(b"}") {
                        break;
                    }
                }
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    )
                    .await;
                String::from_utf8(received).unwrap()
            });
            let _ = authenticate(&url, 1).await;
            let request = server.await.unwrap();
            let body = request.split("\r\n\r\n").nth(1).unwrap();
            let body: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(body, serde_json::json!({ "did": "did:example:alice" }));
        }

        /// A successful status with a body that is not a challenge will not
        /// change on retry either (#1145): it is returned at once, from the
        /// first attempt, even with no retry limit.
        #[tokio::test]
        async fn an_unreadable_answer_is_returned_without_retrying() {
            let (url, served) =
                serve("HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nnot json!")
                    .await;
            let started = Instant::now();
            let err = tokio::time::timeout(Duration::from_secs(5), authenticate(&url, -1))
                .await
                .expect("returns without retrying");
            assert!(started.elapsed() < Duration::from_secs(1));
            assert_eq!(served.load(Ordering::SeqCst), 1);
            assert!(matches!(err, DIDAuthError::InvalidResponse(_)), "{err:?}");
        }

        /// Refreshing with no tokens cannot succeed: `NoTokens`, not a
        /// retryable `Authentication`.
        #[tokio::test]
        async fn refreshing_without_tokens_is_no_tokens() {
            let (url, served) = serve(
                "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            )
            .await;
            let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            let secrets = SimpleSecretsResolver::new(&[]).await;
            let err = DIDAuthentication::new()
                .refresh_tokens(
                    "did:example:alice",
                    &url,
                    &resolver,
                    &secrets,
                    &reqwest::Client::new(),
                )
                .await
                .unwrap_err();
            assert!(matches!(err, DIDAuthError::NoTokens(_)), "{err:?}");
            assert!(!err.is_retryable());
            assert_eq!(served.load(Ordering::SeqCst), 0, "nothing was sent");
        }

        /// A 4xx other than 408/429 will not change on retry: it is
        /// returned at once, from the first attempt, even with no retry limit.
        #[tokio::test]
        async fn a_client_error_is_returned_without_retrying() {
            let (url, served) = serve(
                "HTTP/1.1 400 Bad Request\r\ncontent-length: 3\r\nconnection: close\r\n\r\nbad",
            )
            .await;
            let started = Instant::now();
            let err = authenticate(&url, -1).await;
            assert!(started.elapsed() < Duration::from_secs(1));
            assert_eq!(served.load(Ordering::SeqCst), 1);
            assert_eq!(err.http_status().unwrap().status, 400);
            assert!(matches!(err, DIDAuthError::HttpStatus(_)), "{err:?}");
        }

        /// A target DID without an `#auth` service is a hard abort, returned
        /// at once rather than retried (forever, with no retry limit).
        #[tokio::test]
        async fn a_did_without_an_auth_service_is_not_retried() {
            let started = Instant::now();
            let err = tokio::time::timeout(
                Duration::from_secs(5),
                authenticate(
                    "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv",
                    -1,
                ),
            )
            .await
            .expect("returns without retrying");
            assert!(
                matches!(err, DIDAuthError::AuthenticationAbort(_)),
                "{err:?}"
            );
            assert!(started.elapsed() < Duration::from_secs(1));
        }

        /// A malformed target DID is not retried either.
        #[tokio::test]
        async fn an_unresolvable_did_is_not_retried() {
            let err = tokio::time::timeout(
                Duration::from_secs(5),
                authenticate("did:nosuchmethod:abc", -1),
            )
            .await
            .expect("returns without retrying");
            assert!(matches!(err, DIDAuthError::UnresolvableDID(_)), "{err:?}");
        }

        #[test]
        fn retryable_errors_are_classified() {
            use affinidi_did_resolver_cache_sdk::errors::DIDCacheError;
            let status = |code| DIDAuthError::from(HttpStatusError::new("x", code));
            for code in [408, 429, 500, 502, 503] {
                assert!(status(code).is_retryable(), "{code}");
            }
            for code in [400, 403, 404, 409] {
                assert!(!status(code).is_retryable(), "{code}");
            }
            assert!(DIDAuthError::Authentication("connect".into()).is_retryable());
            assert!(!DIDAuthError::InvalidResponse("garbled".into()).is_retryable());
            assert!(!DIDAuthError::NoTokens("none".into()).is_retryable());
            assert!(!DIDAuthError::AuthenticationAbort("x".into()).is_retryable());
            assert!(!DIDAuthError::DIDComm("no key".into()).is_retryable());
            assert!(!DIDAuthError::Secrets("x".into()).is_retryable());
            assert!(DIDAuthError::from(DIDCacheError::NetworkTimeout).is_retryable());
            assert!(
                !DIDAuthError::from(DIDCacheError::UnsupportedMethod("x".into())).is_retryable()
            );
            assert!(!DIDAuthError::from(DIDCacheError::DIDError("x".into())).is_retryable());
            assert!(!DIDAuthError::from(DIDCacheError::Deactivated("x".into())).is_retryable());
        }

        const CHALLENGE: &str = r#"{"sessionId":"s","data":{"challenge":"c"}}"#;
        const TOKENS: &str = r#"{"sessionId":"s","data":{"access_token":"new","access_expires_at":4000000000,"refresh_token":"r2","refresh_expires_at":4000000000}}"#;

        /// A login service that refuses every refresh. Returns its URL and the
        /// paths it was asked for.
        async fn login_service() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
            let log = asked.clone();
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let mut request = vec![0u8; 65536];
                    let n = socket.read(&mut request).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..n]).into_owned();
                    let path = match request.split(' ').nth(1) {
                        Some("/authenticate") => "/",
                        Some(path) => path.trim_start_matches("/authenticate"),
                        None => "",
                    }
                    .to_string();
                    log.lock().unwrap().push(path.clone());
                    let (status, body) = match path.as_str() {
                        "/challenge" => ("200 OK", CHALLENGE),
                        "/refresh" => ("400 Bad Request", ""),
                        _ => ("200 OK", TOKENS),
                    };
                    let _ = socket
                        .write_all(
                            format!(
                                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                    let _ = socket.shutdown().await;
                }
            });
            (url, asked)
        }

        /// Logs alice in to a `login_service`, asking `wanted` with the paths
        /// asked for so far.
        async fn log_in_while(
            auth: &mut DIDAuthentication,
            force_refresh: bool,
            wanted: impl Fn(&[String]) -> bool + Send + Sync,
        ) -> (Result<(), DIDAuthError>, Vec<String>) {
            use affinidi_secrets_resolver::secrets::Secret;
            let (url, asked) = login_service().await;
            let (alice, service) = ("did:web:alice.example", "did:web:service.example");
            let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            let key = |did: &str| Secret::generate_x25519(Some(&format!("{did}#x")), None).unwrap();
            let (alice_key, service_key) = (key(alice), key(service));
            for (did, key) in [(alice, &alice_key), (service, &service_key)] {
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
            }
            let secrets = SimpleSecretsResolver::new(&[alice_key]).await;
            let result = auth
                .authenticate_while_wanted(
                    alice,
                    service,
                    &resolver,
                    &secrets,
                    &reqwest::Client::new(),
                    3,
                    force_refresh,
                    &|| wanted(&asked.lock().unwrap()),
                )
                .await;
            let asked = asked.lock().unwrap().clone();
            (result, asked)
        }

        /// Logged in, with an access token that ends at `access_expires_at`.
        fn logged_in(access_expires_at: u64) -> DIDAuthentication {
            let mut auth = DIDAuthentication::new();
            auth.type_ = crate::AuthenticationType::AffinidiMessaging;
            auth.authenticated = true;
            auth.tokens = Some(crate::AuthorizationTokens {
                access_token: "old".into(),
                access_expires_at,
                refresh_token: "r1".into(),
                refresh_expires_at: 4_000_000_000,
            });
            auth
        }

        fn access_token(auth: &DIDAuthentication) -> Option<&str> {
            auth.tokens.as_ref().map(|t| t.access_token.as_str())
        }

        #[tokio::test]
        async fn a_wanted_login_runs_to_its_end() {
            let mut auth = DIDAuthentication::new();
            let (result, asked) = log_in_while(&mut auth, false, |_| true).await;
            result.expect("logged in");
            assert_eq!(asked, ["/challenge", "/"]);
            assert_eq!(access_token(&auth), Some("new"));
        }

        /// A login nobody wants sends nothing.
        #[tokio::test]
        async fn an_unwanted_login_sends_nothing() {
            for mut auth in [DIDAuthentication::new(), logged_in(1)] {
                let (result, asked) = log_in_while(&mut auth, false, |_| false).await;
                let err = result.unwrap_err();
                assert!(matches!(err, DIDAuthError::Stopped), "{err:?}");
                assert!(!err.is_retryable());
                assert!(asked.is_empty(), "{asked:?}");
            }
        }

        /// Given up while the challenge was fetched: the answer, which would
        /// open a session, is not sent.
        #[tokio::test]
        async fn a_login_given_up_after_the_challenge_does_not_answer_it() {
            let mut auth = DIDAuthentication::new();
            let (result, asked) = log_in_while(&mut auth, false, |asked| asked.is_empty()).await;
            let err = result.unwrap_err();
            assert!(matches!(err, DIDAuthError::Stopped), "{err:?}");
            assert_eq!(asked, ["/challenge"]);
        }

        /// Given up while a refresh was in flight, and the refresh failed: the
        /// refresh token may be used up, so the login goes on to new tokens.
        #[tokio::test]
        async fn a_login_is_not_stopped_after_a_refresh_was_sent() {
            let mut auth = logged_in(1);
            let (result, asked) = log_in_while(&mut auth, false, |asked| asked.is_empty()).await;
            result.expect("logged in");
            assert_eq!(asked, ["/refresh", "/challenge", "/"]);
            assert_eq!(access_token(&auth), Some("new"));
        }

        /// A refresh asked for while the tokens are valid, and refused: a login
        /// follows. The old tokens are not passed off as refreshed ones.
        #[tokio::test]
        async fn a_refused_forced_refresh_is_followed_by_a_login() {
            let mut auth = logged_in(4_000_000_000);
            let (result, asked) = log_in_while(&mut auth, true, |_| true).await;
            result.expect("logged in");
            assert_eq!(asked, ["/refresh", "/challenge", "/"]);
            assert_eq!(access_token(&auth), Some("new"));
        }

        /// A 401 is still an ACL denial, returned without retrying.
        #[tokio::test]
        async fn a_401_is_still_acl_denied() {
            let (url, served) = serve(
                "HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            )
            .await;
            let err = authenticate(&url, 3).await;
            assert!(matches!(err, DIDAuthError::ACLDenied(_)), "{err:?}");
            assert_eq!(served.load(Ordering::SeqCst), 1);
        }
    }

    // Boundary smoke test: this crate now delegates curve negotiation to
    // `affinidi-did-common::key_negotiation` (exhaustively tested there).
    // Here we confirm the wiring compiles and behaves for the real
    // curve-mismatch bug — recipient [Ed25519(undecodable), P-256, X25519],
    // X25519 sender → skip the first two and pick X25519 — plus the
    // both-sets-named failure message.
    /// The authentication exchange is hybrid post-quantum authcrypt to a
    /// service that publishes an ML-KEM key and the pq-hybrid profile, from
    /// a sender whose own document opts in too; standard DIDComm v2.1
    /// otherwise.
    #[cfg(feature = "post-quantum")]
    #[tokio::test]
    async fn the_auth_message_is_hybrid_only_when_both_documents_opt_in() {
        use super::{_pack_encrypted_for_did, DIDCacheClient, Document, Message, json};
        use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
        use affinidi_crypto::ml_kem::MlKem1024PrivateKey;
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
        use affinidi_messaging_didcomm::jwe::decrypt::{SenderKey, decrypt_bound_pq_for};
        use affinidi_messaging_didcomm::jwe::envelope::{ALG_AUTHCRYPT_PQ_1024, Jwe};
        use affinidi_secrets_resolver::{SimpleSecretsResolver, secrets::Secret};

        let (alice, alice_pq, pq_service, classical_service) = (
            "did:web:alice",
            "did:web:alice-pq",
            "did:web:pq.example",
            "did:web:classical.example",
        );
        let alice_secret = Secret::generate_x25519(Some(&format!("{alice}#x")), None).unwrap();
        let alice_pq_secret =
            Secret::generate_x25519(Some(&format!("{alice_pq}#x")), None).unwrap();
        let alice_pq_ka =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, alice_pq_secret.get_private_bytes())
                .unwrap();
        let alice_mlkem = MlKem1024PrivateKey::generate();
        let alice_ka =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, alice_secret.get_private_bytes())
                .unwrap();
        let service_ka = PrivateKeyAgreement::generate(Curve::X25519);
        let service_pq = MlKem1024PrivateKey::generate();
        let alice_pq_signing = Secret::generate_ed25519(Some(&format!("{alice_pq}#sign")), None);
        let doc = |did: &str, ka: &PrivateKeyAgreement, pq: Option<&MlKem1024PrivateKey>| {
            let mut methods = vec![serde_json::json!({
                "id": format!("{did}#x"),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": ka.public_key().to_jwk(),
            })];
            let mut key_agreement = vec![format!("{did}#x")];
            let mut authentication: Vec<String> = Vec::new();
            if did == alice_pq {
                methods.push(serde_json::json!({
                    "id": format!("{did}#sign"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": alice_pq_signing.get_public_multikey().unwrap(),
                }));
                authentication.push(format!("{did}#sign"));
            }
            let mut accept = vec!["didcomm/v2"];
            if let Some(pq) = pq {
                methods.push(serde_json::json!({
                    "id": format!("{did}#pq"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": affinidi_encoding::encode_multikey(
                        affinidi_encoding::ML_KEM_1024_PUB,
                        &pq.public_key().to_bytes(),
                    ),
                }));
                key_agreement.push(format!("{did}#pq"));
                accept.insert(0, "didcomm/v2;env=pq-hybrid");
            }
            serde_json::from_value::<Document>(serde_json::json!({
                "id": did,
                "verificationMethod": methods,
                "keyAgreement": key_agreement,
                "authentication": authentication,
                "service": [{
                    "id": format!("{did}#didcomm"),
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": { "uri": "https://example.com", "accept": accept },
                }],
            }))
            .unwrap()
        };

        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        resolver
            .add_did_document(alice, doc(alice, &alice_ka, None))
            .await;
        resolver
            .add_did_document(alice_pq, doc(alice_pq, &alice_pq_ka, Some(&alice_mlkem)))
            .await;
        resolver
            .add_did_document(pq_service, doc(pq_service, &service_ka, Some(&service_pq)))
            .await;
        resolver
            .add_did_document(classical_service, doc(classical_service, &service_ka, None))
            .await;
        let secrets =
            SimpleSecretsResolver::new(&[alice_secret, alice_pq_secret, alice_pq_signing.clone()])
                .await;

        let msg = Message::build(
            "m-1",
            "https://affinidi.com/atm/1.0/authenticate",
            json!({}),
        )
        .finalize();
        let alg = |jwe: &str| {
            let jwe: Jwe = serde_json::from_str(jwe).unwrap();
            affinidi_messaging_didcomm::jwe::envelope::ProtectedHeader::from_base64url(
                &jwe.protected,
            )
            .unwrap()
            .alg
        };

        // A sender that never opted in stays classical, even to a PQ service.
        let unopted = _pack_encrypted_for_did(&msg, alice, pq_service, &resolver, &secrets, None)
            .await
            .unwrap();
        assert_eq!(alg(&unopted), "ECDH-1PU+A256KW");

        let hybrid = _pack_encrypted_for_did(&msg, alice_pq, pq_service, &resolver, &secrets, None)
            .await
            .unwrap();
        assert_eq!(alg(&hybrid), ALG_AUTHCRYPT_PQ_1024);
        let alice_pub = alice_pq_ka.public_key();
        let sender_kid = format!("{alice_pq}#x");
        let out = decrypt_bound_pq_for(
            &hybrid,
            &format!("{pq_service}#x"),
            &service_ka,
            &service_pq,
            Some(SenderKey::new(&sender_kid, &alice_pub)),
        )
        .unwrap();
        assert!(out.is_post_quantum() && out.authenticated);
        // Unsigned: the plaintext is the message itself.
        assert!(Message::from_json(&out.plaintext).is_ok());

        // Signed: the hybrid envelope carries the JWS, not the bare message.
        let signed = _pack_encrypted_for_did(
            &msg,
            alice_pq,
            pq_service,
            &resolver,
            &secrets,
            Some(alice_pq),
        )
        .await
        .unwrap();
        assert_eq!(alg(&signed), ALG_AUTHCRYPT_PQ_1024);
        let out = decrypt_bound_pq_for(
            &signed,
            &format!("{pq_service}#x"),
            &service_ka,
            &service_pq,
            Some(SenderKey::new(&sender_kid, &alice_pub)),
        )
        .unwrap();
        assert!(out.is_post_quantum() && out.authenticated);
        let jws = String::from_utf8(out.plaintext).unwrap();
        let parsed = affinidi_messaging_didcomm::jws::verify::parse_jws(&jws).unwrap();
        assert_eq!(
            parsed.signatures.first().map(|s| s.alg.as_str()),
            Some("EdDSA")
        );

        let classical =
            _pack_encrypted_for_did(&msg, alice_pq, classical_service, &resolver, &secrets, None)
                .await
                .unwrap();
        assert_eq!(alg(&classical), "ECDH-1PU+A256KW");
    }

    #[test]
    fn authcrypt_negotiation_at_call_site() {
        use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
        use affinidi_did_common::{
            Document,
            key_negotiation::{DEFAULT_CURVE_PREFERENCE, negotiate_authcrypt},
        };

        let ka_jwk = |kid: &str, curve: Curve| {
            serde_json::json!({
                "id": kid,
                "type": "JsonWebKey2020",
                "controller": "did:web:example",
                "publicKeyJwk": PrivateKeyAgreement::generate(curve).public_key().to_jwk(),
            })
        };
        let ed_kid = "did:web:example#ed";
        let p256_kid = "did:web:example#p256";
        let x_kid = "did:web:example#x";
        // Ed25519 signing key wrongly listed under keyAgreement (undecodable
        // as a KA curve) — exercises the codec-skip path via multibase.
        let ed_vm = serde_json::json!({
            "id": ed_kid,
            "type": "Multikey",
            "controller": "did:web:example",
            "publicKeyMultibase":
                affinidi_encoding::encode_multikey(affinidi_encoding::ED25519_PUB, &[9u8; 32]),
        });
        let doc: Document = serde_json::from_value(serde_json::json!({
            "id": "did:web:example",
            "verificationMethod": [ed_vm, ka_jwk(p256_kid, Curve::P256), ka_jwk(x_kid, Curve::X25519)],
            "keyAgreement": [ed_kid, p256_kid, x_kid],
        }))
        .unwrap();
        let kids = [ed_kid, p256_kid, x_kid];

        let m =
            negotiate_authcrypt(&[Curve::X25519], &doc, &kids, &DEFAULT_CURVE_PREFERENCE).unwrap();
        assert_eq!(m.recipient_kid, x_kid);
        assert_eq!(m.curve, Curve::X25519);

        // No shared curve → error names both offered sets.
        let err = negotiate_authcrypt(&[Curve::K256], &doc, &kids, &DEFAULT_CURVE_PREFERENCE)
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("K256") && msg.contains("X25519"), "{msg}");
    }
}
