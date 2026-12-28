//! # Affinidi Trusted Messaging SDK
//!
//! The Affinidi Trusted Messaging (ATM) SDK provides a high-level interface for
//! [DIDComm v2](https://identity.foundation/didcomm-messaging/spec/) messaging
//! through a mediator service. It handles message encryption, signing, routing,
//! and transport so you can focus on building your application.
//!
//! ## Key Concepts
//!
//! - **[`ATM`]** - The main entry point. Holds configuration, profiles, and manages
//!   background tasks (e.g. message deletion).
//! - **[`profiles::ATMProfile`]** - Represents a DID identity with an associated
//!   mediator. Each profile can independently send and receive messages.
//! - **Mediator** - A service that stores and forwards DIDComm messages on behalf
//!   of your profile. Discovered automatically from the mediator's DID Document.
//! - **[`protocols`]** - Pre-built DIDComm protocol implementations
//!   (Trust Ping, Message Pickup 3.0, Routing 2.0, etc.), reached through
//!   accessors on [`ATM`] such as [`ATM::trust_ping`] and
//!   [`ATM::message_pickup`].
//! - **Transports** - The SDK supports both REST (HTTPS) and WebSocket (WSS)
//!   transports. REST is used for authentication and bulk operations; WebSocket
//!   enables low-latency sending and live message streaming.
//!
//! ## Getting Started
//!
//! ### 1. Initialize the TDK shared state
//!
//! The SDK builds on top of `affinidi-tdk-common` which manages DID resolution
//! and secrets. You need a [`TDKSharedState`] instance first:
//!
//! ```rust,ignore
//! use affinidi_tdk::common::{
//!     TDKSharedState, config::TDKConfig, environments::TDKEnvironments,
//! };
//! use std::sync::Arc;
//!
//! // Load environment configuration (DIDs, secrets, mediator endpoints)
//! let mut environment = TDKEnvironments::fetch_from_file(
//!     Some("environments.json"),
//!     "default",
//! )?;
//!
//! let tdk = Arc::new(TDKSharedState::new(TDKConfig::builder().build()?).await?);
//! ```
//!
//! REST calls to the mediator, authentication and DID resolution use the
//! TDK's HTTP client, so trust for those is configured on the `TDKConfig`.
//!
//! ### 2. Build an ATM configuration and create the SDK instance
//!
//! Use [`config::ATMConfig::builder()`] to configure the SDK, then pass it to
//! [`ATM::new()`]:
//!
//! ```rust,ignore
//! use affinidi_messaging_sdk::{ATM, config::ATMConfig};
//!
//! let config = ATMConfig::builder()
//!     // Trust a private CA for the mediator's websocket (wss://), on top of
//!     // the platform's roots
//!     .with_ssl_certificate_paths(environment.ssl_certificate_paths())
//!     // Optional: tune the per-profile message fetch cache
//!     .with_fetch_cache_limit_count(100)
//!     .with_fetch_cache_limit_bytes(10 * 1024 * 1024)
//!     .build()?;
//!
//! let atm = ATM::new(config, tdk).await?;
//! ```
//!
//! ### 3. Register a profile
//!
//! A profile ties a DID to a mediator. Add it to both the TDK (for secrets/DID
//! resolution) and the ATM SDK:
//!
//! ```rust,ignore
//! use affinidi_messaging_sdk::profiles::ATMProfile;
//!
//! // Get a profile from your environment configuration
//! let alice_tdk = environment.profiles.get("Alice").unwrap();
//! tdk.add_profile(alice_tdk).await;
//!
//! // Convert and register with ATM (live_stream=false means no WebSocket yet)
//! let alice = atm
//!     .profile_add(
//!         &ATMProfile::from_tdk_profile(&atm, alice_tdk).await?,
//!         false,
//!     )
//!     .await?;
//! ```
//!
//! ### 4. Send a message (REST)
//!
//! The simplest way to verify connectivity is a DIDComm Trust Ping:
//!
//! ```rust,ignore
//! // Send a signed trust-ping, requesting a pong response
//! let ping = atm
//!     .trust_ping()
//!     .send_ping(
//!         &alice,       // sender profile
//!         &target_did,  // recipient DID
//!         true,         // signed
//!         true,         // request pong response
//!         false,        // don't block waiting for response
//!     )
//!     .await?;
//! ```
//!
//! ### 5. Retrieve and unpack messages
//!
//! After sending a message that produces a response, fetch and decrypt it:
//!
//! ```rust,ignore
//! use affinidi_messaging_sdk::messages::GetMessagesRequest;
//!
//! let response = atm
//!     .get_messages(
//!         &alice,
//!         &GetMessagesRequest {
//!             message_ids: vec![msg_id],
//!             delete: true, // delete after retrieval
//!         },
//!     )
//!     .await?;
//!
//! for msg in response.success {
//!     let (message, metadata) = atm.unpack(&msg.msg.unwrap()).await?;
//!     println!("Received: {:?}", message);
//! }
//! ```
//!
//! ### 6. Upgrade to WebSocket for live streaming
//!
//! For lower latency and push-based message delivery, enable the WebSocket
//! transport on a profile:
//!
//! ```rust,ignore
//! use std::time::Duration;
//!
//! // Open a WebSocket connection to the mediator
//! atm.profile_enable_websocket(&alice).await?;
//!
//! // Send a ping (now routed over WebSocket automatically)
//! let ping = atm
//!     .trust_ping()
//!     .send_ping(&alice, &target_did, true, true, false)
//!     .await?;
//!
//! // Wait for the pong via the live stream
//! let pong = atm
//!     .message_pickup()
//!     .live_stream_get(
//!         &alice,
//!         &ping.message_id,
//!         Some(Duration::from_secs(10)),
//!         true, // auto-delete
//!     )
//!     .await?;
//! ```
//!
//! ### 7. Graceful shutdown
//!
//! Always shut down cleanly to close WebSocket connections and stop background
//! tasks:
//!
//! ```rust,ignore
//! atm.graceful_shutdown().await;
//! ```
//!
//! ## Module Overview
//!
//! | Module | Description |
//! |--------|-------------|
//! | [`config`] | SDK configuration via the builder pattern ([`config::ATMConfig`]) |
//! | [`profiles`] | DID profile and mediator management ([`profiles::ATMProfile`]) |
//! | [`messages`] | Pack, unpack, send, list, get, fetch, and delete DIDComm messages |
//! | [`protocols`] | Higher-level DIDComm protocol implementations (Trust Ping, Message Pickup, Routing) |
//! | [`transports`] | REST and WebSocket transport layer |
//! | [`errors`] | Error types ([`errors::ATMError`]) |
//! | [`delete_handler`] | Background message deletion task |
//! | [`public`] | Public utility functions (e.g. well-known DID resolution) |
//!
//! ## Debug Logging
//!
//! Enable SDK debug logs via the `RUST_LOG` environment variable:
//!
//! ```bash
//! export RUST_LOG=none,affinidi_messaging_sdk=debug
//! ```

#[cfg(feature = "tsp")]
use crate::protocols::tsp::TspOps;
/// Re-exports of the TSP relationship-store API so consumers can implement a
/// durable store or select one via the config builder.
#[cfg(feature = "tsp")]
pub use crate::protocols::tsp::{
    BackoffPolicy, CapabilitySource, EvictionPolicy, InMemoryRelationshipStore, InviteRateLimiter,
    PeerCapability, PersistentRelationshipStore, RecoveryAction, RecoveryCoordinator,
    RecoveryMetrics, RecoveryState, RelationshipKv, RelationshipStore, SendProtocol, SendReadiness,
    TSP_DISCOVER_FEATURE_URI, ThreadDigests, TspPolicy, TspSupport, TspWebSocket, full_jitter,
    invite_refusal_is_benign, readiness_for,
};
/// Re-export of the pure-TSP authentication handler so a TSP-only client can
/// register it on the TDK in place of the built-in DIDComm auth flow.
#[cfg(feature = "tsp")]
pub use crate::protocols::tsp_auth::{TspAuthHandler, TspAuthStatement};
use crate::protocols::{
    discover_features::DiscoverfeaturesOps, message_pickup::MessagePickupOps,
    oob_discovery::OOBDiscoveryOps, routing::RoutingOps, trust_ping::TrustPingOps,
    trust_tasks::TrustTasksOps,
};
use affinidi_task_utils::CancellationToken;
use affinidi_tdk_common::TDKSharedState;
use config::ATMConfig;
use delete_handler::DeletionHandlerCommands;
use errors::ATMError;
use profiles::Profiles;
use std::{sync::Arc, time::Duration};
use tokio::sync::{
    Mutex, RwLock, broadcast,
    mpsc::{self, Receiver, Sender},
};
use tracing::{debug, warn};
use transports::websockets::WebSocketResponses;

/// Upper bound on how long [`ATM::graceful_shutdown`] waits for the Deletion
/// Handler to acknowledge its stop. Generous for a live handler, bounded so a
/// dead or wedged one cannot hold shutdown open.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

//pub mod authentication;
pub mod config;
pub mod delete_handler;
pub mod delivery;
pub mod errors;
pub mod messages;
pub mod profiles;
pub mod protocols;
pub mod public;
pub mod transport_adapter;
pub mod transports;
pub mod tsp_wire;

/// The Trust Task types this SDK speaks, generated at build time from the
/// versions pinned in this crate's `trust-tasks.lock`. The module paths match
/// `trust_tasks_rs::specs` (e.g. `tasks::messaging::account::get::v0_1`).
///
/// Use these types for values passed to or returned by
/// [`ATM::trust_tasks`]. A crate that generates the same task itself gets a
/// distinct Rust type, so it must use this module for anything it exchanges
/// with the SDK.
pub mod tasks {
    include!(concat!(env!("OUT_DIR"), "/trust_tasks_generated.rs"));
}

pub use transport_adapter::DidCommTransport;
pub use transports::websockets::ReceiveHealth;
pub use tsp_wire::{TSP_MAGIC_BYTE, TSP_MAGIC_BYTE_LONG, looks_like_tsp};

#[derive(Clone)]
pub struct ATM {
    pub(crate) inner: Arc<SharedState>,
}

/// Private SharedState struct for the ATM to be used across tasks
pub(crate) struct SharedState {
    pub(crate) config: ATMConfig,
    pub(crate) tdk_common: Arc<TDKSharedState>,
    pub(crate) profiles: Arc<RwLock<Profiles>>,
    pub(crate) deletion_handler_send_stream: Sender<delete_handler::DeletionHandlerCommands>, // Sends MPSC messages to the Deletion Handler
    pub(crate) deletion_handler_recv_stream:
        Mutex<Receiver<delete_handler::DeletionHandlerCommands>>, // Receives MPSC messages from the Deletion Handler
    /// Shutdown token for the supervised deletion-handler task. Cancelling it
    /// stops the handler (and tells its supervisor not to restart it).
    pub(crate) deletion_shutdown: CancellationToken,
    /// Which messaging Trust Task version each mediator (by DID) is known to
    /// serve; see `protocols::trust_task_versions`. Learnt once per mediator.
    pub(crate) mediator_speaks: std::sync::Mutex<
        std::collections::HashMap<String, protocols::trust_task_versions::MediatorSpeaks>,
    >,
    /// The sender documents fetched again for messages that did not check
    /// out against the cached copy.
    pub(crate) sender_refreshes: messages::sender_refresh::SenderRefreshes,
    /// The same for our own documents, fetched to tell a key this process has
    /// not loaded yet from one that is nobody's.
    pub(crate) own_refreshes: messages::sender_refresh::SenderRefreshes,
    /// Inbound frames that cannot be read yet, left at the mediator.
    pub(crate) kept: messages::kept::KeptFrames,
    /// Per-peer key-state freshness bookkeeping for TSP (spec Rev 3 §7.4.2):
    /// when each VID was last heard from, and when it was last resolved.
    #[cfg(feature = "tsp")]
    pub(crate) tsp_key_state: affinidi_tsp::keystate::KeyStateTracker,
    /// Per mediator: whether it answers `messaging/message/status` over TSP.
    #[cfg(feature = "tsp")]
    pub(crate) status_over_tsp: std::sync::Mutex<protocols::trust_task_versions::StatusOverTsp>,
    /// Per profile DID: the extra key ids TSP receive decrypts with, beside
    /// the keys the DID document lists
    /// ([`ATM::profile_set_tsp_decryption_kids`]).
    #[cfg(feature = "tsp")]
    pub(crate) tsp_decryption_kids:
        std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>,
}

/// Affinidi Trusted Messaging SDK
/// This is the top level struct for the SDK
///
/// Example:
/// ```ignore
/// use affinidi_messaging_sdk::ATM;
/// use affinidi_messaging_sdk::config::ATMConfigBuilder;
///
/// let config = ATMConfigBuilder::default().build()?;
/// let atm = ATM::new(config, tdk_shared_state).await?;
/// ```
/// How much longer a REST call that returns messages may take, per message it
/// can return, on top of the configured request timeout.
pub(crate) const REST_TIMEOUT_PER_MESSAGE: Duration = Duration::from_millis(200);

impl ATM {
    /// A request on the shared HTTP client, bounded by the configured
    /// [`request_timeout`](ATMConfig::get_request_timeout).
    ///
    /// The shared client has no overall timeout of its own, so every REST call
    /// the SDK makes is built here: an unreachable or stalled endpoint becomes
    /// a `TransportError` after the timeout instead of holding the caller until
    /// the operating system gives up on the connection.
    pub(crate) fn rest_request(
        &self,
        method: reqwest::Method,
        url: impl reqwest::IntoUrl,
    ) -> reqwest::RequestBuilder {
        self.inner
            .tdk_common
            .client()
            .request(method, url)
            .timeout(self.inner.config.request_timeout)
    }

    /// [`rest_request`](Self::rest_request) for a call whose response carries
    /// up to `messages` messages (`/fetch`, `/outbound`): the timeout grows by
    /// [`REST_TIMEOUT_PER_MESSAGE`] for each, so a large batch from a slow
    /// mediator is not cut off by a budget sized for a small one.
    pub(crate) fn rest_request_for_messages(
        &self,
        method: reqwest::Method,
        url: impl reqwest::IntoUrl,
        messages: usize,
    ) -> reqwest::RequestBuilder {
        let extra = REST_TIMEOUT_PER_MESSAGE.saturating_mul(messages.min(u32::MAX as usize) as u32);
        self.rest_request(method, url)
            .timeout(self.inner.config.request_timeout.saturating_add(extra))
    }

    /// Creates a new instance of the SDK with a given configuration
    /// You need to add at least the DID Method for the SDK DID to work
    pub async fn new(config: ATMConfig, tdk_common: Arc<TDKSharedState>) -> Result<ATM, ATMError> {
        // Let a dispatcher route a newer version that `extends` a pinned one.
        // Idempotent, so building several ATMs is fine.
        tasks::declare_extends();

        // The extra trust roots in `ATMConfig` reach only the websocket's TLS:
        // REST, authentication and DID resolution use the TDK's HTTP client,
        // built from the TDK environment's roots. Say so when they diverge
        // rather than leave an operator believing a private CA covers both.
        if !config.ssl_certificates.is_empty() {
            let rest_roots = tdk_common
                .environment()
                .load_ssl_certificates()
                .unwrap_or_default();
            let missing = config::roots_missing_from_rest(&config.ssl_certificates, &rest_roots);
            if missing > 0 {
                warn!(
                    "{missing} of {} extra TLS trust root(s) from ATMConfig (with_ssl_certificate_paths) \
                     apply to the mediator websocket only: the REST, authentication and DID resolution \
                     client of TDKSharedState does not trust them. Add the same certificates to the \
                     TDK environment (TDKEnvironment::set_ssl_certificate_paths) to trust them there too.",
                    config.ssl_certificates.len()
                );
            }
        }

        // Create a new channel with a capacity of at most 32. This communicates from SDK to the deletion handler
        let (sdk_deletion_tx, deletion_sdk_rx) = mpsc::channel::<DeletionHandlerCommands>(32);

        // Create a new channel with a capacity of at most 32. This communicates from deletion handler to the SDK
        let (deletion_sdk_tx, sdk_deletion_rx) = mpsc::channel::<DeletionHandlerCommands>(32);

        let shared_state = SharedState {
            config: config.clone(),
            tdk_common,
            profiles: Arc::new(RwLock::new(Profiles::default())),
            deletion_handler_send_stream: sdk_deletion_tx,
            deletion_handler_recv_stream: Mutex::new(sdk_deletion_rx),
            deletion_shutdown: CancellationToken::new(),
            mediator_speaks: std::sync::Mutex::new(std::collections::HashMap::new()),
            sender_refreshes: Default::default(),
            own_refreshes: Default::default(),
            kept: Default::default(),
            #[cfg(feature = "tsp")]
            tsp_key_state: affinidi_tsp::keystate::KeyStateTracker::with_retained_limit(
                config.tsp_retained_key_state_limit(),
            ),
            #[cfg(feature = "tsp")]
            status_over_tsp: std::sync::Mutex::new(Default::default()),
            #[cfg(feature = "tsp")]
            tsp_decryption_kids: std::sync::Mutex::new(std::collections::HashMap::new()),
        };

        let atm = ATM {
            inner: Arc::new(shared_state),
        };

        // Start the deletion handler
        atm.start_deletion_handler(deletion_sdk_rx, deletion_sdk_tx)
            .await?;

        debug!("ATM SDK initialized");

        Ok(atm)
    }

    /// Shut the SDK down: stop every profile's websocket transport, then stop
    /// the Deletion Handler.
    ///
    /// Ordering is load-bearing. The websocket transports go FIRST because they
    /// are the only part of the SDK that keeps acting on the outside world after
    /// a shutdown begins: each one auto-reconnects on its own timer and holds
    /// the mediator's one-socket-per-DID slot for its profile. Stopping the
    /// Deletion Handler first (the historical order) left a window — and, if the
    /// handler was already gone so no `Exit` ever arrived, an unbounded wait —
    /// in which a half-shut-down session still owned a live, reconnecting socket
    /// that the caller believed was closed. That window is how a service that
    /// opens a session per refresh cycle accumulates orphaned sockets which then
    /// duel over the same DID.
    ///
    /// Every step is bounded: shutdown must not be able to hang on a wedged
    /// background task.
    pub async fn graceful_shutdown(&self) {
        debug!("Shutting down ATM SDK");

        // 1. Stop the websocket transports. `stop_websocket` clears the
        //    profile's channel slot, so this is idempotent across repeat calls.
        {
            let profiles = &*self.inner.profiles.read().await;
            for (_, profile) in profiles.0.iter() {
                let _ = profile.stop_websocket().await;
            }
        }

        // 2. Stop the Deletion Handler and wait (briefly) for its `Exit`. A
        //    handler that already died sends nothing, so this wait is bounded —
        //    never let a dead background task hold shutdown open.
        let _ = self.abort_deletion_handler().await;
        {
            let mut guard = self.inner.deletion_handler_recv_stream.lock().await;
            match tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, guard.recv()).await {
                Ok(_) => debug!("Deletion Handler stopped"),
                Err(_) => warn!(
                    "Deletion Handler did not acknowledge shutdown within {}s; \
                     continuing (its websockets are already stopped)",
                    SHUTDOWN_DRAIN_TIMEOUT.as_secs()
                ),
            }
        }
    }

    /// Take the receiving end of the inbound message channel configured with
    /// [`ATMConfigBuilder::with_inbound_message_channel`](crate::config::ATMConfigBuilder::with_inbound_message_channel),
    /// to stream inbound websocket messages from every profile straight into
    /// your own code.
    ///
    /// The channel has a single consumer: the first call returns the receiver
    /// and every later call returns `None`, as does a call when no channel was
    /// configured. Keep polling it: while it is full, inbound messages wait in
    /// the transport and, once its caches fill, the socket is not read.
    pub fn get_inbound_channel(&self) -> Option<mpsc::Receiver<WebSocketResponses>> {
        self.inner
            .config
            .inbound_message_receiver
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    /// Subscribe to the unprocessable-message channel, if configured via
    /// [`crate::config::ATMConfigBuilder::with_unprocessable_message_channel`].
    /// Each inbound message the SDK can't process — malformed base64/UTF-8, a
    /// failed signature check, an unexpected/rejected wrapping, or another unpack
    /// failure — is broadcast here (with its raw payload and failure reason)
    /// just before the drain deletes/drops it, so you can observe or quarantine
    /// it. `None` if no channel was configured.
    pub fn get_unprocessable_message_channel(
        &self,
    ) -> Option<broadcast::Receiver<crate::protocols::message_pickup::UnprocessableMessage>> {
        self.inner
            .config
            .unprocessable_message_channel
            .as_ref()
            .map(|sender| sender.subscribe())
    }

    /// Report an inbound message this process could not process, and is about
    /// to delete or give up on, on the unprocessable-message channel (if one is
    /// configured; see [`get_unprocessable_message_channel`](Self::get_unprocessable_message_channel)).
    ///
    /// For a consumer of the SDK's inbound streams that makes its own
    /// drop/dead-letter decisions (a service framework, say), so those reach
    /// the same channel as the SDK's own. Never blocks or fails.
    pub fn report_unprocessable(&self, attachment_id: Option<String>, raw: String, reason: String) {
        crate::protocols::message_pickup::emit_unprocessable(self, attachment_id, raw, reason);
    }

    /// Get the TDK Shared State
    pub fn get_tdk(&self) -> &TDKSharedState {
        &self.inner.tdk_common
    }

    /// Access Trust Ping protocol methods
    pub fn trust_ping(&self) -> TrustPingOps<'_> {
        TrustPingOps { atm: self }
    }

    /// Access Trust Tasks protocol methods (the messaging tasks: ping, account,
    /// acl, access-list — carried over the framework binding envelope).
    pub fn trust_tasks(&self) -> TrustTasksOps<'_> {
        TrustTasksOps { atm: self }
    }

    /// Access Message Pickup 3.0 protocol methods
    pub fn message_pickup(&self) -> MessagePickupOps<'_> {
        MessagePickupOps { atm: self }
    }

    /// Access Routing protocol methods
    pub fn routing(&self) -> RoutingOps<'_> {
        RoutingOps { atm: self }
    }

    /// Access OOB Discovery protocol methods
    pub fn oob_discovery(&self) -> OOBDiscoveryOps<'_> {
        OOBDiscoveryOps { atm: self }
    }

    /// Access Discover Features protocol methods
    pub fn discover_features(&self) -> DiscoverfeaturesOps<'_> {
        DiscoverfeaturesOps { atm: self }
    }

    /// Access Trust Spanning Protocol (TSP) client methods.
    #[cfg(feature = "tsp")]
    pub fn tsp(&self) -> TspOps<'_> {
        TspOps { atm: self }
    }
}
