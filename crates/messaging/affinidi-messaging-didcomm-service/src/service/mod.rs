mod connect_hook;
mod inflight;
mod listener;
mod mediator;
mod poison;
mod restart;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use affinidi_messaging_didcomm::Message;
use tokio::sync::{RwLock, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::{DIDCommServiceConfig, ListenerConfig};
use crate::error::DIDCommServiceError;
use crate::handler::{DIDCommHandler, TspHandler};

use connect_hook::OnConnect;
pub use connect_hook::{
    ConnectContext, ConnectHook, ConnectHookFn, DEFAULT_CONNECT_HOOK_TIMEOUT, connect_hook_fn,
};
use listener::ConnectionHandle;

const EVENT_CHANNEL_CAPACITY: usize = 64;
/// Added to a listener's `shutdown_drain_timeout` when joining its task, for
/// the websocket teardown that follows the drain.
const SHUTDOWN_TASK_JOIN_GRACE: Duration = Duration::from_secs(5);

/// Lifecycle events emitted by listeners.
///
/// Emitted on every transition, for the life of the listener (R6.2): a
/// websocket drop that the SDK reconnects by itself produces `Disconnected`
/// then `Connected`, as does a full restart. Events are broadcast without
/// replay, so a receiver sees only what happens after it subscribed; use
/// [`AffinidiMessageService::list_listeners`] for the current state.
#[derive(Debug, Clone, PartialEq)]
pub enum ListenerEvent {
    /// The listener is connected to its mediator and can send and receive
    /// (first connect, websocket reconnect, or restart).
    Connected { listener_id: String },
    /// The listener lost its mediator connection: the websocket dropped (the
    /// SDK is reconnecting), a connect attempt failed, the listener failed, or
    /// it stopped (`error: None`). Sends return `NotConnected` until the next
    /// `Connected`.
    Disconnected {
        listener_id: String,
        error: Option<String>,
    },
    /// The listener is restarting after a failure.
    Restarting {
        listener_id: String,
        attempt: u32,
        delay: Duration,
    },
}

/// Always-online message service over a single per-DID mediator websocket.
///
/// Multiplexes DIDComm and TSP on that one socket (a second socket for the same
/// DID is evicted by the mediator as `duplicate-channel`): DIDComm frames go to
/// the [`DIDCommHandler`] router, TSP frames to a [`TspHandler`]. Which protocols
/// a listener handles is set by its [`Protocols`](crate::Protocols) config.
///
/// `DIDCommService` is a retained compatibility alias for this type.
#[derive(Clone)]
pub struct AffinidiMessageService {
    listeners: Arc<RwLock<HashMap<String, ListenerHandle>>>,
    handler: Arc<dyn DIDCommHandler>,
    /// Optional TSP handler, attached via [`AffinidiMessageService::start_with_tsp`].
    /// Used by listeners whose `protocols.tsp` is enabled to route inbound TSP
    /// frames off the shared websocket.
    tsp_handler: Option<Arc<dyn TspHandler>>,
    /// Optional on-connect hook, attached via
    /// [`AffinidiMessageServiceBuilder::on_connect`]. Run by every listener
    /// on each new ATM before it receives anything.
    on_connect: Option<OnConnect>,
    shutdown: CancellationToken,
    events_tx: broadcast::Sender<ListenerEvent>,
}

/// Starts an [`AffinidiMessageService`] with options beyond those of
/// [`start`](AffinidiMessageService::start) and
/// [`start_with_tsp`](AffinidiMessageService::start_with_tsp): a TSP handler
/// and an on-connect hook. Made by [`AffinidiMessageService::builder`].
///
/// ```no_run
/// # use affinidi_messaging_didcomm_service::*;
/// # use tokio_util::sync::CancellationToken;
/// # async fn run(config: DIDCommServiceConfig, router: Router) -> Result<(), DIDCommServiceError> {
/// let service = DIDCommService::builder(config, router)
///     .on_connect(connect_hook_fn(|ctx: ConnectContext| async move {
///         // Configure ctx.atm() / ctx.profile() before anything is received.
///         Ok(())
///     }))
///     .start(CancellationToken::new())
///     .await?;
/// # let _ = service;
/// # Ok(())
/// # }
/// ```
#[must_use = "a builder does nothing until `start` is called"]
pub struct AffinidiMessageServiceBuilder {
    config: DIDCommServiceConfig,
    handler: Arc<dyn DIDCommHandler>,
    tsp_handler: Option<Arc<dyn TspHandler>>,
    on_connect: Option<Arc<dyn ConnectHook>>,
    on_connect_timeout: Duration,
}

impl AffinidiMessageServiceBuilder {
    /// Route inbound **TSP** frames to `tsp_handler` on listeners whose
    /// `protocols.tsp` is enabled, as
    /// [`start_with_tsp`](AffinidiMessageService::start_with_tsp) does.
    pub fn tsp_handler(mut self, tsp_handler: impl TspHandler) -> Self {
        self.tsp_handler = Some(Arc::new(tsp_handler));
        self
    }

    /// Run `hook` on each new listener ATM, after its profile is registered
    /// and before the listener receives anything: on every listener's first
    /// connect and every restart, for listeners in the initial config and
    /// those added later with
    /// [`add_listener`](AffinidiMessageService::add_listener). An error fails
    /// the connect attempt and the listener's restart policy decides whether
    /// it tries again. See [`ConnectHook`].
    pub fn on_connect(mut self, hook: impl ConnectHook) -> Self {
        self.on_connect = Some(Arc::new(hook));
        self
    }

    /// How long the on-connect hook may run on each attempt. A hook still
    /// running then is aborted and the attempt fails like a hook error: the
    /// profile is deregistered, the websocket closed, and the restart policy
    /// decides whether to connect again. Default
    /// [`DEFAULT_CONNECT_HOOK_TIMEOUT`] (one minute); `Duration::MAX`
    /// effectively removes the deadline. Has no effect without
    /// [`on_connect`](Self::on_connect).
    pub fn on_connect_timeout(mut self, timeout: Duration) -> Self {
        self.on_connect_timeout = timeout;
        self
    }

    /// Validate the config and spawn the listeners, as
    /// [`start`](AffinidiMessageService::start) does.
    pub async fn start(
        self,
        shutdown: CancellationToken,
    ) -> Result<AffinidiMessageService, DIDCommServiceError> {
        AffinidiMessageService::start_inner(
            self.config,
            self.handler,
            self.tsp_handler,
            self.on_connect.map(|hook| OnConnect {
                hook,
                timeout: self.on_connect_timeout,
            }),
            shutdown,
        )
        .await
    }
}

struct ListenerHandle {
    id: String,
    did: String,
    task: JoinHandle<()>,
    token: CancellationToken,
    started_at: Instant,
    restart_count: Arc<std::sync::atomic::AtomicU32>,
    /// Set by the restart loop when it gives up after a failure.
    failed: Arc<std::sync::atomic::AtomicBool>,
    connection_rx: watch::Receiver<Option<ConnectionHandle>>,
    /// How long to wait for the listener task on remove/shutdown before
    /// aborting it.
    join_timeout: Duration,
}

impl ListenerHandle {
    fn state(&self) -> ListenerState {
        if self.task.is_finished() {
            if self.failed.load(std::sync::atomic::Ordering::Acquire) {
                ListenerState::Failed
            } else {
                ListenerState::Stopped
            }
        } else if self.connection_rx.borrow().is_some() {
            ListenerState::Running
        } else {
            ListenerState::Connecting
        }
    }

    /// Wait for the listener task, aborting it if it outlives its drain.
    async fn join(mut self) {
        if tokio::time::timeout(self.join_timeout, &mut self.task)
            .await
            .is_err()
        {
            tracing::warn!(listener = %self.id, "Listener task did not stop in time; aborting it");
            self.task.abort();
            let _ = self.task.await;
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ListenerStatus {
    pub id: String,
    pub state: ListenerState,
    pub restart_count: u32,
    pub uptime: Duration,
}

/// A listener's state, derived from its live connection and, once its task has
/// ended, why it ended.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ListenerState {
    /// Connected to the mediator.
    Running,
    /// Not connected, and trying to be: first connect, a websocket reconnect,
    /// or a restart backoff.
    Connecting,
    /// Stopped by shutdown or `remove_listener`.
    Stopped,
    /// Stopped because its restart policy gave up after a failure.
    Failed,
}

/// Retained compatibility alias for [`AffinidiMessageService`]. The service
/// handled DIDComm only when first published; it now multiplexes DIDComm + TSP,
/// hence the rename. Existing consumers keep compiling under this name.
pub type DIDCommService = AffinidiMessageService;

impl AffinidiMessageService {
    /// A builder for a service with a TSP handler and/or an on-connect hook
    /// ([`AffinidiMessageServiceBuilder`]). Without either it starts the same
    /// service as [`start`](Self::start).
    pub fn builder(
        config: DIDCommServiceConfig,
        handler: impl DIDCommHandler,
    ) -> AffinidiMessageServiceBuilder {
        AffinidiMessageServiceBuilder {
            config,
            handler: Arc::new(handler),
            tsp_handler: None,
            on_connect: None,
            on_connect_timeout: DEFAULT_CONNECT_HOOK_TIMEOUT,
        }
    }

    pub async fn start(
        config: DIDCommServiceConfig,
        handler: impl DIDCommHandler,
        shutdown: CancellationToken,
    ) -> Result<DIDCommService, DIDCommServiceError> {
        Self::start_inner(
            config,
            Arc::new(handler) as Arc<dyn DIDCommHandler>,
            None,
            None,
            shutdown,
        )
        .await
    }

    /// Like [`start`](Self::start), but also routes inbound **TSP** frames to
    /// `tsp_handler` on listeners whose `protocols.tsp` is enabled. The TSP
    /// frames ride the same single per-DID websocket as DIDComm (no second
    /// socket). Requires this crate's `tsp` feature: without it a listener
    /// that enables TSP is refused with
    /// [`ConfigError::TspFeatureDisabled`](crate::ConfigError::TspFeatureDisabled),
    /// and `tsp_handler` is never invoked.
    pub async fn start_with_tsp(
        config: DIDCommServiceConfig,
        handler: impl DIDCommHandler,
        tsp_handler: impl TspHandler,
        shutdown: CancellationToken,
    ) -> Result<DIDCommService, DIDCommServiceError> {
        Self::start_inner(
            config,
            Arc::new(handler) as Arc<dyn DIDCommHandler>,
            Some(Arc::new(tsp_handler) as Arc<dyn TspHandler>),
            None,
            shutdown,
        )
        .await
    }

    async fn start_inner(
        config: DIDCommServiceConfig,
        handler: Arc<dyn DIDCommHandler>,
        tsp_handler: Option<Arc<dyn TspHandler>>,
        on_connect: Option<OnConnect>,
        shutdown: CancellationToken,
    ) -> Result<DIDCommService, DIDCommServiceError> {
        let listeners = Arc::new(RwLock::new(HashMap::new()));
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        let service = AffinidiMessageService {
            listeners: listeners.clone(),
            handler: handler.clone(),
            tsp_handler,
            on_connect,
            shutdown: shutdown.clone(),
            events_tx,
        };

        #[cfg(not(feature = "tsp"))]
        if service.tsp_handler.is_some() {
            tracing::warn!(
                "start_with_tsp: this build has no `tsp` feature; the TSP handler will never be called"
            );
        }

        for cfg in &config.listeners {
            cfg.validate()?;
        }

        // Validate no duplicate listener IDs or DIDs in initial config
        {
            let mut seen_ids = HashSet::new();
            let mut seen_dids: HashMap<&str, &str> = HashMap::new();
            for cfg in &config.listeners {
                if !seen_ids.insert(cfg.id.as_str()) {
                    return Err(DIDCommServiceError::ListenerAlreadyExists(cfg.id.clone()));
                }
                if let Some(existing) = seen_dids.get(cfg.profile.did.as_str()) {
                    return Err(DIDCommServiceError::DuplicateDid {
                        did: cfg.profile.did.clone(),
                        existing_listener: existing.to_string(),
                    });
                }
                seen_dids.insert(&cfg.profile.did, &cfg.id);
            }
        }

        for listener_config in config.listeners {
            service.spawn_listener(listener_config).await?;
        }

        Ok(service)
    }

    /// Subscribe to listener lifecycle events.
    ///
    /// Returns a receiver that yields [`ListenerEvent`]s as listeners
    /// connect, disconnect, or restart. Multiple subscribers are supported.
    pub fn subscribe(&self) -> broadcast::Receiver<ListenerEvent> {
        self.events_tx.subscribe()
    }

    pub async fn add_listener(&self, config: ListenerConfig) -> Result<(), DIDCommServiceError> {
        config.validate()?;
        let listeners = self.listeners.read().await;
        if listeners.contains_key(&config.id) {
            return Err(DIDCommServiceError::ListenerAlreadyExists(
                config.id.clone(),
            ));
        }
        if let Some(handle) = listeners.values().find(|h| h.did == config.profile.did) {
            return Err(DIDCommServiceError::DuplicateDid {
                did: config.profile.did.clone(),
                existing_listener: handle.id.clone(),
            });
        }
        drop(listeners);

        self.spawn_listener(config).await
    }

    /// Stop a listener and wait for it: running handlers get the listener's
    /// `shutdown_drain_timeout` to finish, then are aborted (their messages
    /// were not acked and are redelivered). Bounded: returns within that
    /// timeout plus a few seconds.
    pub async fn remove_listener(&self, listener_id: &str) -> Result<(), DIDCommServiceError> {
        let mut listeners = self.listeners.write().await;
        let handle = listeners
            .remove(listener_id)
            .ok_or_else(|| DIDCommServiceError::ListenerNotFound(listener_id.to_string()))?;

        handle.token.cancel();
        drop(listeners);
        handle.join().await;
        Ok(())
    }

    /// Cancels the service-wide shutdown token and awaits each listener
    /// task's `JoinHandle` so callers know all per-listener work has
    /// actually returned (not merely been signalled to stop).
    ///
    /// Each listener's handlers get its `shutdown_drain_timeout` to finish;
    /// a listener task still running after that (plus a short grace) is
    /// aborted rather than left running detached.
    pub async fn shutdown(&self) {
        self.shutdown.cancel();
        // Drain the map under the write lock so we can join tasks without
        // holding it (joining requires owning the JoinHandle).
        let handles: Vec<ListenerHandle> = {
            let mut listeners = self.listeners.write().await;
            listeners.drain().map(|(_, h)| h).collect()
        };
        futures_join_all(handles.into_iter().map(ListenerHandle::join)).await;
    }

    pub async fn list_listeners(&self) -> Vec<ListenerStatus> {
        let listeners = self.listeners.read().await;
        listeners
            .values()
            .map(|handle| {
                let state = handle.state();
                ListenerStatus {
                    id: handle.id.clone(),
                    state,
                    restart_count: handle
                        .restart_count
                        .load(std::sync::atomic::Ordering::Acquire),
                    uptime: handle.started_at.elapsed(),
                }
            })
            .collect()
    }

    /// Returns the DID associated with a listener.
    pub async fn listener_did(&self, listener_id: &str) -> Option<String> {
        let listeners = self.listeners.read().await;
        listeners.get(listener_id).map(|h| h.did.clone())
    }

    /// Waits until the specified listener has established a connection to
    /// its mediator, or until the timeout expires. Also returns early with
    /// `NotConnected` if the service's internal shutdown token is
    /// cancelled while waiting — keeps callers from being parked through
    /// the full timeout window during process shutdown.
    pub async fn wait_connected(
        &self,
        listener_id: &str,
        timeout: Duration,
    ) -> Result<(), DIDCommServiceError> {
        self.wait_connected_with_cancel(listener_id, timeout, &self.shutdown)
            .await
    }

    /// Like [`wait_connected`](Self::wait_connected) but races the wait
    /// against a caller-supplied [`CancellationToken`] in addition to the
    /// timeout. Returns `NotConnected` if the token fires before the
    /// connection is established.
    pub async fn wait_connected_with_cancel(
        &self,
        listener_id: &str,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<(), DIDCommServiceError> {
        let listeners = self.listeners.read().await;
        let handle = listeners
            .get(listener_id)
            .ok_or_else(|| DIDCommServiceError::ListenerNotFound(listener_id.to_string()))?;
        let mut rx = handle.connection_rx.clone();
        drop(listeners);

        tokio::select! {
            res = tokio::time::timeout(timeout, rx.wait_for(|v| v.is_some())) => {
                res.map_err(DIDCommServiceError::Timeout)?
                    .map_err(|_| DIDCommServiceError::NotConnected(listener_id.to_string()))?;
                Ok(())
            }
            _ = cancel.cancelled() => Err(DIDCommServiceError::NotConnected(listener_id.to_string())),
        }
    }

    /// Send a proactive DIDComm message through an existing listener's
    /// mediator connection.
    ///
    /// The message is packed (encrypted) and forwarded through the mediator
    /// to the recipient. Uses the same ATM connection as the listener,
    /// avoiding duplicate websocket sessions.
    ///
    /// # Arguments
    /// * `listener_id` — which listener's connection to use
    /// * `message` — the plaintext DIDComm `Message` to send
    /// * `recipient_did` — the recipient's DID
    pub async fn send_message(
        &self,
        listener_id: &str,
        message: Message,
        recipient_did: &str,
    ) -> Result<(), DIDCommServiceError> {
        let listeners = self.listeners.read().await;
        let handle = listeners
            .get(listener_id)
            .ok_or_else(|| DIDCommServiceError::ListenerNotFound(listener_id.to_string()))?;

        let conn = handle
            .connection_rx
            .borrow()
            .clone()
            .ok_or_else(|| DIDCommServiceError::NotConnected(listener_id.to_string()))?;

        drop(listeners);

        crate::transport::send_message(
            &conn.atm,
            &conn.profile,
            message,
            recipient_did,
            conn.sign_messages,
        )
        .await
    }

    /// Send a **TSP** message over the listener's shared mediator websocket —
    /// the TSP counterpart of [`send_message`](Self::send_message).
    ///
    /// Resolves the listener's connection and packs+sends via `atm.tsp()`,
    /// reusing the one per-DID socket (no second connection). Requires the
    /// `tsp` feature.
    ///
    /// This is a TSP **Direct** send sealed to `recipient_did`. For a recipient
    /// reached through a TSP-routing mediator, use
    /// [`send_tsp_routed`](Self::send_tsp_routed).
    #[cfg(feature = "tsp")]
    pub async fn send_tsp(
        &self,
        listener_id: &str,
        recipient_did: &str,
        payload: &[u8],
    ) -> Result<(), DIDCommServiceError> {
        let conn = {
            let listeners = self.listeners.read().await;
            let handle = listeners
                .get(listener_id)
                .ok_or_else(|| DIDCommServiceError::ListenerNotFound(listener_id.to_string()))?;
            handle
                .connection_rx
                .borrow()
                .clone()
                .ok_or_else(|| DIDCommServiceError::NotConnected(listener_id.to_string()))?
        };

        conn.atm
            .tsp()
            .send(&conn.profile, recipient_did, payload)
            .await?;
        Ok(())
    }

    /// Send a **TSP routed** message through one or more relay hops — metadata-
    /// private delivery via a TSP-routing mediator. `route` is the ordered hop
    /// list ending at the final recipient (e.g. `[recipient_mediator, recipient]`).
    /// Requires the `tsp` feature.
    #[cfg(feature = "tsp")]
    pub async fn send_tsp_routed(
        &self,
        listener_id: &str,
        route: &[String],
        payload: &[u8],
    ) -> Result<(), DIDCommServiceError> {
        let conn = {
            let listeners = self.listeners.read().await;
            let handle = listeners
                .get(listener_id)
                .ok_or_else(|| DIDCommServiceError::ListenerNotFound(listener_id.to_string()))?;
            handle
                .connection_rx
                .borrow()
                .clone()
                .ok_or_else(|| DIDCommServiceError::NotConnected(listener_id.to_string()))?
        };

        conn.atm
            .tsp()
            .send_routed(&conn.profile, route, payload)
            .await?;
        Ok(())
    }

    /// Ensure a TSP relationship exists from `listener_id` to `peer_did`,
    /// forming one if absent (spec Rev 3 §7.2.2).
    ///
    /// An application send ([`send_tsp`](Self::send_tsp)) to a peer this endpoint
    /// holds no relationship with is dropped by the peer's §7.2.2 gate. Call this
    /// first — for an ephemeral node, at every (re)connect — so the peer admits
    /// the traffic that follows. It is **idempotent by state read**: when a
    /// relationship already admits application messages it returns `Ok(())`
    /// without sending, which matters once a durable
    /// [`relationship_store`](crate::ListenerConfig::with_relationship_store)
    /// makes a reconnect start from a non-`None` state — an unconditional
    /// re-invite would otherwise be an invalid `SendInvite` transition.
    ///
    /// The invite is **routed** (§7.2.4): `form_relationship_routed` carries a
    /// `Reply_Path` through the profile's mediator, so the peer's accept routes
    /// back. Kept separate from [`send_tsp`](Self::send_tsp), which stays a pure
    /// application send.
    #[cfg(feature = "tsp")]
    pub async fn tsp_ensure_relationship(
        &self,
        listener_id: &str,
        peer_did: &str,
    ) -> Result<(), DIDCommServiceError> {
        let conn = {
            let listeners = self.listeners.read().await;
            let handle = listeners
                .get(listener_id)
                .ok_or_else(|| DIDCommServiceError::ListenerNotFound(listener_id.to_string()))?;
            handle
                .connection_rx
                .borrow()
                .clone()
                .ok_or_else(|| DIDCommServiceError::NotConnected(listener_id.to_string()))?
        };

        let state = conn
            .atm
            .tsp()
            .relationship_state(&conn.profile, peer_did)
            .await?;
        if state.admits_application_message() {
            return Ok(());
        }
        conn.atm
            .tsp()
            .form_relationship_routed(&conn.profile, peer_did)
            .await?;
        Ok(())
    }

    /// Like [`send_message`](Self::send_message), but retries on
    /// [`NotConnected`](DIDCommServiceError::NotConnected) errors using
    /// exponential backoff.
    ///
    /// Waits for the listener's connection to become available between
    /// retries rather than busy-looping.
    pub async fn send_message_with_retry(
        &self,
        listener_id: &str,
        message: Message,
        recipient_did: &str,
        max_retries: u32,
        initial_backoff: Duration,
    ) -> Result<(), DIDCommServiceError> {
        let mut attempt = 0u32;
        loop {
            match self
                .send_message(listener_id, message.clone(), recipient_did)
                .await
            {
                Ok(()) => return Ok(()),
                Err(DIDCommServiceError::NotConnected(_)) if attempt < max_retries => {
                    attempt += 1;
                    let backoff = initial_backoff
                        .saturating_mul(2u32.saturating_pow(attempt.saturating_sub(1)));
                    // Wait for connection or backoff timeout, whichever comes first
                    let _ = self.wait_connected(listener_id, backoff).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn spawn_listener(&self, config: ListenerConfig) -> Result<(), DIDCommServiceError> {
        let listener_id = config.id.clone();
        let listener_did = config.profile.did.clone();
        let listener_token = self.shutdown.child_token();
        let handler = self.handler.clone();
        let tsp_handler = self.tsp_handler.clone();
        let on_connect = self.on_connect.clone();
        let restart_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let restart_count_clone = restart_count.clone();
        let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failed_clone = failed.clone();
        let join_timeout = config.shutdown_drain_timeout + SHUTDOWN_TASK_JOIN_GRACE;
        let token_clone = listener_token.clone();
        let events_tx = self.events_tx.clone();

        let (connection_tx, connection_rx) = watch::channel(None);

        let task = tokio::spawn(async move {
            let mut listener = listener::Listener::new(
                config,
                handler,
                tsp_handler,
                on_connect,
                token_clone,
                connection_tx,
                events_tx,
            );
            listener
                .run_with_restart(restart_count_clone, failed_clone)
                .await;
        });

        let handle = ListenerHandle {
            id: listener_id.clone(),
            did: listener_did,
            task,
            token: listener_token,
            started_at: Instant::now(),
            restart_count,
            failed,
            connection_rx,
            join_timeout,
        };

        self.listeners.write().await.insert(listener_id, handle);
        Ok(())
    }
}

/// Await all futures concurrently (no `futures` dependency needed).
async fn futures_join_all<F>(futs: impl IntoIterator<Item = F>)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let mut set = tokio::task::JoinSet::new();
    for f in futs {
        set.spawn(f);
    }
    while set.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ListenerConfig, Protocols, RestartPolicy};
    use affinidi_messaging_didcomm::Message;
    use affinidi_tdk_common::profiles::TDKProfile;
    use serde_json::json;

    fn make_service() -> AffinidiMessageService {
        use crate::handler::ignore_handler;
        use crate::router::{Router, handler_fn};

        let handler = Router::new()
            .route("test", handler_fn(ignore_handler))
            .expect("valid route");
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        AffinidiMessageService {
            listeners: Arc::new(RwLock::new(HashMap::new())),
            handler: Arc::new(handler),
            tsp_handler: None,
            on_connect: None,
            shutdown: CancellationToken::new(),
            events_tx,
        }
    }

    fn make_message() -> Message {
        Message::build(
            "test-id".to_string(),
            "https://example.com/test".to_string(),
            json!({}),
        )
        .from("did:example:sender".to_string())
        .to("did:example:recipient".to_string())
        .finalize()
    }

    #[tokio::test]
    async fn send_message_listener_not_found() {
        let service = make_service();
        let msg = make_message();

        let result = service
            .send_message("nonexistent", msg, "did:example:recipient")
            .await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, DIDCommServiceError::ListenerNotFound(ref id) if id == "nonexistent"),
            "expected ListenerNotFound, got: {err}"
        );
    }

    #[tokio::test]
    async fn send_message_not_connected() {
        let service = make_service();
        let msg = make_message();

        // Insert a listener handle with a watch channel that holds None
        // (simulating a listener that hasn't connected yet)
        let (_tx, rx) = watch::channel(None);
        let handle = ListenerHandle {
            id: "test-listener".to_string(),
            did: "did:example:test".to_string(),
            task: tokio::spawn(async {}),
            token: CancellationToken::new(),
            started_at: Instant::now(),
            restart_count: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            failed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            connection_rx: rx,
            join_timeout: Duration::from_secs(1),
        };
        service
            .listeners
            .write()
            .await
            .insert("test-listener".to_string(), handle);

        let result = service
            .send_message("test-listener", msg, "did:example:recipient")
            .await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, DIDCommServiceError::NotConnected(ref id) if id == "test-listener"),
            "expected NotConnected, got: {err}"
        );
    }

    #[tokio::test]
    async fn add_listener_rejects_duplicate_did() {
        let service = make_service();

        // Pre-insert a listener handle with did:example:alice
        let (_tx, rx) = watch::channel(None);
        let handle = ListenerHandle {
            id: "listener-1".to_string(),
            did: "did:example:alice".to_string(),
            task: tokio::spawn(async {}),
            token: CancellationToken::new(),
            started_at: Instant::now(),
            restart_count: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            failed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            connection_rx: rx,
            join_timeout: Duration::from_secs(1),
        };
        service
            .listeners
            .write()
            .await
            .insert("listener-1".to_string(), handle);

        // Try to add a new listener with a different ID but the same DID
        let config = ListenerConfig {
            id: "listener-2".to_string(),
            profile: TDKProfile::new("alice-duplicate", "did:example:alice", None, vec![]),
            acl_mode: None,
            restart_policy: RestartPolicy::Never,
            message_wait_duration_secs: 5,
            auto_delete: true,
            tdk_config: None,
            protocols: Protocols::default(),
            ..Default::default()
        };

        let result = service.add_listener(config).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(
                err,
                DIDCommServiceError::DuplicateDid {
                    ref did,
                    ref existing_listener,
                } if did == "did:example:alice" && existing_listener == "listener-1"
            ),
            "expected DuplicateDid, got: {err}"
        );
    }

    /// Regression for the 30s shutdown hang: `wait_connected` must observe
    /// the service's internal shutdown token and return promptly when
    /// `shutdown()` is called, rather than parking the caller for the full
    /// timeout window.
    #[tokio::test]
    async fn wait_connected_aborts_when_service_shutdown() {
        let service = make_service();

        // Listener handle whose connection_rx never publishes Some — i.e. a
        // listener whose mediator is unreachable.
        let (_tx, rx) = watch::channel::<Option<ConnectionHandle>>(None);
        let listener_token = service.shutdown.child_token();
        let task = tokio::spawn({
            let token = listener_token.clone();
            async move { token.cancelled().await }
        });
        let handle = ListenerHandle {
            id: "stuck".to_string(),
            did: "did:example:stuck".to_string(),
            task,
            token: listener_token,
            started_at: Instant::now(),
            restart_count: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            failed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            connection_rx: rx,
            join_timeout: Duration::from_secs(1),
        };
        service
            .listeners
            .write()
            .await
            .insert("stuck".to_string(), handle);

        let svc = service.clone();
        let waiter =
            tokio::spawn(async move { svc.wait_connected("stuck", Duration::from_secs(60)).await });

        // Simulate Ctrl-C arriving 100ms after wait_connected starts.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let shutdown_started = tokio::time::Instant::now();
        service.shutdown().await;
        let shutdown_elapsed = shutdown_started.elapsed();

        let waiter_result = waiter.await.expect("waiter task panicked");
        assert!(
            matches!(waiter_result, Err(DIDCommServiceError::NotConnected(ref id)) if id == "stuck"),
            "wait_connected should return NotConnected on shutdown, got: {waiter_result:?}"
        );
        assert!(
            shutdown_elapsed < Duration::from_secs(1),
            "shutdown() should return promptly, took: {shutdown_elapsed:?}"
        );
    }

    /// #1034: the reported state follows the connection and the restart
    /// loop's exit reason.
    #[tokio::test]
    async fn listener_state_is_derived_from_connection_and_exit_reason() {
        let finished = tokio::spawn(async {});
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while !finished.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let make = |task: JoinHandle<()>, failed: bool| {
            let (_tx, rx) = watch::channel::<Option<ConnectionHandle>>(None);
            ListenerHandle {
                id: "l".into(),
                did: "did:example:l".into(),
                task,
                token: CancellationToken::new(),
                started_at: Instant::now(),
                restart_count: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                failed: Arc::new(std::sync::atomic::AtomicBool::new(failed)),
                connection_rx: rx,
                join_timeout: Duration::from_secs(1),
            }
        };

        assert_eq!(make(finished, true).state(), ListenerState::Failed);

        let stopped = tokio::spawn(async {});
        while !stopped.is_finished() {
            tokio::task::yield_now().await;
        }
        assert_eq!(make(stopped, false).state(), ListenerState::Stopped);

        let token = CancellationToken::new();
        let running = tokio::spawn({
            let token = token.clone();
            async move { token.cancelled().await }
        });
        let h = make(running, false);
        assert_eq!(
            h.state(),
            ListenerState::Connecting,
            "alive but not connected"
        );
        token.cancel();
        h.join().await;
    }

    /// #1030: `remove_listener`/`shutdown` do not wait forever on a listener
    /// task that ignores its token; it is aborted after its join timeout.
    #[tokio::test]
    async fn a_stuck_listener_task_is_aborted_on_join() {
        let (_tx, rx) = watch::channel::<Option<ConnectionHandle>>(None);
        let h = ListenerHandle {
            id: "stuck".into(),
            did: "did:example:stuck".into(),
            task: tokio::spawn(std::future::pending::<()>()),
            token: CancellationToken::new(),
            started_at: Instant::now(),
            restart_count: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            failed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            connection_rx: rx,
            join_timeout: Duration::from_millis(50),
        };
        tokio::time::timeout(Duration::from_secs(2), h.join())
            .await
            .expect("join is bounded");
    }

    /// The builder hands its hook and TSP handler to the service, which
    /// passes them to every listener it spawns, `add_listener` included.
    #[tokio::test]
    async fn the_builder_carries_the_hook_and_tsp_handler() {
        use crate::handler::IgnoreTspHandler;
        use crate::handler::ignore_handler;
        use crate::router::{Router, handler_fn};

        let router = Router::new()
            .route("test", handler_fn(ignore_handler))
            .expect("valid route");
        let service =
            AffinidiMessageService::builder(DIDCommServiceConfig { listeners: vec![] }, router)
                .tsp_handler(IgnoreTspHandler)
                .on_connect(connect_hook_fn(|_ctx: ConnectContext| async { Ok(()) }))
                .on_connect_timeout(Duration::from_secs(5))
                .start(CancellationToken::new())
                .await
                .expect("started");
        assert_eq!(
            service.on_connect.as_ref().map(|c| c.timeout),
            Some(Duration::from_secs(5))
        );
        assert!(service.tsp_handler.is_some());

        let plain = AffinidiMessageService::start(
            DIDCommServiceConfig { listeners: vec![] },
            Router::new(),
            CancellationToken::new(),
        )
        .await
        .expect("started");
        assert!(plain.on_connect.is_none());
    }

    #[tokio::test]
    async fn add_listener_validates_the_config() {
        let service = make_service();
        let config = ListenerConfig {
            id: "zero".into(),
            max_concurrent_handlers: 0,
            ..Default::default()
        };
        assert!(matches!(
            service.add_listener(config).await,
            Err(DIDCommServiceError::Config(
                crate::ConfigError::ZeroHandlerConcurrency { .. }
            ))
        ));
    }

    #[tokio::test]
    async fn connection_handle_lifecycle() {
        // Verify the watch channel correctly transitions between
        // None (disconnected) and Some (connected)
        let (tx, rx) = watch::channel::<Option<ConnectionHandle>>(None);

        // Initially not connected
        assert!(rx.borrow().is_none());

        // Simulate connect by sending a None → stays None
        let _ = tx.send(None);
        assert!(rx.borrow().is_none());

        // We can't construct a real ConnectionHandle without ATM,
        // but we can verify the channel mechanics by dropping the sender
        drop(tx);
        // Receiver still holds the last value
        assert!(rx.borrow().is_none());
    }
}
