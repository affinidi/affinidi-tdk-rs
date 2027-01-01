use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_core::ConnState;
use affinidi_messaging_sdk::config::ATMConfigBuilder;
#[cfg(feature = "tsp")]
use affinidi_messaging_sdk::protocols::message_pickup::InboundFrame;
use affinidi_messaging_sdk::{ATM, profiles::ATMProfile};
use affinidi_secrets_resolver::SecretsResolver;
use affinidi_tdk_common::TDKSharedState;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::ListenerConfig;
use crate::error::{DIDCommServiceError, StartupError};
use crate::handler::{DIDCommHandler, HandlerContext, TspHandler};
use crate::response::DIDCommResponse;
use crate::service::ListenerEvent;
use crate::service::inflight::Claim;
use crate::service::inflight::InFlight;
use crate::service::mediator::OfflineSync;
use crate::service::poison::{Disposition, HandlerGuard, report_dead_letter};
#[cfg(feature = "tsp")]
use crate::service::tsp_inbound::{Admitted, HandlerTurns, TspInbound};
#[cfg(feature = "tsp")]
use crate::service::unpack_queue::UnpackQueue;
use crate::transport;
use crate::utils::{get_parent_thread_id, get_thread_id};

/// Convert SDK compat UnpackMetadata to didcomm crate UnpackMetadata
pub(crate) fn convert_meta(
    sdk_meta: affinidi_messaging_sdk::messages::compat::UnpackMetadata,
) -> affinidi_messaging_didcomm::UnpackMetadata {
    affinidi_messaging_didcomm::UnpackMetadata {
        encrypted: sdk_meta.encrypted,
        authenticated: sdk_meta.authenticated,
        non_repudiation: sdk_meta.non_repudiation,
        anonymous_sender: sdk_meta.anonymous_sender,
        re_wrapped_in_forward: sdk_meta.re_wrapped_in_forward,
        encrypted_from_kid: sdk_meta.encrypted_from_kid,
        encrypted_to_kids: sdk_meta.encrypted_to_kids,
        sign_from: sdk_meta.sign_from,
    }
}

const ATM_OPERATION_TIMEOUT_SECS: u64 = 10;

/// Shared handle providing access to a listener's ATM connection and profile.
///
/// Published via a `watch` channel after the listener connects, allowing
/// outbound messaging through the same mediator websocket.
#[derive(Clone)]
pub(crate) struct ConnectionHandle {
    pub atm: ATM,
    pub profile: Arc<ATMProfile>,
}

pub(crate) struct Listener {
    pub config: ListenerConfig,
    pub handler: Arc<dyn DIDCommHandler>,
    /// Optional TSP handler. When set and `config.protocols.tsp` is on, inbound
    /// TSP frames off the shared socket are routed here. `None` → TSP frames are
    /// dropped with a warning.
    ///
    /// Only read by `tsp_inbound`, which is `#[cfg(feature = "tsp")]`.
    /// In a default (non-`tsp`) build the field is still set by `new()` but
    /// never read, so silence the dead-code lint there — otherwise the
    /// default-feature publish-verify build fails under `-D warnings`.
    #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
    pub tsp_handler: Option<Arc<dyn TspHandler>>,
    pub shutdown: CancellationToken,
    atm: Option<ATM>,
    profile: Option<Arc<ATMProfile>>,
    /// Watch channel sender — updated after each successful connect().
    pub(crate) connection_tx: watch::Sender<Option<ConnectionHandle>>,
    /// Broadcast sender for lifecycle events.
    pub(crate) events_tx: broadcast::Sender<ListenerEvent>,
    /// Bounds the TSP frames being unpacked and keeps each peer's in arrival
    /// order; shared with the offline drain.
    #[cfg(feature = "tsp")]
    unpack_queue: Arc<UnpackQueue>,
    /// Queue ids being handled, shared by the live stream and the offline
    /// drain so a message is dispatched by one of them only (R1.7).
    in_flight: Arc<InFlight>,
    /// Bounds concurrent handler invocations (`max_concurrent_handlers`).
    handler_permits: Arc<Semaphore>,
    /// Runs handlers under `handler_timeout` and dead-letters a message whose
    /// handler keeps failing (`max_handler_failures`); shared with the offline
    /// drain.
    guard: Arc<HandlerGuard>,
}

impl Listener {
    pub fn new(
        config: ListenerConfig,
        handler: Arc<dyn DIDCommHandler>,
        tsp_handler: Option<Arc<dyn TspHandler>>,
        shutdown: CancellationToken,
        connection_tx: watch::Sender<Option<ConnectionHandle>>,
        events_tx: broadcast::Sender<ListenerEvent>,
    ) -> Self {
        let handler_permits = Arc::new(Semaphore::new(config.max_concurrent_handlers.max(1)));
        let guard = Arc::new(HandlerGuard::new(
            config.handler_timeout,
            config.max_handler_failures,
        ));
        Self {
            config,
            handler,
            tsp_handler,
            shutdown,
            atm: None,
            profile: None,
            connection_tx,
            events_tx,
            #[cfg(feature = "tsp")]
            unpack_queue: Arc::new(UnpackQueue::default()),
            in_flight: Arc::new(InFlight::default()),
            handler_permits,
            guard,
        }
    }

    pub(crate) fn atm(&self) -> Result<&ATM, DIDCommServiceError> {
        self.atm
            .as_ref()
            .ok_or_else(|| DIDCommServiceError::Internal("Listener not connected".into()))
    }

    pub(crate) fn profile(&self) -> Result<&Arc<ATMProfile>, DIDCommServiceError> {
        self.profile
            .as_ref()
            .ok_or_else(|| DIDCommServiceError::Internal("Listener not connected".into()))
    }

    pub async fn connect(&mut self) -> Result<(), DIDCommServiceError> {
        // Clean up any existing connection before reconnecting to prevent
        // orphaned websocket tasks that independently retry and cause
        // duplicate-channel floods when the mediator comes back online.
        // The post-success-then-disconnect case is handled by stop_websocket
        // on `self.profile`. The partial-init case (profile_add failed before
        // returning a handle) is handled below by stop_websocket on the
        // locally-built `atm_profile`, since `from_tdk_profile` returns an
        // Arc and `profile_add(&atm_profile, true)` shares the same Mediator
        // (and therefore the same `ws_channel_tx` slot).
        if let Some(ref profile) = self.profile {
            let _ = profile.stop_websocket().await;
        }
        self.profile = None;
        self.atm = None;
        // Clear the connection handle so outbound callers get NotConnected
        let _ = self.connection_tx.send(None);

        // Clone rather than `take()` the caller-seeded config: `connect()` runs
        // on every restart-loop iteration (see `restart::run_with_restart`), and
        // `Option::take` left the field `None` after the first attempt, so every
        // subsequent retry fell back to a cold `TDKConfig::headless()` — losing
        // the caller's pre-seeded DID resolver and its warm cache (F4). Both
        // `TDKConfig` and its `DIDCacheClient` are Arc-cheap clones that share the
        // same underlying resolver state, so cloning keeps the warm resolver
        // across every reconnect.
        let tdk_config = match self.config.tdk_config.clone() {
            Some(cfg) => cfg,
            None => affinidi_tdk_common::config::TDKConfig::headless()?,
        };
        let shared_state = Arc::new(TDKSharedState::new(tdk_config).await?);

        shared_state
            .secrets_resolver()
            .insert_vec(self.config.profile.secrets())
            .await;

        // Relationship gating is left at its default (on). A service built on
        // this framework is an endpoint in the sense of spec Rev 3 §7.2.2, and
        // the framework now records inbound control messages — see
        // `dispatch_tsp_frame` — so it can hold the relationships the gate
        // checks for.
        //
        // A `relationship_store` on the listener config makes those relationships
        // durable across a restart; without one the ATM's ephemeral default is
        // used, and a bounce drops every peer's traffic until each re-handshakes.
        let atm_builder = ATMConfigBuilder::default();
        #[cfg(feature = "tsp")]
        let atm_builder = match self.config.relationship_store.clone() {
            Some(store) => atm_builder.with_relationship_store(store),
            None => atm_builder,
        };
        let atm_config = atm_builder.build().map_err(StartupError::Config)?;

        let atm = ATM::new(atm_config, shared_state)
            .await
            .map_err(StartupError::Init)?;

        let atm_profile = ATMProfile::from_tdk_profile(&atm, &self.config.profile).await?;

        let profile_arc = match tokio::time::timeout(
            Duration::from_secs(ATM_OPERATION_TIMEOUT_SECS),
            atm.profile_add(&atm_profile, true),
        )
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                // Belt-and-braces against older SDK versions / future
                // regressions: ensure a half-started websocket transport is
                // torn down. With the SDK fix in profile_enable_websocket
                // this is a no-op, but it prevents the duplicate-channel
                // storm described in the bug report if that fix is missing.
                let _ = atm_profile.stop_websocket().await;
                return Err(e.into());
            }
            Err(e) => {
                warn!(profile = %self.config.profile.alias, error = %e, "Timeout adding profile");
                let _ = atm_profile.stop_websocket().await;
                return Err(DIDCommServiceError::Timeout(e));
            }
        };

        let conn_handle = ConnectionHandle {
            atm: atm.clone(),
            profile: profile_arc.clone(),
        };

        self.atm = Some(atm);
        self.profile = Some(profile_arc);

        // Publish the connection handle so outbound messaging can use it
        let _ = self.connection_tx.send(Some(conn_handle));

        let _ = self.events_tx.send(ListenerEvent::Connected {
            listener_id: self.config.id.clone(),
        });

        Ok(())
    }

    pub async fn listen(&self) -> Result<(), DIDCommServiceError> {
        if let Some(ref acl_mode) = self.config.acl_mode {
            self.set_acl_mode(acl_mode).await?;
        }

        let atm = self.atm()?;
        let profile = self.profile()?;
        let handle = ConnectionHandle {
            atm: atm.clone(),
            profile: profile.clone(),
        };

        // R6.2: follow the transport's own connection state for as long as this
        // connection lives. The SDK reconnects the websocket privately; without
        // this, `Connected` and the published handle were boot-time latches and
        // a dropped socket went unreported. `connect()` published the handle,
        // so start from "connected" and apply whatever the transport says now.
        let mut conn_rx = profile.connection_state().await;
        let mut connected = true;
        if let Some(rx) = conn_rx.as_mut() {
            let state = *rx.borrow_and_update();
            apply_conn_state(
                state,
                &mut connected,
                &handle,
                &self.connection_tx,
                &self.events_tx,
                &self.config.id,
            );
        }

        // Stops the offline drain when this connection ends, whether by
        // shutdown or because the transport went away.
        let listen_token = self.shutdown.child_token();
        let mut tasks = JoinSet::new();

        let sync = OfflineSync {
            listener_id: self.config.id.clone(),
            atm: atm.clone(),
            profile: profile.clone(),
            handler: self.handler.clone(),
            #[cfg(feature = "tsp")]
            tsp: self.tsp_drain(atm, profile),
            in_flight: self.in_flight.clone(),
            permits: self.handler_permits.clone(),
            auto_delete: self.config.auto_delete,
            protocols: self.config.protocols,
            guard: self.guard.clone(),
        };
        let sync_token = listen_token.clone();
        tasks.spawn(async move { sync.run(&sync_token).await });

        let result = loop {
            // Reap completed tasks and log panics
            while let Some(result) = tasks.try_join_next() {
                if let Err(e) = result
                    && e.is_panic()
                {
                    error!(profile = %profile.inner.alias, error = %e, "Handler task panicked");
                }
            }

            tokio::select! {
                _ = self.shutdown.cancelled() => {
                    info!(profile = %profile.inner.alias, "Listener received shutdown signal");
                    break Ok(());
                }
                change = next_conn_change(&mut conn_rx) => match change {
                    Some(state) => apply_conn_state(
                        state,
                        &mut connected,
                        &handle,
                        &self.connection_tx,
                        &self.events_tx,
                        &self.config.id,
                    ),
                    None => {
                        // The transport task is gone and will not reconnect by
                        // itself: end this connection so the restart policy
                        // builds a new one.
                        let _ = self.connection_tx.send(None);
                        break Err(DIDCommServiceError::Internal(
                            "the mediator websocket transport stopped".into(),
                        ));
                    }
                },
                // While the socket is down there is nothing to pull; wait for
                // the reconnect instead of spinning on receive errors.
                result = self.process_next_message(&mut tasks), if connected => {
                    if let Err(e) = result {
                        warn!(profile = %profile.inner.alias, error = %e, "Error processing message");
                    }
                }
            }
        };

        listen_token.cancel();
        self.drain_tasks(&mut tasks).await;
        result
    }

    /// Wait for in-flight handlers (and the offline drain) to finish, for at
    /// most `shutdown_drain_timeout`, then abort what is left. An aborted
    /// handler's message was not acked, so the mediator redelivers it.
    async fn drain_tasks(&self, tasks: &mut JoinSet<()>) {
        let alias = &self.config.profile.alias;
        let timeout = self.config.shutdown_drain_timeout;
        info!(profile = %alias, count = tasks.len(), "Waiting for in-flight tasks to complete");
        let drained = tokio::time::timeout(timeout, async {
            while let Some(result) = tasks.join_next().await {
                if let Err(e) = result
                    && e.is_panic()
                {
                    error!(profile = %alias, error = %e, "Handler task panicked during shutdown");
                }
            }
        })
        .await;
        if drained.is_err() {
            warn!(
                profile = %alias,
                remaining = tasks.len(),
                timeout_secs = timeout.as_secs(),
                "Handlers still running after the drain timeout; aborting them (their messages \
                 were not acked and will be redelivered)"
            );
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    async fn process_next_message(
        &self,
        tasks: &mut JoinSet<()>,
    ) -> Result<(), DIDCommServiceError> {
        // When TSP is enabled, pull frames of *either* protocol off the one
        // socket and route by transport (a node speaks both over a single
        // per-DID websocket — opening a second would be evicted as a duplicate).
        #[cfg(feature = "tsp")]
        if self.config.protocols.tsp() {
            return self.process_next_frame(tasks).await;
        }

        let wait_duration = Duration::from_secs(self.config.message_wait_duration_secs);
        let atm = self.atm()?;
        let profile = self.profile()?;

        // Bound concurrent handlers: with every permit taken, stop pulling
        // until one is free. The mediator keeps the rest queued.
        let permit = self.acquire_permit().await?;

        // R1.6/R1.7: pull the message WITHOUT acking it to the mediator
        // (`auto_delete = false`). The mediator keeps its copy until we ack —
        // and we ack only after the handler has processed the message, in
        // `dispatch_message`. Acking on receipt (the old default) meant a
        // teardown between receipt and the spawned handler task losing the
        // message forever.
        let next = atm
            .message_pickup()
            .live_stream_next(profile, Some(wait_duration), false)
            .await
            .map_err(DIDCommServiceError::ATM)?;

        if let Some((message, meta)) = next {
            // One owner per message (R1.7): the offline drain may already be
            // handling this one, since it is still queued at the mediator.
            let Some(claim) = self.in_flight.claim(&meta.sha256_hash) else {
                debug!(profile = %profile.inner.alias, "Message already being handled; skipped");
                return Ok(());
            };
            // Acked after handoff, by `spawn_then_ack`, honouring the
            // operator's `auto_delete = false` opt-out.
            let meta = convert_meta(*meta);
            let listener_id = self.config.id.clone();
            let handler = self.handler.clone();
            let conn = self.ack_conn(atm, profile);
            let (atm, profile) = (atm.clone(), profile.clone());
            Self::spawn_then_ack(tasks, permit, claim, conn, async move {
                Self::dispatch_message(&listener_id, &atm, &profile, &handler, message, meta, None)
                    .await;
                true
            });
        }

        Ok(())
    }

    /// Multiplexed receive: pull the next inbound frame (DIDComm *or* TSP) off
    /// the shared websocket and dispatch by transport.
    ///
    /// Like the DIDComm-only path, the frame is pulled WITHOUT acking it
    /// (`auto_delete = false`) and acked only after its handler has returned
    /// (R1.6), so a teardown between receipt and handling leaves it queued at
    /// the mediator for redelivery instead of losing it (#1150).
    #[cfg(feature = "tsp")]
    async fn process_next_frame(&self, tasks: &mut JoinSet<()>) -> Result<(), DIDCommServiceError> {
        let wait_duration = Duration::from_secs(self.config.message_wait_duration_secs);
        let atm = self.atm()?;
        let profile = self.profile()?;
        // With every handler busy, stop pulling until one is done; the mediator
        // keeps the rest queued. The permit is not held while waiting for a
        // frame: a TSP frame that has been unpacked may need it.
        drop(self.acquire_permit().await?);

        let next = atm
            .message_pickup()
            .live_stream_next_frame(profile, Some(wait_duration), false)
            .await
            .map_err(DIDCommServiceError::ATM)?;

        if let Some(frame) = next {
            self.route_frame(frame, tasks).await?;
        }
        Ok(())
    }

    /// Claim and dispatch one frame taken off the live stream.
    ///
    /// Every frame — TSP included — is claimed in the in-flight record shared
    /// with the offline drain, keyed by the mediator's id for it
    /// ([`InboundFrame::ack_id`], which equals the delivery attachment id the
    /// drain keys by), so a queued message is dispatched by one path only
    /// (R1.7). A frame no handler here will ever take is acked at once, as the
    /// offline drain does; a handled frame is acked after its handler, and only
    /// with `auto_delete`.
    ///
    /// A DIDComm frame comes unpacked and takes its handler permit here. A TSP
    /// frame is still to be unpacked, which waits for its sender's DID host, so
    /// it takes one only once that is done (see [`TspInbound`]).
    #[cfg(feature = "tsp")]
    async fn route_frame(
        &self,
        frame: InboundFrame,
        tasks: &mut JoinSet<()>,
    ) -> Result<(), DIDCommServiceError> {
        let atm = self.atm()?;
        let profile = self.profile()?;
        let ack_on = self.ack_conn(atm, profile);

        let Some(claim) = self.in_flight.claim(&frame.ack_id()) else {
            debug!(profile = %profile.inner.alias, "Message already being handled; skipped");
            return Ok(());
        };

        match frame {
            InboundFrame::DidComm(..) if !self.config.protocols.didcomm() => {
                debug!(
                    profile = %profile.inner.alias,
                    "DIDComm frame on a listener with DIDComm disabled; dropped (acked)"
                );
                Self::drop_frame(atm, profile, claim).await;
            }
            InboundFrame::DidComm(message, meta) => {
                let permit = self.acquire_permit().await?;
                let meta = convert_meta(*meta);
                let listener_id = self.config.id.clone();
                let atm = atm.clone();
                let profile = profile.clone();
                let handler = self.handler.clone();
                Self::spawn_then_ack(tasks, permit, claim, ack_on.clone(), async move {
                    Self::dispatch_message(
                        &listener_id,
                        &atm,
                        &profile,
                        &handler,
                        *message,
                        meta,
                        None,
                    )
                    .await;
                    true
                });
            }
            InboundFrame::Tsp(packed) => {
                let Some(tsp) = self.tsp_inbound(atm, profile) else {
                    warn!(
                        profile = %profile.inner.alias,
                        "received TSP frame but no TspHandler configured — dropping (acked)"
                    );
                    Self::drop_frame(atm, profile, claim).await;
                    return Ok(());
                };
                match tsp.admit(claim, *packed) {
                    Admitted::Work(work) => {
                        tasks.spawn(async move {
                            work.await;
                        });
                    }
                    Admitted::Undecodable(claim) => Self::drop_frame(atm, profile, claim).await,
                    Admitted::Left => {}
                }
            }
            // `InboundFrame` is `#[non_exhaustive]`; tolerate a future frame
            // kind this build doesn't yet route.
            _ => {
                warn!(
                    profile = %profile.inner.alias,
                    "received unrecognised inbound frame kind — dropping (acked)"
                );
                Self::drop_frame(atm, profile, claim).await;
            }
        }

        Ok(())
    }

    /// The path for TSP frames on this connection; `None` without a handler.
    #[cfg(feature = "tsp")]
    fn tsp_inbound(&self, atm: &ATM, profile: &Arc<ATMProfile>) -> Option<TspInbound> {
        Some(TspInbound {
            listener_id: self.config.id.clone(),
            handler: self.tsp_handler.clone()?,
            conn: self.ack_conn(atm, profile),
            queue: self.unpack_queue.clone(),
            permits: self.handler_permits.clone(),
            in_turn: None,
        })
    }

    /// The path for the offline drain, which handles one sender's frames one at
    /// a time.
    #[cfg(feature = "tsp")]
    fn tsp_drain(&self, atm: &ATM, profile: &Arc<ATMProfile>) -> Option<TspInbound> {
        let mut inbound = self.tsp_inbound(atm, profile)?;
        inbound.in_turn = Some(HandlerTurns::default());
        Some(inbound)
    }

    /// TSP frames that have a place to be unpacked in.
    #[cfg(all(test, feature = "tsp"))]
    fn unpacking(&self) -> usize {
        self.unpack_queue.frames()
    }

    /// What `spawn_then_ack` needs to settle a frame on this connection.
    fn ack_conn(&self, atm: &ATM, profile: &Arc<ATMProfile>) -> AckConn {
        AckConn {
            atm: atm.clone(),
            profile: profile.clone(),
            auto_delete: self.config.auto_delete,
            guard: self.guard.clone(),
        }
    }

    /// Run `work` — one frame's handler — on its own task holding `permit`,
    /// under the handler timeout with its panic caught, then settle the
    /// claimed message (R1.6):
    ///
    /// - handled (`work` returned `true`): acked, when `auto_delete` is on;
    /// - a failure that may clear (`work` returned `false`): left queued for a
    ///   later sync;
    /// - the handler panicked or timed out: left queued, until it has done so
    ///   `max_handler_failures` times; then dead-lettered — acked (whatever
    ///   `auto_delete` says: nothing will ever take it) and reported.
    ///
    /// The claim is released either way, recording the ack so a copy the
    /// offline drain fetched before it landed is skipped. A task aborted before
    /// then (teardown past the drain timeout) drops its claim unacked, and
    /// aborts the handler: the message is still queued at the mediator and is
    /// redelivered.
    fn spawn_then_ack<F>(
        tasks: &mut JoinSet<()>,
        permit: OwnedSemaphorePermit,
        claim: Claim,
        conn: AckConn,
        work: F,
    ) where
        F: std::future::Future<Output = bool> + Send + 'static,
    {
        tasks.spawn(async move {
            let _permit = permit;
            let disposition = conn.guard.run(claim.id(), work).await;
            Self::settle(&conn, claim, disposition).await;
        });
    }

    /// Ack, dead-letter or leave a frame as its handler's outcome asks, and
    /// release its claim. Returns whether it was acked.
    pub(crate) async fn settle(conn: &AckConn, claim: Claim, disposition: Disposition) -> bool {
        let acked = match disposition {
            Disposition::Ack if conn.auto_delete => {
                Self::ack(&conn.atm, &conn.profile, claim.id()).await
            }
            Disposition::Ack | Disposition::Leave => false,
            Disposition::DeadLetter { attempts, why } => {
                report_dead_letter(
                    &conn.atm,
                    &conn.profile.inner.alias,
                    claim.id(),
                    attempts,
                    why,
                );
                Self::ack(&conn.atm, &conn.profile, claim.id()).await
            }
        };
        claim.finish(acked);
        acked
    }

    /// Ack a frame no handler here will take, so the mediator stops
    /// redelivering it, and release its claim.
    #[cfg(feature = "tsp")]
    async fn drop_frame(atm: &ATM, profile: &Arc<ATMProfile>, claim: Claim) {
        let acked = Self::ack(atm, profile, claim.id()).await;
        claim.finish(acked);
    }

    /// Ack (delete) `id` at the mediator. Returns whether the delete was
    /// queued; a failure is logged and the message is redelivered.
    async fn ack(atm: &ATM, profile: &Arc<ATMProfile>, id: &str) -> bool {
        match atm.delete_message_background(profile, id).await {
            Ok(()) => true,
            Err(e) => {
                warn!(profile = %profile.inner.alias, error = %e, "Failed to ack (delete) message");
                false
            }
        }
    }

    /// Seal a [`TspHandler`] reply to the authenticated sender and route it back
    /// over the same shared mediator websocket — the TSP analogue of
    /// [`send_response`](Self::send_response).
    ///
    /// Routing rule: when the listener's profile has a mediator (the common
    /// case — the sender is reachable through the same mediator we're connected
    /// to), route metadata-privately as `[mediator_did, sender_vid]` via
    /// `send_routed`. If the profile has no mediator configured, fall back to a
    /// TSP Direct `send`. Cross-mediator senders (a sender reachable only via a
    /// *different* mediator) are not resolved here — a handler that needs that
    /// can return `Ok(None)` and drive [`AffinidiMessageService::send_tsp_routed`]
    /// itself with an explicit route.
    #[cfg(feature = "tsp")]
    pub(crate) async fn send_tsp_reply(
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        sender_vid: &str,
        response: &crate::handler::TspResponse,
    ) -> Result<(), DIDCommServiceError> {
        match profile.dids() {
            Ok((_, mediator_did)) => {
                let route = [mediator_did.to_string(), sender_vid.to_string()];
                atm.tsp()
                    .send_routed(profile, &route, &response.payload)
                    .await?;
            }
            Err(_) => {
                atm.tsp()
                    .send(profile, sender_vid, &response.payload)
                    .await?;
            }
        }
        Ok(())
    }

    async fn acquire_permit(&self) -> Result<OwnedSemaphorePermit, DIDCommServiceError> {
        self.handler_permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| DIDCommServiceError::Internal("handler semaphore closed".into()))
    }

    /// Hand `message` to the handler, send its reply, then ack `ack_id` if
    /// given. Returns whether the ack was made.
    pub(crate) async fn dispatch_message(
        listener_id: &str,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        handler: &Arc<dyn DIDCommHandler>,
        message: affinidi_messaging_didcomm::Message,
        meta: affinidi_messaging_didcomm::UnpackMetadata,
        // Mediator queue-id to ack (delete) AFTER handoff. `None` when the
        // caller acks elsewhere (the TSP-multiplexed path) or `auto_delete` is
        // off.
        ack_id: Option<String>,
    ) -> bool {
        let sender_did = crate::handler::authenticated_sender_did(&meta);
        let thread_id = get_thread_id(&message);
        let parent_thread_id = get_parent_thread_id(&message, false);

        let ctx = HandlerContext {
            listener_id: listener_id.to_string(),
            atm: atm.clone(),
            profile: profile.clone(),
            sender_did,
            message_id: message.id.clone(),
            thread_id,
            parent_thread_id,
        };

        let profile_alias = ctx.profile.inner.alias.clone();
        let inbound_type = message.typ.clone();
        match handler.handle(ctx.clone(), message, meta).await {
            Ok(Some(response)) if !reply_allowed(&inbound_type, &response) => {
                debug!(
                    profile = %profile_alias,
                    message_type = %inbound_type,
                    "Problem report not answered with a problem report"
                );
            }
            Ok(Some(response)) => {
                if let Err(e) = Self::send_response(&ctx, response).await {
                    warn!(profile = %profile_alias, error = %e, "Failed to send response");
                }
            }
            Ok(None) => {}
            Err(e) => {
                warn!(profile = %profile_alias, error = %e, "Unhandled handler error");
            }
        }

        // R1.6: ack (delete from the mediator) only NOW — after the handler has
        // had the message. If the process is torn down before this line the
        // message stays queued at the mediator and is redelivered on the next
        // pickup, rather than being lost. A failed ack is non-fatal: the message
        // is redelivered and de-duplicated by the receiver instead.
        match ack_id {
            Some(sha256_hash) => Self::ack(atm, profile, &sha256_hash).await,
            None => false,
        }
    }

    pub(crate) async fn send_response(
        ctx: &HandlerContext,
        response: DIDCommResponse,
    ) -> Result<(), DIDCommServiceError> {
        let message = response.into_message(ctx)?;
        transport::send_response(ctx, message).await
    }
}

/// The connection a handled frame is settled on, and how.
#[derive(Clone)]
pub(crate) struct AckConn {
    pub(crate) atm: ATM,
    pub(crate) profile: Arc<ATMProfile>,
    pub(crate) auto_delete: bool,
    pub(crate) guard: Arc<HandlerGuard>,
}

/// The next connection-state transition, or `None` once the transport has gone
/// (its sender dropped). Never resolves when there is no websocket transport.
pub(crate) async fn next_conn_change(
    rx: &mut Option<watch::Receiver<ConnState>>,
) -> Option<ConnState> {
    match rx {
        None => std::future::pending().await,
        Some(rx) => match rx.changed().await {
            Ok(()) => Some(*rx.borrow_and_update()),
            Err(_) => None,
        },
    }
}

/// Mirror a transport connection-state transition onto the listener's
/// connection handle and event stream (R6.2): on a drop, withdraw the handle
/// (so `send_message` returns `NotConnected` and `wait_connected` waits) and
/// emit `Disconnected`; on a reconnect, republish it and emit `Connected`.
/// Repeats of the current state are ignored.
pub(crate) fn apply_conn_state(
    state: ConnState,
    connected: &mut bool,
    handle: &ConnectionHandle,
    connection_tx: &watch::Sender<Option<ConnectionHandle>>,
    events_tx: &broadcast::Sender<ListenerEvent>,
    listener_id: &str,
) {
    let up = matches!(state, ConnState::Connected);
    if up == *connected {
        return;
    }
    *connected = up;
    if up {
        info!(listener = %listener_id, "Mediator websocket reconnected");
        let _ = connection_tx.send(Some(handle.clone()));
        let _ = events_tx.send(ListenerEvent::Connected {
            listener_id: listener_id.to_string(),
        });
    } else {
        warn!(listener = %listener_id, state = ?state, "Mediator websocket dropped; reconnecting");
        let _ = connection_tx.send(None);
        let _ = events_tx.send(ListenerEvent::Disconnected {
            listener_id: listener_id.to_string(),
            error: Some("mediator websocket dropped; reconnecting".into()),
        });
    }
}

/// A problem report is never answered with another one, so two services that
/// each report the other's reports cannot keep a pair of them going.
fn reply_allowed(inbound_type: &str, response: &DIDCommResponse) -> bool {
    !(transport::is_problem_report_type(inbound_type)
        && transport::is_problem_report_type(&response.type_))
}

#[cfg(test)]
mod reply_tests {
    use super::*;
    use crate::problem_report::{ProblemReport, ServiceProblemReport};
    use crate::transport::PROBLEM_REPORT_TYPE;

    #[test]
    fn a_problem_report_is_not_answered_with_a_problem_report() {
        let report = DIDCommResponse::problem_report(ProblemReport::internal_error("x"));
        assert!(!reply_allowed(PROBLEM_REPORT_TYPE, &report));
    }

    #[test]
    fn other_replies_are_sent() {
        let report = DIDCommResponse::problem_report(ProblemReport::internal_error("x"));
        let ack = DIDCommResponse::new("https://example.com/ack", serde_json::json!({}));
        assert!(reply_allowed("https://example.com/request", &report));
        assert!(reply_allowed(PROBLEM_REPORT_TYPE, &ack));
    }
}

#[cfg(test)]
mod connection_and_dispatch_tests {
    use super::*;
    use affinidi_messaging_didcomm::{Message, UnpackMetadata};
    use async_trait::async_trait;
    use serde_json::json;

    async fn handle() -> ConnectionHandle {
        let ctx = crate::handler::test_context().await;
        ConnectionHandle {
            atm: ctx.atm,
            profile: ctx.profile,
        }
    }

    /// #1029 (R6.2): a websocket drop and the SDK's private reconnect are
    /// mirrored onto the connection handle and the event stream, every time.
    #[tokio::test]
    async fn a_drop_and_reconnect_are_reported_every_time() {
        let handle = handle().await;
        let (conn_tx, conn_rx) = watch::channel(Some(handle.clone()));
        let (events_tx, mut events) = broadcast::channel(16);
        let (state_tx, state_rx) = watch::channel(ConnState::Connected);
        let mut state_rx = Some(state_rx);
        let mut connected = true;

        for _round in 0..2 {
            state_tx.send(ConnState::Disconnected).unwrap();
            let s = next_conn_change(&mut state_rx).await.unwrap();
            apply_conn_state(s, &mut connected, &handle, &conn_tx, &events_tx, "l1");
            assert!(conn_rx.borrow().is_none(), "sends must see NotConnected");
            assert_eq!(
                events.try_recv().unwrap(),
                ListenerEvent::Disconnected {
                    listener_id: "l1".into(),
                    error: Some("mediator websocket dropped; reconnecting".into()),
                }
            );

            // Still reconnecting: no repeat event.
            state_tx.send(ConnState::Connecting).unwrap();
            let s = next_conn_change(&mut state_rx).await.unwrap();
            apply_conn_state(s, &mut connected, &handle, &conn_tx, &events_tx, "l1");
            assert!(events.try_recv().is_err());

            state_tx.send(ConnState::Connected).unwrap();
            let s = next_conn_change(&mut state_rx).await.unwrap();
            apply_conn_state(s, &mut connected, &handle, &conn_tx, &events_tx, "l1");
            assert!(conn_rx.borrow().is_some(), "handle republished");
            assert_eq!(
                events.try_recv().unwrap(),
                ListenerEvent::Connected {
                    listener_id: "l1".into()
                }
            );
        }

        // The transport going away ends the watch.
        drop(state_tx);
        assert!(next_conn_change(&mut state_rx).await.is_none());
    }

    struct Capture(tokio::sync::Mutex<Option<HandlerContext>>);

    #[async_trait]
    impl DIDCommHandler for Arc<Capture> {
        async fn handle(
            &self,
            ctx: HandlerContext,
            _message: Message,
            _meta: UnpackMetadata,
        ) -> Result<Option<DIDCommResponse>, DIDCommServiceError> {
            *self.0.lock().await = Some(ctx);
            Ok(None)
        }
    }

    /// #1028 regression: a request without a `thid` that reaches the handler
    /// through the offline drain (`ack_id: None`, the drain acks the batch) is
    /// seen with the sender's id, and the reply threads to it, not to the
    /// mediator's queue id.
    #[tokio::test]
    async fn an_offline_request_without_thid_is_answered_on_its_own_id() {
        let ctx = crate::handler::test_context().await;
        let capture = Arc::new(Capture(tokio::sync::Mutex::new(None)));
        let handler: Arc<dyn DIDCommHandler> = Arc::new(capture.clone());
        let request = Message::build(
            "req-1".to_string(),
            "https://didcomm.org/trust-ping/2.0/ping".to_string(),
            json!({}),
        )
        .from("did:example:peer".to_string())
        .finalize();
        let meta = UnpackMetadata {
            authenticated: true,
            encrypted: true,
            encrypted_from_kid: Some("did:example:peer#key-1".into()),
            ..Default::default()
        };

        let acked =
            Listener::dispatch_message("l1", &ctx.atm, &ctx.profile, &handler, request, meta, None)
                .await;
        assert!(!acked, "the offline drain acks the batch itself");

        let seen = capture.0.lock().await.take().expect("handler ran");
        assert_eq!(seen.message_id, "req-1");
        assert_eq!(seen.thread_id, "req-1");
        assert_eq!(seen.sender_did.as_deref(), Some("did:example:peer"));
        let reply = DIDCommResponse::new(
            "https://didcomm.org/trust-ping/2.0/ping-response",
            json!({}),
        )
        .into_message(&seen)
        .unwrap();
        assert_eq!(reply.thid.as_deref(), Some("req-1"));
    }
}

/// #1150: the TSP-multiplexed live path acks after the handler, and its TSP
/// frames share the in-flight record with the offline drain (R1.6/R1.7).
#[cfg(all(test, feature = "tsp"))]
mod multiplexed_path_tests {
    use super::*;
    use crate::config::Protocols;
    use crate::handler::TspResponse;
    use crate::service::mediator::{HandlerSet, TspTasks};
    use affinidi_messaging_didcomm::{Message, UnpackMetadata};
    use affinidi_messaging_sdk::messages::compat::UnpackMetadata as SdkMeta;
    use affinidi_messaging_sdk::protocols::message_pickup::DeliveryOutcome;
    use affinidi_tdk_common::profiles::TDKProfile;
    use async_trait::async_trait;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    /// A DIDComm handler that blocks until released.
    #[derive(Default)]
    struct Gate {
        entered: Notify,
        release: Notify,
        finished: AtomicUsize,
    }

    #[async_trait]
    impl DIDCommHandler for Arc<Gate> {
        async fn handle(
            &self,
            _ctx: HandlerContext,
            _message: Message,
            _meta: UnpackMetadata,
        ) -> Result<Option<DIDCommResponse>, DIDCommServiceError> {
            self.entered.notify_one();
            self.release.notified().await;
            self.finished.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
    }

    struct NoopTsp;

    #[async_trait]
    impl TspHandler for NoopTsp {
        async fn handle(
            &self,
            _ctx: HandlerContext,
            _payload: Vec<u8>,
            _sender_vid: String,
        ) -> Result<Option<TspResponse>, DIDCommServiceError> {
            Ok(None)
        }
    }

    /// A connected multiplexing listener (DIDComm + TSP, `auto_delete` on).
    async fn listener(gate: Arc<Gate>, drain_timeout: Duration) -> Listener {
        let ctx = crate::handler::test_context().await;
        let mut config = ListenerConfig::new(
            "l1",
            TDKProfile::new("svc", "did:example:service", None, vec![]),
        );
        config.protocols = Protocols::BOTH;
        config.shutdown_drain_timeout = drain_timeout;
        let (connection_tx, _) = watch::channel(None);
        let (events_tx, _) = broadcast::channel(16);
        let mut l = Listener::new(
            config,
            Arc::new(gate),
            Some(Arc::new(NoopTsp)),
            CancellationToken::new(),
            connection_tx,
            events_tx,
        );
        l.atm = Some(ctx.atm);
        l.profile = Some(ctx.profile);
        l
    }

    /// A listener like [`listener`], with `configure` applied to its config
    /// and an ATM that has an unprocessable-message channel, returned
    /// subscribed.
    async fn reporting_listener(
        configure: impl FnOnce(&mut ListenerConfig),
    ) -> (
        Listener,
        broadcast::Receiver<
            affinidi_messaging_sdk::protocols::message_pickup::UnprocessableMessage,
        >,
    ) {
        use affinidi_messaging_sdk::config::ATMConfig;
        use affinidi_tdk_common::config::TDKConfig;
        let tdk = TDKSharedState::new(TDKConfig::headless().expect("headless TDK config"))
            .await
            .expect("TDK shared state");
        let atm = ATM::new(
            ATMConfig::builder()
                .with_unprocessable_message_channel(16)
                .build()
                .expect("ATM config"),
            Arc::new(tdk),
        )
        .await
        .expect("ATM");
        let profile = ATMProfile::new(&atm, None, "did:example:service".into(), None)
            .await
            .expect("profile");
        let reports = atm
            .get_unprocessable_message_channel()
            .expect("channel configured");
        let mut config = ListenerConfig::new(
            "l1",
            TDKProfile::new("svc", "did:example:service", None, vec![]),
        );
        config.protocols = Protocols::BOTH;
        configure(&mut config);
        let (connection_tx, _) = watch::channel(None);
        let (events_tx, _) = broadcast::channel(16);
        let mut l = Listener::new(
            config,
            Arc::new(Arc::new(Gate::default())),
            Some(Arc::new(NoopTsp)),
            CancellationToken::new(),
            connection_tx,
            events_tx,
        );
        l.atm = Some(atm);
        l.profile = Some(Arc::new(profile));
        (l, reports)
    }

    /// #542: a frame whose handler panics is left queued (not acked) and
    /// redelivered, until it has failed `max_handler_failures` times; then it
    /// is dead-lettered — acked, so it stops coming back, and reported.
    #[tokio::test]
    async fn a_panicking_handlers_frame_is_retried_then_dead_lettered() {
        let (l, mut reports) = reporting_listener(|c| c.max_handler_failures = 3).await;
        let id = "h-poison";
        let conn = || l.ack_conn(l.atm.as_ref().unwrap(), l.profile.as_ref().unwrap());
        let mut tasks = JoinSet::new();
        for attempt in 1..=3 {
            let claim = l
                .in_flight
                .claim(id)
                .expect("redelivered copy is claimable");
            let permit = l.acquire_permit().await.unwrap();
            Listener::spawn_then_ack(&mut tasks, permit, claim, conn(), async {
                panic!("handler bug")
            });
            join(&mut tasks).await;
            assert!(
                !l.in_flight.is_active(id),
                "attempt {attempt}: claim released"
            );
            if attempt < 3 {
                assert!(!l.in_flight.is_recent(id), "attempt {attempt}: left queued");
                assert!(reports.try_recv().is_err(), "not reported yet");
            }
        }
        assert!(l.in_flight.is_recent(id), "dead-lettered: acked");
        let report = reports.try_recv().expect("reported as unprocessable");
        assert_eq!(report.attachment_id.as_deref(), Some(id));
        assert!(
            report.reason.contains("3 handler failures"),
            "{}",
            report.reason
        );
    }

    /// #542: a handler that hangs is aborted at the handler timeout; its frame
    /// is left queued for redelivery rather than holding a permit forever.
    #[tokio::test]
    async fn a_hanging_handler_times_out_and_its_frame_stays_queued() {
        let (l, _reports) =
            reporting_listener(|c| c.handler_timeout = Duration::from_millis(50)).await;
        let id = "h-hang";
        let claim = l.in_flight.claim(id).unwrap();
        let permit = l.acquire_permit().await.unwrap();
        let mut tasks = JoinSet::new();
        let conn = l.ack_conn(l.atm.as_ref().unwrap(), l.profile.as_ref().unwrap());
        Listener::spawn_then_ack(
            &mut tasks,
            permit,
            claim,
            conn,
            std::future::pending::<bool>(),
        );
        tokio::time::timeout(Duration::from_secs(5), join(&mut tasks))
            .await
            .expect("the hung handler is timed out");
        assert!(!l.in_flight.is_active(id), "claim released");
        assert!(!l.in_flight.is_recent(id), "not acked: redelivered later");
    }

    /// #542 on the offline drain: a handler that hangs is timed out and its
    /// message left queued; once it has failed `max_handler_failures` times it
    /// is dead-lettered (acked with the batch, reported).
    #[tokio::test]
    async fn the_offline_drain_dead_letters_a_hanging_handlers_message() {
        let (l, mut reports) = reporting_listener(|c| {
            c.handler_timeout = Duration::from_millis(50);
            c.max_handler_failures = 2;
        })
        .await;
        let sync = offline_sync(&l);
        for attempt in 1..=2 {
            let (set, dropped, tsp) = route(
                &sync,
                vec![(
                    DeliveryOutcome::Frame(didcomm_frame("h-off")),
                    "h-off".to_string(),
                )],
            )
            .await;
            assert!(tsp.is_empty() && dropped.is_empty());
            let (handled, dead) = sync.join_all(set).await;
            assert!(handled.is_empty(), "attempt {attempt}: not handled");
            if attempt == 1 {
                assert!(dead.is_empty(), "left queued after one failure");
                assert!(!l.in_flight.is_active("h-off"), "claim released");
            } else {
                let ids: Vec<&str> = dead.iter().map(|c| c.id()).collect();
                assert_eq!(ids, ["h-off"], "dead-lettered, to be acked with the batch");
                let report = reports.try_recv().expect("reported");
                assert_eq!(report.attachment_id.as_deref(), Some("h-off"));
            }
        }
    }

    /// #541: a TSP frame that does not decode can never decode (it is a pure
    /// function of the bytes the mediator holds), so it is acked — and
    /// reported on the unprocessable-message channel with its raw body, not
    /// only logged.
    #[tokio::test]
    async fn an_undecodable_tsp_frame_is_acked_and_reported() {
        let (l, mut reports) = reporting_listener(|_| {}).await;
        let packed = "not base64url at all!".to_string();
        let frame = InboundFrame::Tsp(Box::new(packed.clone()));
        let id = frame.ack_id();
        let mut tasks = JoinSet::new();
        l.route_frame(frame, &mut tasks).await.unwrap();
        join(&mut tasks).await;
        assert!(l.in_flight.is_recent(&id), "acked");
        let report = reports.try_recv().expect("reported");
        assert_eq!(report.attachment_id.as_deref(), Some(id.as_str()));
        assert_eq!(report.raw, packed);
        assert!(report.reason.contains("could not be decoded"));
    }

    /// #541 on the offline drain: an undecodable TSP frame is acked with the
    /// batch and reported on the unprocessable-message channel, as on the live
    /// path, rather than only logged.
    #[tokio::test]
    async fn the_offline_drain_reports_an_undecodable_tsp_frame() {
        let (l, mut reports) = reporting_listener(|_| {}).await;
        let sync = offline_sync(&l);
        let packed = "not base64url at all!".to_string();
        let (set, dropped, tsp) = route(
            &sync,
            vec![(
                DeliveryOutcome::Frame(InboundFrame::Tsp(Box::new(packed.clone()))),
                "t-off".to_string(),
            )],
        )
        .await;
        assert!(set.is_empty() && tsp.is_empty());
        let acked: Vec<&str> = dropped.iter().map(|c| c.id()).collect();
        assert_eq!(acked, ["t-off"], "acked: it can never decode");
        let report = reports.try_recv().expect("reported");
        assert_eq!(report.attachment_id.as_deref(), Some("t-off"));
        assert_eq!(report.raw, packed);
        assert!(report.reason.contains("could not be decoded"));
    }

    fn offline_sync(l: &Listener) -> OfflineSync {
        OfflineSync {
            listener_id: l.config.id.clone(),
            atm: l.atm.clone().unwrap(),
            profile: l.profile.clone().unwrap(),
            handler: l.handler.clone(),
            tsp: l.tsp_drain(l.atm.as_ref().unwrap(), l.profile.as_ref().unwrap()),
            in_flight: l.in_flight.clone(),
            permits: l.handler_permits.clone(),
            auto_delete: l.config.auto_delete,
            protocols: l.config.protocols,
            guard: l.guard.clone(),
        }
    }

    #[tokio::test]
    async fn only_the_drain_runs_a_senders_handlers_in_turn() {
        let l = listener(Arc::new(Gate::default()), Duration::from_secs(1)).await;
        let (atm, profile) = (l.atm.as_ref().unwrap(), l.profile.as_ref().unwrap());
        assert!(l.tsp_drain(atm, profile).unwrap().in_turn.is_some());
        assert!(l.tsp_inbound(atm, profile).unwrap().in_turn.is_none());
    }

    /// The drain offers a frame that was left queued from its copy, unless it is
    /// being handled, and the copy goes once the frame is done with.
    #[tokio::test]
    async fn the_drain_offers_copies_again() {
        let l = listener(Arc::new(Gate::default()), Duration::from_secs(1)).await;
        let sync = offline_sync(&l);
        let frame: Arc<[u8]> = vec![1, 2, 3].into();
        for id in ["waits", "in hand"] {
            l.unpack_queue.keep("did:web:a.example", id, &frame);
        }
        let _claim = l.in_flight.claim("in hand").unwrap();
        let mut tsp = TspTasks::new();
        assert_eq!(sync.offer_copies(&mut tsp).len(), 2);
        assert_eq!(tsp.len(), 1, "the one in hand is skipped");
        // It does not parse, so it is refused for good.
        settled(&sync, &mut tsp).await;
        let left: Vec<_> = l.unpack_queue.copies().into_iter().map(|c| c.0).collect();
        assert_eq!(left, ["in hand"]);
    }

    /// `route_frames` for one fetch: the DIDComm handlers, the frames to ack,
    /// and the TSP frames on their way.
    async fn route(
        sync: &OfflineSync,
        frames: Vec<(DeliveryOutcome, String)>,
    ) -> (HandlerSet, Vec<Claim>, TspTasks) {
        let mut tsp = TspTasks::new();
        let routed = sync.route_frames(frames, &mut tsp).await.unwrap();
        (routed.set, routed.dropped, tsp)
    }

    async fn settled(sync: &OfflineSync, tsp: &mut TspTasks) -> usize {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        sync.join_tsp(tsp, deadline).await
    }

    /// A stored-form TSP frame (`base64url(qb2)`, leading magic byte) that
    /// classifies and decodes as TSP but does not unpack.
    fn tsp_frame(l: &Listener, n: u8) -> String {
        l.atm.as_ref().unwrap().tsp().encode(&[
            affinidi_messaging_sdk::tsp_wire::TSP_MAGIC_BYTE,
            0x41,
            0x42,
            n,
        ])
    }

    fn didcomm_frame(hash: &str) -> InboundFrame {
        let msg = Message::build("m1".to_string(), "example/v1".to_string(), json!({})).finalize();
        let mut meta = SdkMeta::default();
        meta.sha256_hash = hash.to_string();
        InboundFrame::DidComm(Box::new(msg), Box::new(meta))
    }

    async fn join(tasks: &mut JoinSet<()>) {
        while let Some(r) = tasks.join_next().await {
            r.expect("task did not panic");
        }
    }

    /// The mediator id of a live TSP frame is what the offline drain keys the
    /// same message by (its delivery attachment id, sha256 of the body).
    #[tokio::test]
    async fn a_live_tsp_frame_is_keyed_by_its_mediator_id() {
        let l = listener(Arc::new(Gate::default()), Duration::from_secs(5)).await;
        let packed = tsp_frame(&l, 1);
        let frame = InboundFrame::Tsp(Box::new(packed.clone()));
        assert_eq!(frame.ack_id(), sha256::digest(packed.as_str()));
    }

    /// A DIDComm frame on the multiplexed path is not acked until its handler
    /// returns (it used to be acked on receipt).
    #[tokio::test]
    async fn a_multiplexed_didcomm_frame_is_acked_only_after_its_handler() {
        let gate = Arc::new(Gate::default());
        let l = listener(gate.clone(), Duration::from_secs(5)).await;
        let mut tasks = JoinSet::new();

        l.route_frame(didcomm_frame("h-dc"), &mut tasks)
            .await
            .unwrap();
        gate.entered.notified().await;

        assert!(l.in_flight.is_active("h-dc"), "held while the handler runs");
        assert!(!l.in_flight.is_recent("h-dc"), "not acked yet");

        gate.release.notify_one();
        join(&mut tasks).await;
        assert_eq!(gate.finished.load(Ordering::SeqCst), 1);
        assert!(!l.in_flight.is_active("h-dc"));
        assert!(l.in_flight.is_recent("h-dc"), "acked after the handler");
    }

    /// A TSP frame's ack waits for its handler too: the work spawned for it
    /// runs to completion before the ack is made and recorded.
    #[tokio::test]
    async fn a_tsp_frame_is_acked_only_after_its_handler() {
        let l = listener(Arc::new(Gate::default()), Duration::from_secs(5)).await;
        let frame = InboundFrame::Tsp(Box::new(tsp_frame(&l, 2)));
        let id = frame.ack_id();
        let claim = l.in_flight.claim(&id).unwrap();
        let release = Arc::new(Notify::new());
        let ack_on = l.ack_conn(l.atm.as_ref().unwrap(), l.profile.as_ref().unwrap());

        let mut tasks = JoinSet::new();
        let permit = l.acquire_permit().await.unwrap();
        let r = release.clone();
        Listener::spawn_then_ack(&mut tasks, permit, claim, ack_on, async move {
            r.notified().await;
            true
        });
        tokio::task::yield_now().await;

        assert!(l.in_flight.is_active(&id));
        assert!(!l.in_flight.is_recent(&id), "not acked while handling");

        release.notify_one();
        join(&mut tasks).await;
        assert!(!l.in_flight.is_active(&id));
        assert!(l.in_flight.is_recent(&id), "acked once handled");
    }

    /// A TSP frame whose unpack failed for a reason that may clear (the
    /// sender's key state could not be refreshed) is not acked on the live
    /// path: its claim is released unacked, so the offline drain's copy is
    /// dispatched later, and that attempt — now unpacking — is acked.
    #[tokio::test]
    async fn a_transiently_failing_tsp_frame_is_not_acked_and_is_retried() {
        let l = listener(Arc::new(Gate::default()), Duration::from_secs(5)).await;
        let frame = InboundFrame::Tsp(Box::new(tsp_frame(&l, 6)));
        let id = frame.ack_id();
        let ack_on = || l.ack_conn(l.atm.as_ref().unwrap(), l.profile.as_ref().unwrap());

        // Live attempt: the work reports a transient failure.
        let mut tasks = JoinSet::new();
        let claim = l.in_flight.claim(&id).unwrap();
        let permit = l.acquire_permit().await.unwrap();
        Listener::spawn_then_ack(&mut tasks, permit, claim, ack_on(), async { false });
        join(&mut tasks).await;
        assert!(!l.in_flight.is_recent(&id), "not acked: it stays queued");
        assert!(!l.in_flight.is_active(&id), "claim released");

        // A later attempt (the offline drain's copy) succeeds and is acked.
        let claim = l
            .in_flight
            .claim(&id)
            .expect("the retried copy can be claimed");
        let permit = l.acquire_permit().await.unwrap();
        Listener::spawn_then_ack(&mut tasks, permit, claim, ack_on(), async { true });
        join(&mut tasks).await;
        assert!(l.in_flight.is_recent(&id), "acked once handled");
    }

    /// A TSP frame the live stream dispatched is skipped by the offline drain,
    /// both while it is being handled and after it was acked (it used to be
    /// outside the record, so the drain could dispatch it again).
    #[tokio::test]
    async fn a_live_tsp_frame_is_skipped_by_the_offline_drain() {
        let l = listener(Arc::new(Gate::default()), Duration::from_secs(5)).await;
        let sync = offline_sync(&l);
        let packed = tsp_frame(&l, 3);
        // The drain keys by the delivery attachment id: sha256 of the body.
        let id = sha256::digest(packed.as_str());

        // While the live path holds it.
        let held = l
            .in_flight
            .claim(&InboundFrame::Tsp(Box::new(packed.clone())).ack_id())
            .expect("live claim");
        let (set, dropped, tsp) = route(
            &sync,
            vec![(
                DeliveryOutcome::Frame(InboundFrame::Tsp(Box::new(packed.clone()))),
                id.clone(),
            )],
        )
        .await;
        assert!(set.is_empty() && tsp.is_empty() && dropped.is_empty());
        drop(held);

        // Through the live router: claimed, handled (it does not unpack, so the
        // handler is never reached), acked and recorded.
        let mut tasks = JoinSet::new();
        l.route_frame(InboundFrame::Tsp(Box::new(packed.clone())), &mut tasks)
            .await
            .unwrap();
        join(&mut tasks).await;
        assert!(l.in_flight.is_recent(&id), "acked by the live path");

        let (set, dropped, tsp) = route(
            &sync,
            vec![(
                DeliveryOutcome::Frame(InboundFrame::Tsp(Box::new(packed))),
                id,
            )],
        )
        .await;
        assert!(
            set.is_empty() && tsp.is_empty() && dropped.is_empty(),
            "a copy fetched before the live ack landed is not dispatched again"
        );
    }

    /// The offline drain acks a permanent reject but not a transient failure
    /// (e.g. a signer DID that did not resolve this time): that one is neither
    /// dispatched nor acked, stays queued, and is handled when a later sync
    /// fetches it again and it now unpacks.
    #[tokio::test]
    async fn the_offline_drain_retries_a_transient_failure_and_acks_a_reject() {
        let l = listener(Arc::new(Gate::default()), Duration::from_secs(5)).await;
        let sync = offline_sync(&l);

        let (set, dropped, tsp) = route(
            &sync,
            vec![
                (DeliveryOutcome::Retry, "transient".to_string()),
                (DeliveryOutcome::Reject, "permanent".to_string()),
            ],
        )
        .await;
        assert!(set.is_empty() && tsp.is_empty());
        let dropped_ids: Vec<&str> = dropped.iter().map(|c| c.id()).collect();
        assert_eq!(
            dropped_ids,
            ["permanent"],
            "only the permanent reject is acked"
        );
        drop(dropped);
        assert!(
            !l.in_flight.is_active("transient") && !l.in_flight.is_recent("transient"),
            "a transient failure is neither claimed nor recorded as acked"
        );

        // Next tick: the same message comes back and now unpacks.
        let packed = tsp_frame(&l, 5);
        let (set, dropped, mut tsp) = route(
            &sync,
            vec![(
                DeliveryOutcome::Frame(InboundFrame::Tsp(Box::new(packed))),
                "transient".to_string(),
            )],
        )
        .await;
        assert!(set.is_empty() && dropped.is_empty());
        assert_eq!(settled(&sync, &mut tsp).await, 1, "redelivered and acked");
        assert!(l.in_flight.is_recent("transient"));
    }

    /// A frame pulled just as the socket drops is not lost: nothing acked it on
    /// receipt, and when the connection is torn down before its handler
    /// finishes, its claim is released unacked, so the redelivered copy can be
    /// dispatched.
    #[tokio::test]
    async fn a_frame_pulled_as_the_socket_drops_is_redelivered() {
        let gate = Arc::new(Gate::default());
        let l = listener(gate.clone(), Duration::from_millis(50)).await;
        let handle = ConnectionHandle {
            atm: l.atm.clone().unwrap(),
            profile: l.profile.clone().unwrap(),
        };
        let (conn_tx, conn_rx) = watch::channel(Some(handle.clone()));
        let (events_tx, _events) = broadcast::channel(16);
        let (state_tx, state_rx) = watch::channel(ConnState::Connected);
        let mut state_rx = Some(state_rx);
        let mut connected = true;

        // Pulled (a DIDComm frame and a TSP frame), handlers still running.
        let mut tasks = JoinSet::new();
        l.route_frame(didcomm_frame("h-drop"), &mut tasks)
            .await
            .unwrap();
        gate.entered.notified().await;
        let tsp = InboundFrame::Tsp(Box::new(tsp_frame(&l, 4)));
        let tsp_id = tsp.ack_id();
        let claim = l.in_flight.claim(&tsp_id).unwrap();
        let permit = l.acquire_permit().await.unwrap();
        let ack_on = l.ack_conn(&handle.atm, &handle.profile);
        Listener::spawn_then_ack(
            &mut tasks,
            permit,
            claim,
            ack_on,
            std::future::pending::<bool>(),
        );

        // The socket drops.
        state_tx.send(ConnState::Disconnected).unwrap();
        let s = next_conn_change(&mut state_rx).await.unwrap();
        apply_conn_state(s, &mut connected, &handle, &conn_tx, &events_tx, "l1");
        assert!(!connected && conn_rx.borrow().is_none());

        // The connection is torn down before the handlers finish.
        l.drain_tasks(&mut tasks).await;
        assert_eq!(gate.finished.load(Ordering::SeqCst), 0);

        for id in ["h-drop", tsp_id.as_str()] {
            assert!(!l.in_flight.is_recent(id), "{id}: never acked");
            assert!(
                l.in_flight.claim(id).is_some(),
                "{id}: released unacked, so its redelivered copy is dispatched"
            );
        }
    }

    /// A listener whose own DID is at a host that takes `answers_after` to hang
    /// up, so unpacking a TSP frame takes that long and then fails for a reason
    /// that may clear. One handler permit.
    async fn slow_listener(
        gate: Arc<Gate>,
        answers_after: Duration,
        configure: impl FnOnce(&mut ListenerConfig),
    ) -> Listener {
        use affinidi_did_resolver_cache_sdk::{
            DIDCacheClient, config::DIDCacheConfigBuilder, network_resolvers::HostPolicy,
        };
        use affinidi_messaging_sdk::config::ATMConfig;
        use affinidi_tdk_common::config::TDKConfig;
        let host = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let did = format!("did:web:localhost%3A{}", host.local_addr().unwrap().port());
        tokio::spawn(async move {
            while let Ok((socket, _)) = host.accept().await {
                tokio::spawn(async move {
                    tokio::time::sleep(answers_after).await;
                    drop(socket);
                });
            }
        });
        let mut resolver = DIDCacheClient::new(
            DIDCacheConfigBuilder::default()
                .with_host_policy(HostPolicy::AllowPrivate)
                .build(),
        )
        .await
        .unwrap();
        let mediator = "did:example:mediator";
        let document = json!({
            "id": mediator,
            "service": [{
                "id": format!("{mediator}#service"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{"uri": "http://127.0.0.1:9", "accept": ["didcomm/v2"], "routingKeys": []}],
            }],
        });
        resolver
            .add_did_document(mediator, serde_json::from_value(document).unwrap())
            .await;
        let tdk = TDKConfig::builder()
            .with_did_resolver(resolver)
            .build()
            .unwrap();
        let atm = ATM::new(
            ATMConfig::builder().build().unwrap(),
            Arc::new(TDKSharedState::new(tdk).await.unwrap()),
        )
        .await
        .unwrap();
        let profile = ATMProfile::new(&atm, None, did, Some(mediator.into()))
            .await
            .unwrap();
        let mut l = listener(gate, Duration::from_secs(5)).await;
        l.handler_permits = Arc::new(Semaphore::new(1));
        configure(&mut l.config);
        l.guard = Arc::new(HandlerGuard::new(
            l.config.handler_timeout,
            l.config.max_handler_failures,
        ));
        l.atm = Some(atm);
        l.profile = Some(Arc::new(profile));
        l
    }

    /// A well-formed frame from `sender` to the listener.
    fn frame_from(l: &Listener, sender: &str, text: &str) -> InboundFrame {
        let to = &l.profile.as_ref().unwrap().inner.did;
        let packed = affinidi_tsp::message::direct::pack_signed_only(
            text.as_bytes(),
            affinidi_tsp::MessageType::Direct,
            sender,
            to,
            &[7; 32],
        )
        .unwrap();
        InboundFrame::Tsp(Box::new(
            l.atm.as_ref().unwrap().tsp().encode(&packed.bytes),
        ))
    }

    /// TSP frames whose unpacking waits hold no handler permit: a DIDComm
    /// message taken off the socket behind them is handled at once, on a
    /// listener with a single permit.
    #[tokio::test]
    async fn a_slow_unpack_holds_no_handler_permit() {
        let gate = Arc::new(Gate::default());
        let l = slow_listener(gate.clone(), Duration::from_secs(600), |_| {}).await;
        let mut tasks = JoinSet::new();
        for n in 0..5 {
            let frame = frame_from(&l, &format!("did:web:h{n}.example"), "slow");
            l.route_frame(frame, &mut tasks).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        gate.release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            l.route_frame(didcomm_frame("h-good"), &mut tasks)
                .await
                .unwrap();
            while !l.in_flight.is_recent("h-good") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("handled while the TSP frames are still being unpacked");
        assert_eq!(l.unpacking(), 5);
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        assert_eq!(l.unpacking(), 0, "a stopped listener keeps no place");
    }

    /// The same in the offline drain: a slow frame holds up neither the
    /// messages fetched with it nor their acks.
    #[tokio::test]
    async fn a_slow_unpack_does_not_hold_up_its_batch() {
        let gate = Arc::new(Gate::default());
        let l = slow_listener(gate.clone(), Duration::from_secs(600), |_| {}).await;
        let sync = offline_sync(&l);
        gate.release.notify_one();
        let slow = frame_from(&l, "did:web:h.example", "slow");
        let slow_id = slow.ack_id();
        tokio::time::timeout(Duration::from_secs(5), async {
            let (set, _, mut tsp) = route(
                &sync,
                vec![
                    (DeliveryOutcome::Frame(slow), slow_id.clone()),
                    (
                        DeliveryOutcome::Frame(didcomm_frame("h-good")),
                        "h-good".to_string(),
                    ),
                ],
            )
            .await;
            let (handled, dead) = sync.join_all(set).await;
            assert_eq!(handled.len(), 1);
            assert!(dead.is_empty());
            let soon = tokio::time::Instant::now() + Duration::from_millis(100);
            assert_eq!(sync.join_tsp(&mut tsp, soon).await, 0);
            assert_eq!(tsp.len(), 1, "still on its way");
            assert!(l.in_flight.is_active(&slow_id), "and still claimed");
        })
        .await
        .expect("the batch does not wait for its slowest sender");
    }

    /// The handler timeout covers the handler only: a frame whose unpacking
    /// takes longer, and then fails for a reason that may clear, is left queued
    /// and is no failure of a handler. The sender's next frame, which waited
    /// behind it, is left queued with it.
    #[tokio::test]
    async fn a_slow_unpack_is_not_a_handler_failure() {
        let l = slow_listener(Arc::new(Gate::default()), Duration::from_millis(300), |c| {
            c.handler_timeout = Duration::from_millis(20);
            c.max_handler_failures = 1;
        })
        .await;
        let mut tasks = JoinSet::new();
        let mut ids = Vec::new();
        for text in ["first", "second"] {
            let frame = frame_from(&l, "did:web:h.example", text);
            ids.push(frame.ack_id());
            l.route_frame(frame, &mut tasks).await.unwrap();
        }
        join(&mut tasks).await;
        for id in &ids {
            assert!(!l.in_flight.is_recent(id), "not acked, not dead-lettered");
            assert!(!l.in_flight.is_active(id), "claim released");
        }

        // Until they are offered again, a later one must not overtake them.
        let third = frame_from(&l, "did:web:h.example", "third");
        l.route_frame(third, &mut tasks).await.unwrap();
        assert!(tasks.is_empty(), "left queued behind the first two");
    }
}
