/*!
 * WebSocket transport implementation for Affinidi Messaging SDK.
 */

use super::{
    ReceiveHealth, WebSocketResponses,
    live_request::LiveRequest,
    receive_leg::{
        CONSUMER_STALL_AFTER, ProbeStep, UnpackFailure, classify_unpack_failure, consumer_stalled,
        frame_hint, probe_step,
    },
    resync::{KeptRedelivery, Resync, STATUS_TYPE, is_resync_signal},
    ws_cache::MessageCache,
};
use crate::{ATM, SharedState, errors::ATMError, messages::kept::Verdict, profiles::ATMProfile};
use affinidi_messaging_core::ConnState;
use ahash::{HashMap, HashMapExt};
use futures_util::{SinkExt, StreamExt};
use rand::RngExt;
use std::{collections::VecDeque, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    select,
    sync::{
        broadcast,
        mpsc::{self, Receiver, Sender},
        oneshot, watch,
    },
    task::JoinHandle,
    time::{Interval, MissedTickBehavior, interval_at},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{Bytes, ClientRequestBuilder, Message, error::ProtocolError, http::Uri},
};
use tracing::{Instrument, Level, debug, error, info, span, warn};

type WebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// How long a socket must stay up before we treat the connection as proven.
///
/// Longer than the 20s watchdog interval, so a "stable" connection is one that
/// completed at least one ping/pong round-trip. See
/// [`WebSocketTransport::on_disconnected`] for why this gate exists.
const STABLE_CONNECTION: Duration = Duration::from_secs(30);

/// How long a control write — a ping, or the close frame of a socket we are
/// giving up on — may take.
///
/// Both write and flush. On a socket whose peer is gone (the half-open socket a
/// laptop wakes up holding) that flush may have nobody to drain it, and the
/// transport task must not park on a frame nobody will read.
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the transport task waits for one inbound frame to unpack.
///
/// The unpack runs inline on the transport task. It does not wait for the DID
/// documents of senders ([`crate::messages::sender_documents`]), but may for
/// our own, or for a secrets resolver. Unbounded, that would stall the whole
/// socket — reads, sends, the watchdog — behind one frame (R1.2). A timed-out
/// unpack is a transient failure: the frame is left at the mediator for
/// redelivery.
const UNPACK_TIMEOUT: Duration = Duration::from_secs(20);

/// How long the transport task waits to pack a receive-leg probe (packing can
/// resolve the mediator's DID).
const PROBE_PACK_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the transport task waits for a mux control document's Data
/// Integrity proof to verify. Verification resolves DIDs over the network and
/// runs inline on the transport task, outside [`UNPACK_TIMEOUT`]; unbounded, a
/// hung resolver stalled reads, sends and the watchdog behind one event.
const MUX_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// How many of the transport's own recent pickup request ids are remembered,
/// so the mediator's threaded answers to them are consumed here.
const OWN_REQUEST_IDS: usize = 8;

/// How many commands are taken off the channel while a connect attempt runs, to
/// find a `Stop` among them. They are carried out after the attempt, in order.
/// Beyond this the channel fills and its senders wait, as they always did.
const DEFERRED_COMMANDS: usize = 256;

/// How often the watchdog pings an idle socket, and how long a ping may go
/// unanswered before the socket is declared dead.
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(20);

/// The heartbeat timer, built once per transport task.
///
/// `Delay`, not tokio's default `Burst`. The watchdog's `select!` arm only runs
/// while a socket exists, so every tick that falls due while disconnected goes
/// unconsumed — and `Burst` replays them back to back the moment a socket is
/// back. The first replayed tick sends a ping, the second finds it unanswered a
/// few milliseconds later and closes the new socket as `Missed Pong`. Each
/// failed reconnect then waits out its backoff (more missed ticks) and consumes
/// two, so the backlog only grows: after a disconnection longer than two
/// intervals the transport never kept a socket again until the process was
/// restarted. Seen 2026-10-11 on two VTAs and a VTC after a DNS outage (each new
/// socket closed 23–420 ms after opening, for over an hour), and after a
/// mediator restart.
fn new_watchdog() -> Interval {
    let mut watchdog = interval_at(
        tokio::time::Instant::now() + WATCHDOG_INTERVAL,
        WATCHDOG_INTERVAL,
    );
    watchdog.set_missed_tick_behavior(MissedTickBehavior::Delay);
    watchdog
}

/// Give a freshly connected socket a whole interval before its first ping, and
/// so two before any missed-pong verdict. Called at the one success site for the
/// first connect and every reconnect, beside the other per-socket resets.
fn rearm_watchdog(watchdog: &mut Interval) {
    watchdog.reset();
}

/// How often the transport looks whether a key that unreadable frames wait for
/// has been loaded, how often it tries them again regardless, and how long it
/// spends on that at a time.
const KEPT_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const KEPT_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const KEPT_RETRY_BUDGET: Duration = Duration::from_secs(5);

/// How often the mediator is asked for the inbox again while frames wait there
/// that no copy is held of. Often enough for each to be given up in its time.
const KEPT_REDELIVERY_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// What the watchdog does on a tick.
#[derive(Debug, PartialEq, Eq)]
enum WatchdogStep {
    /// Nothing outstanding: send a ping.
    Ping,
    /// The last ping went a whole interval with no frame back: the socket is
    /// dead even if the OS still thinks it is open.
    Dead,
    /// A ping is outstanding but reads are paused (inbound caches full), so a
    /// pong could not have been read. Not evidence either way; keep waiting.
    Wait,
}

/// The watchdog's decision, split out so the rule can be tested without a
/// socket.
///
/// The missed-pong check is what detects a half-open socket — the peer gone
/// with no FIN or RST ever arriving, as after sleep or a network change. The
/// OS can keep such a socket "open" for a very long time, and without this the
/// transport sits `Connected` on it, receiving nothing.
fn watchdog_step(awaiting_pong: bool, reads_paused: bool) -> WatchdogStep {
    match (awaiting_pong, reads_paused) {
        (false, _) => WatchdogStep::Ping,
        (true, false) => WatchdogStep::Dead,
        (true, true) => WatchdogStep::Wait,
    }
}

/// Close a socket within [`SOCKET_WRITE_TIMEOUT`]; the result is ignored either way.
async fn close_bounded(web_socket: &mut WebSocket) {
    if tokio::time::timeout(SOCKET_WRITE_TIMEOUT, web_socket.close(None))
        .await
        .is_err()
    {
        debug!("WebSocket close did not complete within {SOCKET_WRITE_TIMEOUT:?}; dropping it");
    }
}

/// A standalone task that manages the WebSocket connection to a mediator for a DID Profile
pub(crate) struct WebSocketTransport {
    /// The ATM Profile that this WebSocket connection is associated with
    pub(crate) profile: Arc<ATMProfile>,

    /// SDK Shared state
    shared: Arc<SharedState>,

    /// WebSocket Stream when connected
    web_socket: Option<WebSocket>,

    /// connect_delay_timer
    connect_delay_timer: Option<Interval>,

    /// Delay in seconds for the connection attempts
    /// Used to backoff the connection attempts
    connect_delay: u8,

    /// Counter tracking Websocket Ping/Pong responses
    /// Used to help with detecting when a websocket connection is lost
    awaiting_pong: bool,

    /// When the current socket was established. `None` while disconnected.
    /// Read by [`Self::on_disconnected`] to decide whether the connection
    /// lived long enough to earn a backoff reset.
    connected_at: Option<tokio::time::Instant>,

    /// Unix-seconds expiry of the access token the current socket was opened
    /// with. The mediator force-closes the socket at this time, so we use it
    /// to proactively refresh the token and reconnect *before* expiry rather
    /// than waiting to be kicked. `None` until the first successful connect.
    access_expires_at: Option<u64>,

    /// Cache of inbound messages awaiting to be sent to the SDK.
    /// Also where a frame goes when the direct channel is full.
    inbound_cache: MessageCache,

    /// Optional bounded channel to hand inbound messages straight to the
    /// application (`ATMConfigBuilder::with_inbound_message_channel`). A frame
    /// is offered with `try_send`; when the channel is full (or its receiver
    /// gone) the frame falls through to the caches, whose limits pause reading
    /// the socket. Nothing is discarded to make room. This was a `broadcast`
    /// channel, which overwrote the oldest frames once a receiver lagged.
    direct_channel: Option<mpsc::Sender<WebSocketResponses>>,

    /// Why the last connect attempt failed, kept until someone waiting on
    /// `NotifyConnection` takes it (so `profile_enable_websocket` reports the
    /// real error rather than a timeout). Cleared on a successful connect.
    last_connect_error: Option<ATMError>,

    /// Tracks number of next message requests from the SDK
    next_requests: HashMap<u32, oneshot::Sender<WebSocketResponses>>,
    next_requests_list: VecDeque<u32>,

    /// Inbound frames that are handed back **packed** (TSP frames, and every
    /// frame when `skip_unpack_messages` is set) and arrived with nowhere to go.
    ///
    /// These cannot live in [`Self::inbound_cache`], which is keyed by unpacked
    /// DIDComm message id. Without a home of their own they were dropped: the
    /// packed path delivered a frame only if a `Next` request happened to be
    /// outstanding at that instant, or a direct channel was attached. A polling
    /// consumer (`live_stream_next_frame`) leaves microsecond-wide gaps between
    /// one poll returning and the next being registered, and a frame landing in
    /// that gap was gone — the send succeeded, the mediator delivered, and the
    /// consumer waited forever. Queue them here instead and let the next `Next`
    /// drain the queue.
    ///
    /// Bounded by the same count/byte limits as [`Self::inbound_cache`], and
    /// with the same policy: when it fills, the socket-read arm of the select
    /// loop stops reading (backpressure) rather than the cache discarding
    /// anything. See [`Self::packed_cache_is_full`].
    packed_cache: VecDeque<String>,

    /// Running total of `packed_cache`'s payload bytes, so fullness can be
    /// judged without walking the queue.
    packed_cache_bytes: u64,

    /// Latched when `packed_cache` exceeds either limit; cleared once the
    /// consumer has drained it back under both. Mirrors `MessageCache`'s
    /// `cache_full` so the two caches behave identically.
    packed_cache_full: bool,

    /// Skip calling toggle_live_delivery during connection setup
    skip_toggle_live_delivery: bool,

    /// Skip unpacking messages - return them as packed strings instead
    skip_unpack_messages: bool,

    /// When the last Text/Binary frame arrived, or the socket connected —
    /// whichever is later. Drives the receive-leg probe; see
    /// [`super::receive_leg::probe_step`].
    last_data_frame_at: tokio::time::Instant,

    /// The outstanding receive-leg probe: its message id and when it was
    /// written. Cleared by any inbound data frame.
    probe: Option<(String, tokio::time::Instant)>,

    /// Ids of the transport's own recent pickup requests (receive-leg probes
    /// and resync redeliveries), so their answers can be recognised and
    /// consumed here rather than handed to the application. Bounded
    /// ([`OWN_REQUEST_IDS`]).
    own_request_ids: VecDeque<String>,

    /// Redelivery owed on the mediator's resync signal. See
    /// [`Self::redeliver_on_resync`].
    resync: Resync,
    /// Redelivery for kept frames without a copy. See
    /// [`Self::redeliver_ready`].
    kept_redelivery: KeptRedelivery,

    /// The request for live delivery on this socket, until the mediator
    /// confirms it. See [`Self::ask_for_live_delivery_again`].
    live_request: LiveRequest,

    /// When the caches last went from empty to holding frames.
    held_since: Option<tokio::time::Instant>,

    /// When a consumer last took a frame.
    last_take_at: Option<tokio::time::Instant>,

    /// The current receive-leg health, and where it is published.
    health: ReceiveHealth,
    health_tx: watch::Sender<ReceiveHealth>,

    /// Re-falsifiable connection-state signal. A transition is published on
    /// every successful (re)connect (`Connected`) and every drop
    /// (`Disconnected`), so observers see live connectivity rather than a
    /// boot-time latch. The matching `Receiver` is handed to the caller by
    /// `start`/`start_with_options` and stored on the `Mediator`.
    conn_state_tx: watch::Sender<ConnState>,

    /// Set on a DID-multiplexing connection: where its `ready` and events go.
    mux: Option<crate::protocols::mux::MuxSides>,
}

/// WebSocket Commands
pub(crate) enum WebSocketCommands {
    /// Stop the WebSocket Connection and shutdown the task
    Stop,

    /// Ask to be told when the socket is up: `Ok(())` at once if connected, or
    /// when the next connect attempt succeeds. If an attempt fails first (or
    /// one already failed and nobody has been told), `Err` with that attempt's
    /// error, typed as the connect produced it (e.g. `ATMError::HttpStatus`
    /// for a refused upgrade). The transport keeps retrying either way.
    NotifyConnection(oneshot::Sender<Result<(), ATMError>>),

    /// Send a message to the mediator. The `oneshot` reports the ACTUAL write
    /// result: `Ok(())` once the frame is written to the socket, `Err(reason)`
    /// if the socket is disconnected (reconnect window) or the write fails — so
    /// the caller never sees success for a frame that was not transmitted (R1.1).
    SendMessage(String, oneshot::Sender<Result<(), String>>),

    /// Get Next Message (will intercept before the InbOundChannel)
    /// U32: Unique ID for this request
    Next(u32, oneshot::Sender<WebSocketResponses>),

    /// Cancel this Next request
    CancelNext(u32),

    /// Get a specific message from the cache - will only respond if the message is found
    GetMessage(String, oneshot::Sender<WebSocketResponses>),

    /// If SDK timesout, then cancel the GetMessage request
    CancelGetMessage(String),

    /// The application is turning live delivery off itself: stop asking for it.
    LiveDeliveryOff,

    /// Drop the current socket and connect again at once (no backoff). See
    /// [`crate::profiles::ATMProfile::reconnect_websocket`].
    Reconnect,
}

impl WebSocketTransport {
    /// Creates a new WebSocketTransport instance, it auto starts the websocket connection
    /// Returns a Future JoinHandle for this task and a Sender for sending commands to the task
    pub(crate) async fn start(
        profile: Arc<ATMProfile>,
        shared: Arc<SharedState>,
        direct_channel: Option<mpsc::Sender<WebSocketResponses>>,
    ) -> (
        JoinHandle<()>,
        Sender<WebSocketCommands>,
        watch::Receiver<ConnState>,
    ) {
        Self::start_with_options(profile, shared, direct_channel, false, false).await
    }

    /// Start a DID-multiplexing connection (`didcomm-mux`).
    pub(crate) async fn start_mux(
        profile: Arc<ATMProfile>,
        shared: Arc<SharedState>,
        direct_channel: Option<mpsc::Sender<WebSocketResponses>>,
    ) -> (
        JoinHandle<()>,
        Sender<WebSocketCommands>,
        watch::Receiver<ConnState>,
    ) {
        Self::start_inner(profile, shared, direct_channel, false, false, true).await
    }

    pub(crate) async fn start_with_options(
        profile: Arc<ATMProfile>,
        shared: Arc<SharedState>,
        direct_channel: Option<mpsc::Sender<WebSocketResponses>>,
        skip_toggle_live_delivery: bool,
        skip_unpack_messages: bool,
    ) -> (
        JoinHandle<()>,
        Sender<WebSocketCommands>,
        watch::Receiver<ConnState>,
    ) {
        Self::start_inner(
            profile,
            shared,
            direct_channel,
            skip_toggle_live_delivery,
            skip_unpack_messages,
            false,
        )
        .await
    }

    async fn start_inner(
        profile: Arc<ATMProfile>,
        shared: Arc<SharedState>,
        direct_channel: Option<mpsc::Sender<WebSocketResponses>>,
        skip_toggle_live_delivery: bool,
        skip_unpack_messages: bool,
        mux: bool,
    ) -> (
        JoinHandle<()>,
        Sender<WebSocketCommands>,
        watch::Receiver<ConnState>,
    ) {
        // Install the mux receive side before the task can publish to it.
        let mux_sides = if mux {
            let (ready_tx, ready_rx) = watch::channel(None);
            let (members_tx, members_rx) = watch::channel(Default::default());
            let (events_tx, _) = broadcast::channel(crate::protocols::mux::MUX_EVENT_CAPACITY);
            let (notices_tx, _) = broadcast::channel(crate::protocols::mux::MUX_EVENT_CAPACITY);
            let mut mediator_did = String::new();
            if let Some(mediator) = profile.inner.mediator.as_ref().as_ref() {
                mediator_did = mediator.did.clone();
                mediator
                    .mux
                    .write()
                    .await
                    .replace(crate::protocols::mux::MuxHandles {
                        ready_rx,
                        members_rx,
                        events_tx: events_tx.clone(),
                        notices_tx: notices_tx.clone(),
                    });
            }
            Some(crate::protocols::mux::MuxSides {
                ready_tx,
                members_tx,
                events_tx,
                notices_tx,
                mediator_did,
                principal_did: profile.inner.did.clone(),
            })
        } else {
            None
        };
        let (task_tx, mut task_rx) = mpsc::channel::<WebSocketCommands>(32);
        let (conn_state_tx, conn_state_rx) = watch::channel(ConnState::Connecting);
        let (health_tx, health_rx) = watch::channel(ReceiveHealth::default());
        // Install the receive-health view before the task can publish to it, so
        // a caller that reads it right after `start` never sees `None`.
        if let Some(mediator) = profile.inner.mediator.as_ref().as_ref() {
            mediator
                .ws_receive_health_rx
                .write()
                .await
                .replace(health_rx);
        }
        let handle = tokio::spawn(async move {
            let mut websocket = WebSocketTransport::new(
                profile,
                shared,
                direct_channel,
                skip_toggle_live_delivery,
                skip_unpack_messages,
                conn_state_tx,
                health_tx,
            );
            websocket.mux = mux_sides;
            websocket.run(&mut task_rx).await;
        });
        (handle, task_tx, conn_state_rx)
    }

    fn new(
        profile: Arc<ATMProfile>,
        shared: Arc<SharedState>,
        direct_channel: Option<mpsc::Sender<WebSocketResponses>>,
        skip_toggle_live_delivery: bool,
        skip_unpack_messages: bool,
        conn_state_tx: watch::Sender<ConnState>,
        health_tx: watch::Sender<ReceiveHealth>,
    ) -> Self {
        WebSocketTransport {
            inbound_cache: MessageCache::new(
                shared.config.fetch_cache_limit_count,
                shared.config.fetch_cache_limit_bytes,
            ),
            profile,
            shared,
            web_socket: None,
            connect_delay_timer: None,
            connect_delay: 0,
            awaiting_pong: false,
            connected_at: None,
            access_expires_at: None,
            direct_channel,
            last_connect_error: None,
            next_requests: HashMap::new(),
            next_requests_list: VecDeque::new(),
            packed_cache: VecDeque::new(),
            packed_cache_bytes: 0,
            packed_cache_full: false,
            skip_toggle_live_delivery,
            skip_unpack_messages,
            last_data_frame_at: tokio::time::Instant::now(),
            probe: None,
            own_request_ids: VecDeque::new(),
            resync: Resync::default(),
            kept_redelivery: KeptRedelivery::default(),
            live_request: LiveRequest::default(),
            held_since: None,
            last_take_at: None,
            health: ReceiveHealth::default(),
            health_tx,
            conn_state_tx,
            mux: None,
        }
    }

    /// Starts the WebSocket Connection and management to the mediator
    async fn run(&mut self, task_rx: &mut Receiver<WebSocketCommands>) {
        let _span = span!(Level::DEBUG, "websocket_run", profile = %self.profile.inner.alias);

        async move {
            // ATM utility for this connection
            let atm = ATM {
                inner: self.shared.clone(),
            };

            // Ping the mediator every `WATCHDOG_INTERVAL` — see `new_watchdog`
            // for why ticks missed while disconnected are never replayed.
            let mut watchdog = new_watchdog();

            // Frames left at the mediator because they could not be read yet.
            let mut documents = self.shared.kept.documents.subscribe();
            if let Ok((did, mediator)) = self.profile.dids() {
                self.shared.kept.set_mediator(did, mediator);
            }
            let mut keys_loaded = self.shared.kept.subscribe(&self.profile.inner.did);
            let mut kept_check = tokio::time::interval(KEPT_CHECK_INTERVAL);
            kept_check.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut kept_retried_at = tokio::time::Instant::now();
            let mut kept_redelivered_at = kept_retried_at;

            let mut notify_connection: Option<oneshot::Sender<Result<(), ATMError>>> = None;

            // Armed on each successful connect; drives a proactive token
            // refresh + reconnect before the mediator closes the socket at
            // access-token expiry.
            let mut refresh_deadline: Option<tokio::time::Instant> = None;

            // Commands that came in during a connect attempt.
            let mut deferred: VecDeque<WebSocketCommands> = VecDeque::new();

            loop {
                self.note_deleted();
                let resync_at = self.resync.due_at(tokio::time::Instant::now());
                let ask_again_at = self.live_request.due_at();
                if self.web_socket.is_none() && self.connect_delay_timer.is_none() {
                    debug!("WebSocket not connected, starting connection attempt in {} seconds", self.connect_delay);
                    if self.connect_delay == 0 {
                        // Tick immediately
                        self.connect_delay_timer = Some(tokio::time::interval(Duration::from_secs(1)));
                    } else {
                        // Apply ±15% jitter so many clients disconnected at
                        // once don't reconnect in lock-step (thundering herd).
                        let delay = jittered_backoff(self.connect_delay);
                        self.connect_delay_timer = Some(tokio::time::interval_at(
                            tokio::time::Instant::now() + delay,
                            delay,
                        ));
                    }
                }

                select! {
                    Some(_) = WebSocketTransport::conditional_reconnect_delay(&mut self.connect_delay_timer), if self.web_socket.is_none() => {
                        debug!("Attempt to reconnect");
                        let Some(attempt) = self.connect_unless_stopped(&atm, task_rx, &mut deferred).await else {
                            debug!("Stopped while connecting");
                            break;
                        };
                        match attempt {
                            Ok(web_socket) => {
                                self.web_socket = Some(web_socket);
                                self.last_connect_error = None;
                            }
                            Err(e) => {
                                // Hand the failure to whoever is waiting for this
                                // connection, typed as it came, or keep it for the
                                // next one to ask. Retrying carries on regardless.
                                match notify_connection.take() {
                                    Some(waiter) => {
                                        let _ = waiter.send(Err(e));
                                    }
                                    None => self.last_connect_error = Some(e),
                                }
                            }
                        }
                        if self.web_socket.is_some() {
                            // Single success site for the first connect AND every
                            // reconnect — publish the live connection signal here.
                            let _ = self.conn_state_tx.send(ConnState::Connected);
                            // A fresh socket starts its silence clock now, with
                            // no probe out: the connect itself re-enabled live
                            // delivery, which is what a probe would have asked.
                            self.last_data_frame_at = tokio::time::Instant::now();
                            self.probe = None;
                            // And its heartbeat: nothing the last socket left
                            // on the timer may judge this one.
                            rearm_watchdog(&mut watchdog);
                            // Arm the proactive-refresh timer for this socket.
                            refresh_deadline = self.refresh_deadline();
                            // The connect's own live-delivery change redelivers
                            // the inbox, which covers any resync still owed.
                            self.resync.clear();
                            if let Some(waiter) = notify_connection.take() {
                                let _ = waiter.send(Ok(()));
                            }
                        }
                    },
                    Some(_) = Self::conditional_refresh(refresh_deadline), if self.web_socket.is_some() => {
                        debug!("Access token nearing expiry; refreshing and reconnecting");
                        refresh_deadline = None; // re-armed on the next connect
                        if let Ok((profile_did, mediator_did)) = self.profile.dids() {
                            // Mint a fresh access token via the refresh-token
                            // flow (mediator re-checks the DID is still allowed
                            // to connect) so the reconnect below carries a token
                            // good for another full lifetime.
                            if let Err(e) = self
                                .shared
                                .tdk_common
                                .authentication()
                                .refresh(profile_did.to_string(), mediator_did.to_string())
                                .await
                            {
                                warn!("Proactive token refresh failed ({e}); reconnecting to re-authenticate");
                            }
                        }
                        // Reconnect immediately (no backoff) so the new socket
                        // uses the fresh token before the old one expires.
                        if let Some(web_socket) = self.web_socket.as_mut() {
                            close_bounded(web_socket).await;
                        }
                        self.drop_socket_for_token_refresh();
                    },
                    // A redelivery owed on the mediator's resync signal, once
                    // the floor allows. Not while reads are paused: then the
                    // congestion is ours, and re-pushing the inbox into it
                    // would only raise the signal again. Reads resuming
                    // re-enables this arm, and the redelivery is still owed.
                    Some(_) = Self::conditional_refresh(resync_at), if self.web_socket.is_some() && !self.inbound_cache.is_full() && !self.packed_cache_is_full() => {
                        self.redeliver_on_resync(&atm).await;
                    },
                    // The mediator refused the request for live delivery, or
                    // has not answered it. Not while reads are paused: the
                    // answer may be among what is not being read.
                    Some(_) = Self::conditional_refresh(ask_again_at), if self.web_socket.is_some() && !self.inbound_cache.is_full() && !self.packed_cache_is_full() => {
                        self.ask_for_live_delivery_again(&atm).await;
                    },
                    // A document that kept frames wait for is there, or could
                    // not be had.
                    Ok(()) = documents.changed(), if !self.inbound_cache.is_full() && !self.packed_cache_is_full() => {
                        if !self.offer_kept(&atm, |ws, id| ws.shared.kept.documents.due(id)).await {
                            documents.mark_changed();
                        }
                        self.redeliver_ready();
                        self.publish_kept();
                    },
                    Ok(()) = keys_loaded.changed(), if !self.inbound_cache.is_full() && !self.packed_cache_is_full() => {
                        self.retry_kept(&atm).await;
                        self.owe_kept_redelivery();
                        kept_redelivered_at = tokio::time::Instant::now();
                    },
                    _ = kept_check.tick() => {
                        self.shared.look_for_awaited_keys(&self.profile.inner.did).await;
                        if kept_retried_at.elapsed() >= KEPT_RETRY_INTERVAL {
                            kept_retried_at = tokio::time::Instant::now();
                            self.retry_kept(&atm).await;
                        }
                        if kept_redelivered_at.elapsed() >= KEPT_REDELIVERY_INTERVAL {
                            kept_redelivered_at = tokio::time::Instant::now();
                            self.owe_kept_redelivery();
                        }
                        self.redeliver_ready();
                        self.tend_documents(&atm);
                        self.publish_kept();
                    },
                    _ = watchdog.tick(), if self.web_socket.is_some() => {
                        let reads_paused =
                            self.inbound_cache.is_full() || self.packed_cache_is_full();
                        let dead = match watchdog_step(self.awaiting_pong, reads_paused) {
                            WatchdogStep::Wait => false,
                            WatchdogStep::Dead => {
                                warn!("Missed Pong, closing connection");
                                true
                            }
                            WatchdogStep::Ping => match self.web_socket.as_mut() {
                                Some(web_socket) => {
                                    // `awaiting_pong` used to be cleared here and
                                    // never set, which left the missed-pong check
                                    // above unreachable: a half-open socket was
                                    // never detected. Any inbound frame clears it.
                                    match tokio::time::timeout(
                                        SOCKET_WRITE_TIMEOUT,
                                        web_socket.send(Message::Ping(Bytes::new())),
                                    )
                                    .await
                                    {
                                        Ok(Ok(())) => {
                                            self.awaiting_pong = true;
                                            false
                                        }
                                        Ok(Err(e)) => {
                                            warn!("WebSocket ping failed ({e}); closing connection");
                                            true
                                        }
                                        Err(_) => {
                                            warn!("WebSocket ping could not be written; closing connection");
                                            true
                                        }
                                    }
                                }
                                None => false,
                            },
                        };
                        if dead {
                            if let Some(web_socket) = self.web_socket.as_mut() {
                                close_bounded(web_socket).await;
                            }
                            self.web_socket = None;
                            self.awaiting_pong = false;
                            self.fail_pending_requests();
                            self.on_disconnected();
                        } else {
                            self.check_receive_leg(&atm).await;
                        }
                    },
                    cmd = Self::next_command(&mut deferred, task_rx) => {
                        match cmd {
                            Some(WebSocketCommands::NotifyConnection(sender)) => {
                                if self.web_socket.is_some() {
                                    let _ = sender.send(Ok(()));
                                } else if let Some(e) = self.last_connect_error.take() {
                                    // An attempt already failed before anyone asked.
                                    let _ = sender.send(Err(e));
                                } else {
                                    notify_connection = Some(sender);
                                }
                            },
                            Some(WebSocketCommands::SendMessage(msg, reply)) => {
                                let result = if reply.is_closed() {
                                    // The caller stopped waiting (`SEND_CONFIRM_TIMEOUT`)
                                    // and was told the frame was not transmitted. Keep
                                    // that true: do not write it now.
                                    debug!("SendMessage caller gone before the write; not transmitted");
                                    Err("the sender stopped waiting".to_string())
                                } else if self.web_socket.is_some() {
                                    debug!("Sending message to websocket");
                                    self.write_frame(Message::text(msg)).await
                                } else {
                                    // The socket is `None` for the whole reconnect
                                    // window — the frame was NOT transmitted. Report
                                    // the failure instead of silently dropping it and
                                    // letting the caller believe it was sent (R1.1).
                                    warn!("SendMessage while websocket disconnected; not transmitted");
                                    Err("websocket is not connected".to_string())
                                };
                                let _ = reply.send(result);
                            },
                            Some(WebSocketCommands::Stop) => {
                                debug!("Stopping WebSocket connection");
                                if let Some(web_socket) = self.web_socket.as_mut() {
                                    close_bounded(web_socket).await;
                                }
                                break;
                            },
                            Some(WebSocketCommands::Next(id, sender)) => {
                                debug!("Next message requested");
                                // Packed frames first: they are strictly older than
                                // anything a later poll could produce, and they have no
                                // other way out — the DIDComm cache is keyed by unpacked
                                // message id and cannot hold them.
                                // A `Next` is the consumer showing up, whether or
                                // not there is anything to take.
                                self.last_take_at = Some(tokio::time::Instant::now());
                                if let Some(packed) = self.pop_packed() {
                                    debug!("Serving packed message from cache");
                                    let _ = sender.send(WebSocketResponses::PackedMessageReceived(Box::new(packed)));
                                } else if let Some((message, metadata)) = self.inbound_cache.next() {
                                    let _ = sender.send(WebSocketResponses::MessageReceived(Box::new(message), Box::new(metadata)));
                                } else {
                                    self.next_requests.insert(id, sender);
                                    self.next_requests_list.push_back(id);
                                }
                            },
                            Some(WebSocketCommands::CancelNext(id)) => {
                                debug!("Next message cancelled");
                                self.next_requests.remove(&id);
                                self.next_requests_list.retain(|&x| x != id);

                            },
                            Some(WebSocketCommands::GetMessage(id, sender)) => {
                                self.last_take_at = Some(tokio::time::Instant::now());
                                if let Some((sender, message, metadata)) = self.inbound_cache.get_or_add_wanted(&id, sender) {
                                    debug!("Message found in cache");
                                    let _ = sender.send(WebSocketResponses::MessageReceived(Box::new(message), Box::new(metadata)));
                                } else {
                                    debug!("Message ({}) not found in cache, added to wanted list", id);
                                }
                            }
                            Some(WebSocketCommands::LiveDeliveryOff) => self.live_request.clear(),
                            Some(WebSocketCommands::Reconnect) => {
                                debug!("Reconnect requested");
                                if let Some(web_socket) = self.web_socket.as_mut() {
                                    close_bounded(web_socket).await;
                                }
                                self.web_socket = None;
                                self.awaiting_pong = false;
                                self.fail_pending_requests();
                                // Asked for, not a failure: immediate retry, and
                                // the fresh socket earns its own stability.
                                self.connected_at = None;
                                self.connect_delay = 0;
                                self.connect_delay_timer = None;
                            }
                            Some(WebSocketCommands::CancelGetMessage(id)) => {
                                // Drop the registration so a reply that arrives
                                // later is not handed to a receiver nobody holds.
                                self.inbound_cache.wanted_list.remove(&id);
                                debug!("Get message cancelled");
                            }
                            None => break,
                        }
                    },
                    // Read only while BOTH inbound queues have room. The packed
                    // queue was previously outside this guard, which left
                    // discarding a frame as the only way to honour its bound —
                    // unrecoverable, since delete-on-send means the mediator no
                    // longer holds it. One policy for both caches: stop reading,
                    // never discard.
                    Some(msg) = WebSocketTransport::conditional_websocket(&mut self.web_socket), if !self.inbound_cache.is_full() && !self.packed_cache_is_full() => {
                        self.handle_inbound_message(&atm, msg).await;
                    }
                    // Frames that went to the caches because the direct channel
                    // was full move to it, oldest first, as it makes room. Without
                    // this a consumer of only the direct channel would never see
                    // them, and the full caches would pause reading for good.
                    Some(permit) = WebSocketTransport::direct_channel_room(self.direct_channel.clone()), if self.held_frames() > 0 => {
                        if let Some(packed) = self.pop_packed() {
                            permit.send(WebSocketResponses::PackedMessageReceived(Box::new(packed)));
                        } else if let Some((message, metadata)) = self.inbound_cache.next() {
                            permit.send(WebSocketResponses::MessageReceived(Box::new(message), Box::new(metadata)));
                        }
                        self.last_take_at = Some(tokio::time::Instant::now());
                    }
                }
                self.track_held_frames();
            }
            debug!("WebSocket connection stopped");
        }
        .instrument(_span)
        .await;
    }

    /// Run one connect attempt, giving it up at once on `Stop`.
    ///
    /// An attempt can take as long as authentication and the upgrade do. When
    /// `Stop` waited for it, a transport that had been stopped still opened its
    /// socket, and the mediator closed the one its replacement had just opened
    /// for the same DID. Other commands wait in `deferred` until the attempt
    /// is over, as they waited in the channel.
    ///
    /// `None` when the transport was stopped, or nobody can command it any more.
    async fn connect_unless_stopped(
        &mut self,
        atm: &ATM,
        task_rx: &mut Receiver<WebSocketCommands>,
        deferred: &mut VecDeque<WebSocketCommands>,
    ) -> Option<Result<WebSocket, ATMError>> {
        let attempt = self._handle_connection(atm);
        tokio::pin!(attempt);
        loop {
            select! {
                result = &mut attempt => return Some(result),
                cmd = task_rx.recv(), if deferred.len() < DEFERRED_COMMANDS => match cmd {
                    Some(WebSocketCommands::Stop) | None => return None,
                    Some(cmd) => deferred.push_back(cmd),
                },
            }
        }
    }

    /// The next command: first those that came in during a connect attempt.
    async fn next_command(
        deferred: &mut VecDeque<WebSocketCommands>,
        task_rx: &mut Receiver<WebSocketCommands>,
    ) -> Option<WebSocketCommands> {
        match deferred.pop_front() {
            Some(cmd) => Some(cmd),
            None => task_rx.recv().await,
        }
    }

    // Helper function that conditionally checks if the websocket is connected
    // Allows the use of an Option on the select! macro in the main loop
    async fn conditional_websocket(
        web_socket: &mut Option<WebSocket>,
    ) -> Option<
        Result<tokio_tungstenite::tungstenite::Message, tokio_tungstenite::tungstenite::Error>,
    > {
        if let Some(ws) = web_socket.as_mut() {
            ws.next().await
        } else {
            None
        }
    }

    // Resolves with a slot in the direct channel once it has room. `None` when
    // there is no direct channel or its receiver is gone, which disables the
    // `select!` arm for that turn.
    async fn direct_channel_room(
        channel: Option<mpsc::Sender<WebSocketResponses>>,
    ) -> Option<mpsc::OwnedPermit<WebSocketResponses>> {
        channel?.reserve_owned().await.ok()
    }

    // Helper function that conditionally checks if reconnecting is needed
    // Allows the use of an Option on the select! macro in the main loop
    async fn conditional_reconnect_delay(delay: &mut Option<Interval>) -> Option<()> {
        if let Some(delay) = delay.as_mut() {
            delay.tick().await;
            Some(())
        } else {
            None
        }
    }

    /// Proactive token-refresh deadline for the freshly-connected socket:
    /// fire at ~80% of the access token's remaining lifetime, leaving the
    /// last ~20% as budget to refresh the token and reconnect *before* the
    /// mediator force-closes the socket at expiry. `None` if expiry is unknown.
    fn refresh_deadline(&self) -> Option<tokio::time::Instant> {
        let expires_at = self.access_expires_at?;
        // Wall-clock TTL read goes through the injected clock; the deadline
        // itself is still scheduled on the tokio monotonic timer below.
        let now = self.shared.config.clock().unix_secs();
        let ttl = expires_at.saturating_sub(now);
        Some(tokio::time::Instant::now() + Duration::from_secs(refresh_after_secs(ttl)))
    }

    // Sleeps until the proactive-refresh deadline, if one is armed. Mirrors the
    // other `conditional_*` helpers so the `select!` branch simply never fires
    // when no deadline is set.
    async fn conditional_refresh(deadline: Option<tokio::time::Instant>) -> Option<()> {
        if let Some(deadline) = deadline {
            tokio::time::sleep_until(deadline).await;
            Some(())
        } else {
            None
        }
    }

    // Handles the inbound messages from the websocket
    async fn handle_inbound_message(
        &mut self,
        atm: &ATM,
        inbound: Result<Message, tokio_tungstenite::tungstenite::Error>,
    ) {
        // Any frame from the peer proves the socket is alive, not only a pong —
        // a mediator busy streaming may answer the ping behind its messages.
        if inbound.is_ok() {
            self.awaiting_pong = false;
        }
        // A data frame is evidence the mediator is delivering to this socket —
        // stronger than a pong, which only proves the socket. It answers any
        // outstanding receive-leg probe.
        if matches!(inbound, Ok(Message::Text(_) | Message::Binary(_))) {
            self.last_data_frame_at = tokio::time::Instant::now();
            if self.probe.take().is_some() {
                debug!("Receive-leg probe answered");
            }
            self.health.last_data_frame_at = Some(self.shared.config.clock().unix_secs());
            self.health.probe_outstanding_since = None;
            self.publish_health();
        }
        match inbound {
            Ok(ws_msg) => match ws_msg {
                Message::Text(text) => {
                    debug!("Received inbound text message",);
                    self.process_inbound_didcomm_message(atm, text.to_string())
                        .await;
                }
                Message::Binary(data) => {
                    warn!("Received inbound binary message");
                    self.process_inbound_didcomm_message(
                        atm,
                        String::from_utf8_lossy(&data).to_string(),
                    )
                    .await;
                }
                Message::Ping(data) => {
                    debug!("Received ping message, sending pong");
                    if self.web_socket.is_some()
                        && let Err(e) = self.write_frame(Message::Pong(data)).await
                    {
                        warn!("Could not answer the mediator's ping ({e})");
                    }
                }
                Message::Pong(_) => {
                    debug!("Received pong message");
                    self.awaiting_pong = false;
                }
                Message::Close(frame) => {
                    // The close frame is the mediator's only chance to say WHY,
                    // and discarding it (this arm was `Close(_)`) is what made a
                    // refused duplicate connection indistinguishable from a
                    // network fault: the socket simply vanished, the loop
                    // reconnected, and the pair looped. The mediator now states
                    // a distinct reason per cause, so surface it.
                    //
                    // WARN, not DEBUG: a server that closed us deliberately is
                    // the one disconnect an operator needs to see, and the
                    // reason text is the difference between "check your network"
                    // and "you have this open twice".
                    match &frame {
                        Some(frame) => warn!(
                            code = u16::from(frame.code),
                            reason = %frame.reason,
                            "WebSocket closed by the mediator"
                        ),
                        None => {
                            warn!("WebSocket closed by the mediator with no reason given")
                        }
                    }
                    self.web_socket = None;
                    self.fail_pending_requests();
                    self.on_disconnected();
                }
                _ => {
                    warn!("Received unknown message type: {:?}", ws_msg);
                }
            },
            Err(tokio_tungstenite::tungstenite::Error::Protocol(
                ProtocolError::ResetWithoutClosingHandshake,
            )) => {
                // Connection Dropped
                warn!("WebSocket connection dropped");
                self.web_socket = None;
                self.fail_pending_requests();
                self.on_disconnected();
            }
            Err(e) => {
                error!("Generic websocket error: {:?}", e);
                self.web_socket = None;
                self.fail_pending_requests();
                self.on_disconnected();
            }
        }
    }

    /// Write one frame to the current socket within [`SOCKET_WRITE_TIMEOUT`].
    ///
    /// The write runs inline on the transport task, so an unbounded one on a
    /// half-open socket whose send buffer is full parked the whole task — the
    /// watchdog that would have noticed the dead socket included. A write that
    /// fails or times out means the socket is unusable: it is dropped as a
    /// disconnect (waiters failed, `Disconnected` published, reconnect
    /// scheduled) rather than left for later sends to fail against.
    async fn write_frame(&mut self, frame: Message) -> Result<(), String> {
        let Some(web_socket) = self.web_socket.as_mut() else {
            return Err("websocket is not connected".to_string());
        };
        let reason = match tokio::time::timeout(SOCKET_WRITE_TIMEOUT, web_socket.send(frame)).await
        {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => format!("websocket write failed: {e}"),
            Err(_) => format!("websocket write did not complete within {SOCKET_WRITE_TIMEOUT:?}"),
        };
        error!("{reason}; dropping the connection");
        self.drop_dead_socket();
        Err(reason)
    }

    /// Give up on a socket that can no longer be written: no close handshake
    /// (it would only wait on the same stuck write), just a disconnect.
    fn drop_dead_socket(&mut self) {
        self.web_socket = None;
        self.awaiting_pong = false;
        self.fail_pending_requests();
        self.on_disconnected();
    }

    /// Queue a packed frame, updating the byte total and the full latch.
    fn push_packed(&mut self, message: String) {
        self.packed_cache_bytes += message.len() as u64;
        self.packed_cache.push_back(message);
        if self.packed_cache.len() as u32 > self.shared.config.fetch_cache_limit_count
            || self.packed_cache_bytes > self.shared.config.fetch_cache_limit_bytes
        {
            self.packed_cache_full = true;
        }
        debug!(
            "Cached packed message ({} queued, {} bytes)",
            self.packed_cache.len(),
            self.packed_cache_bytes
        );
    }

    /// Take the oldest queued packed frame, clearing the full latch once the
    /// queue is back under both limits.
    fn pop_packed(&mut self) -> Option<String> {
        let message = self.packed_cache.pop_front()?;
        self.packed_cache_bytes = self.packed_cache_bytes.saturating_sub(message.len() as u64);
        if self.packed_cache_full
            && (self.packed_cache.len() as u32) <= self.shared.config.fetch_cache_limit_count
            && self.packed_cache_bytes <= self.shared.config.fetch_cache_limit_bytes
        {
            self.packed_cache_full = false;
        }
        Some(message)
    }

    /// Whether the packed queue has hit its limits and the socket should stop
    /// being read until the consumer catches up.
    fn packed_cache_is_full(&self) -> bool {
        self.packed_cache_full
    }

    async fn process_inbound_didcomm_message(&mut self, atm: &ATM, message: String) {
        debug!("Received text message ({})", message);

        // A TSP message can't be DIDComm-unpacked. The live-stream frame is
        // self-describing (CESR qb64), so sniff it and deliver TSP frames packed
        // — the consumer unpacks them via `atm.tsp()`. Without this a TSP frame
        // would fail the DIDComm `unpack` below and be silently dropped.
        //
        // Classification is **not** gated on the `tsp` feature, and that is
        // load-bearing. It used to be, which meant a build without the feature
        // did not merely fail to handle a TSP frame — it failed to *recognise*
        // one, sent it to the DIDComm unpacker, and surfaced the whole thing as
        // `Cannot parse message as JSON ... invalid number at line 1 column 2`
        // (CESR qb64 opens with `-`). That named neither TSP nor the missing
        // feature, and it short-circuited the two `cfg(not(feature = "tsp"))`
        // warnings written for this exact case: both sit *downstream* of
        // classification, so gating classification made them unreachable.
        //
        // Recognising a frame needs one byte; only unpacking needs the TSP
        // stack. Every consumer path already handles a packed frame it did not
        // ask for — the DIDComm-only streams warn by name and delete it (no
        // redelivery loop), and `transport_adapter::tsp_to_inbound`'s non-`tsp`
        // arm now actually runs and says what arrived and why it can't be read.
        // If skip_unpack_messages is true, send the packed message directly
        if deliver_packed(self.skip_unpack_messages, &message) {
            let (kept, did) = (&self.shared.kept, &self.profile.inner.did);
            if kept.any(did) {
                kept.hand_over(did, &sha256::digest(&message));
            }
            // A packed frame has exactly three possible homes, tried in order:
            // an outstanding `Next` request, the direct channel, or the packed
            // cache. It must reach one of them — every arm that gives up on the
            // frame has to hand it to the next arm rather than let it fall off
            // the end, which is how these frames used to vanish.
            let mut message = message;

            // 1. Outstanding `Next` requests. A waiter whose receiver has gone
            //    away (its poll timed out between our `pop_front` and this
            //    `send`) hands the frame back, so we try the next waiter rather
            //    than losing it to a race we just lost.
            while let Some(next_request) = self.next_requests_list.pop_front() {
                let Some(sender) = self.next_requests.remove(&next_request) else {
                    error!(
                        "Next message requestor ({next_request}) not found - bug in the SDK - trying the next waiter"
                    );
                    continue;
                };
                match sender.send(WebSocketResponses::PackedMessageReceived(Box::new(message))) {
                    Ok(()) => {
                        debug!("Next message found, sending to requestor packed");
                        self.last_take_at = Some(tokio::time::Instant::now());
                        return;
                    }
                    Err(WebSocketResponses::PackedMessageReceived(returned)) => {
                        debug!("Next requestor ({next_request}) is gone; re-homing the frame");
                        message = *returned;
                    }
                    // `send` returns the value we passed, which is the variant
                    // constructed one line above.
                    Err(_) => unreachable!("oneshot returns the value it was given"),
                }
            }

            // 2. The direct channel, when one is attached and has room. A full
            //    channel (the application is behind) or a closed one hands the
            //    frame back, and it goes to the cache, whose limit pauses
            //    reading: backpressure, never loss.
            if let Some(direct_channel) = self.direct_channel.as_ref() {
                match direct_channel
                    .try_send(WebSocketResponses::PackedMessageReceived(Box::new(message)))
                {
                    Ok(()) => {
                        debug!("Sending message to direct channel packed");
                        self.last_take_at = Some(tokio::time::Instant::now());
                        return;
                    }
                    Err(returned) => {
                        debug!(
                            "Direct channel full or closed ({returned}); caching the packed frame"
                        );
                        let WebSocketResponses::PackedMessageReceived(returned) =
                            returned.into_inner()
                        else {
                            unreachable!("try_send returns the value it was given")
                        };
                        message = *returned;
                    }
                }
            }

            // 3. Cache it for the next `Next`.
            //
            //    Never dropped to make room. This cache exists precisely because
            //    a dropped packed frame is unrecoverable — under delete-on-send
            //    the mediator has already forgotten it — so discarding here to
            //    honour a memory bound would reintroduce the bug in a quieter
            //    form. Instead the queue is allowed to reach its limit and the
            //    socket-read arm stops reading, which is the same backpressure
            //    the DIDComm cache applies. A consumer that has stopped
            //    consuming stalls its own connection rather than silently losing
            //    messages.
            self.push_packed(message);
            return;
        }

        // What the message counts against the cache's byte limit, should it
        // end up there: its size on the wire, as for the packed cache.
        let frame_len = message.len() as u64;
        let unpacked =
            match tokio::time::timeout(UNPACK_TIMEOUT, atm.inner.unpack_queued(&message, None))
                .await
            {
                Ok(result) => result,
                Err(_) => Err(ATMError::TransportError(format!(
                    "unpacking the inbound frame did not complete within {UNPACK_TIMEOUT:?}"
                ))),
            };
        match unpacked {
            Ok((message, metadata)) => {
                let (kept, did) = (&self.shared.kept, &self.profile.inner.did);
                kept.forget(did, &metadata.sha256_hash);
                // The answer to our request for live delivery. The one sent on
                // connect is handed on below, as it always was.
                if message.typ == STATUS_TYPE
                    && let Some(asked) = self.live_request.answered(&message)
                    && asked > 1
                {
                    info!(
                        profile = %self.profile.inner.alias,
                        "the mediator turned live delivery on after {asked} requests"
                    );
                }

                // The answer to our own receive-leg probe, resync redelivery
                // or repeated live-delivery request. Already counted as
                // evidence of delivery when its frame arrived; it is ours, not
                // the application's, and the mediator does not store it, so
                // there is nothing to hand on or delete.
                if message.typ == STATUS_TYPE
                    && message
                        .thid
                        .as_deref()
                        .is_some_and(|thid| self.own_request_ids.iter().any(|id| id == thid))
                {
                    debug!("Consumed the mediator's answer to a pickup request of ours");
                    return;
                }

                // The mediator's resync signal: a live push to this socket it
                // could not queue is waiting in the inbox. Owe a redelivery
                // (see `redeliver_on_resync`), then hand the status on as
                // before: applications that handle it keep working, and it is
                // not stored, so there is nothing to delete.
                if self.resync_signal(&message, &metadata) {
                    debug!(
                        profile = %self.profile.inner.alias,
                        "the mediator reports messages it could not push live; redelivery owed"
                    );
                    self.resync.raise();
                }

                // On a mux connection the mediator's own `mux/event`
                // documents are control traffic for this transport (the
                // `ready` nonce, the member set) and for
                // `ATMProfile::mux_events`, not application messages. They
                // are pushed, never stored, so there is nothing to delete.
                // Only the mediator's count: one from anyone else stays an
                // ordinary message.
                //
                // Both checks verify a Data Integrity proof through the DID
                // resolver, inline on this task, so each is bounded. An event
                // that cannot be verified in time is dropped like one that
                // fails to verify (it is pushed, never stored); a notice that
                // cannot be verified in time stays an ordinary message, as one
                // that fails does.
                if let Some(mux) = &self.mux {
                    let absorbed = tokio::time::timeout(
                        MUX_VERIFY_TIMEOUT,
                        mux.absorb(
                            &crate::protocols::mux::proof_resolver(atm),
                            &message,
                            &metadata,
                        ),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        warn!(
                            "verifying a mux event did not complete within {MUX_VERIFY_TIMEOUT:?}; \
                             ignoring it"
                        );
                        true
                    });
                    if absorbed {
                        return;
                    }
                }
                // Durable notices go to `ATMProfile::mux_notices`, verified,
                // when someone is listening. They stay stored until the
                // application acknowledges them.
                if let Some(mux) = &self.mux {
                    let taken = tokio::time::timeout(
                        MUX_VERIFY_TIMEOUT,
                        mux.take_notice(atm, &message, &metadata.sha256_hash),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        warn!(
                            "verifying a mux notice did not complete within {MUX_VERIFY_TIMEOUT:?}; \
                             passing it on as an ordinary message"
                        );
                        false
                    });
                    if taken {
                        return;
                    }
                }

                // An unpacked message has the same rule as a packed frame above:
                // every home that turns it away hands it to the next, and it ends
                // in the cache rather than falling off the end. Each `send` below
                // used to be `let _ =`. A waiter whose poll had just timed out
                // (its receiver dropped before its cancel reached this task) took
                // the message with it, so a `live_stream_next` loop polling in
                // windows silently lost about one message in twenty, and a
                // `live_stream_get` that gave up a moment early lost its reply for
                // good.
                let (mut message, mut metadata) = (message, metadata);

                // 1. A `live_stream_get` waiting on this thread.
                if let Some(sender) = self.inbound_cache.message_wanted(&message) {
                    match sender.send(WebSocketResponses::MessageReceived(
                        Box::new(message),
                        Box::new(metadata),
                    )) {
                        Ok(()) => {
                            debug!("Message is wanted, sent to requestor");
                            self.last_take_at = Some(tokio::time::Instant::now());
                            return;
                        }
                        Err(WebSocketResponses::MessageReceived(m, md)) => {
                            debug!("Wanted-message requestor is gone; re-homing the message");
                            (message, metadata) = (*m, *md);
                        }
                        Err(_) => unreachable!("oneshot returns the value it was given"),
                    }
                }

                // 2. Outstanding `Next` requests, oldest first. A gone waiter
                //    hands the message back and the next one is tried.
                while let Some(next_request) = self.next_requests_list.pop_front() {
                    let Some(sender) = self.next_requests.remove(&next_request) else {
                        error!(
                            "Next message requestor ({next_request}) not found - bug in the SDK - trying the next waiter"
                        );
                        continue;
                    };
                    match sender.send(WebSocketResponses::MessageReceived(
                        Box::new(message),
                        Box::new(metadata),
                    )) {
                        Ok(()) => {
                            debug!("Next message found, sent to requestor");
                            self.last_take_at = Some(tokio::time::Instant::now());
                            return;
                        }
                        Err(WebSocketResponses::MessageReceived(m, md)) => {
                            debug!(
                                "Next requestor ({next_request}) is gone; re-homing the message"
                            );
                            (message, metadata) = (*m, *md);
                        }
                        Err(_) => unreachable!("oneshot returns the value it was given"),
                    }
                }

                // 3. The direct channel, when one is attached and has room. Full
                //    or closed, the message falls through to the cache, whose
                //    limit pauses reading the socket.
                if let Some(direct_channel) = self.direct_channel.as_ref() {
                    match direct_channel.try_send(WebSocketResponses::MessageReceived(
                        Box::new(message),
                        Box::new(metadata),
                    )) {
                        Ok(()) => {
                            debug!("Sent message to direct channel");
                            self.last_take_at = Some(tokio::time::Instant::now());
                            return;
                        }
                        Err(returned) => {
                            debug!(
                                "Direct channel full or closed ({returned}); caching the message"
                            );
                            let WebSocketResponses::MessageReceived(m, md) = returned.into_inner()
                            else {
                                unreachable!("try_send returns the value it was given")
                            };
                            (message, metadata) = (*m, *md);
                        }
                    }
                }

                // 4. Cache it for the next `Next` / `Get`, counted at the size
                //    it arrived as.
                debug!("Caching message");
                self.inbound_cache.insert(message, metadata, frame_len);
            }
            Err(e) => {
                // The mediator ids a message by `sha256(packed message)` and
                // live-delivers those exact bytes, so `sha256(&message)` is the
                // mediator message id — the id the pickup drain reports, and
                // the one a delete names.
                let id = sha256::digest(&message);
                self.handle_unprocessable(atm, &id, &message, &e);
            }
        }
    }

    /// Decide what happens to an inbound DIDComm frame that could not be
    /// unpacked: delete it from the mediator, or leave it for redelivery.
    ///
    /// # Why it is deleted at all (R1.6)
    ///
    /// R1.6 says ack (delete) only after durable handoff, and this frame was
    /// never handed off. It is deleted anyway, deliberately: it never *can* be
    /// handed off. A mediator keeps a message until its recipient deletes it
    /// and counts it against the **sender's** per-recipient queue
    /// (`limits.queue.peer`, default 50) until then. Left alone, every poison
    /// frame was redelivered on every reconnect and every redelivery request,
    /// and stayed in the sender's quota for its whole lifetime — enough of them
    /// and the sender could no longer reach this DID at all, while this side
    /// logged one error per delivery and looked healthy. The TSP adapter
    /// already deletes undeliverable frames for the same reason, and the pickup
    /// drain already deleted DIDComm ones; only the live stream kept them.
    ///
    /// A transient failure (a resolver or network hiccup, or the unpack timing
    /// out) is **not** treated as poison: the frame stays at the mediator and
    /// is offered again, and is only deleted once it has failed
    /// [`super::receive_leg::TRANSIENT_UNPACK_SIGHTINGS`] times **and** for at
    /// least [`super::receive_leg::TRANSIENT_UNPACK_MIN_AGE`] — a "transient"
    /// failure that repeats for an hour is not transient. A failure for want of
    /// this profile's own keys is never deleted. Only failures known to be a
    /// property of the bytes (undecryptable, a bad signature) are deleted at
    /// once, which is what the pickup drain already did; each deletion is
    /// logged at WARN with what can be read off the envelope.
    /// `with_delete_unprocessable(false)` keeps every frame instead.
    ///
    /// The count, the age and the decision are shared with the pickup drains
    /// ([`crate::messages::kept`]).
    fn handle_unprocessable(&mut self, atm: &ATM, id: &str, raw: &str, err: &ATMError) {
        let did = self.profile.inner.did.clone();
        let kept = &self.shared.kept;
        let verdict = kept.unreadable(&self.shared.config, &did, id, Some(raw), err);
        // Reported when it is first left at the mediator, and before it is
        // deleted, so a consumer can observe or quarantine the frame.
        if verdict != (Verdict::Keep { first: false }) {
            crate::protocols::message_pickup::emit_unprocessable(
                atm,
                Some(id.to_string()),
                raw.to_string(),
                err.to_string(),
            );
        }
        if verdict == Verdict::Drop {
            // Never park the transport task on the deletion handler: a full
            // queue leaves the frame for redelivery, where this runs again.
            if atm.try_delete_message_background(&self.profile, id) {
                let class = classify_unpack_failure(err);
                if matches!(
                    class,
                    UnpackFailure::Permanent | UnpackFailure::PolicyRejected
                ) {
                    let hint = frame_hint(raw);
                    warn!(
                        profile = %self.profile.inner.alias,
                        frame = %id,
                        envelope = hint.envelope,
                        sender = hint.sender.as_deref().unwrap_or("<not named>"),
                        kind = hint.kind.as_deref().unwrap_or("<unknown>"),
                        class = ?class,
                        error = %err,
                        "deleting an inbound message this profile cannot unpack, so it stops being \
                         redelivered and stops counting against its sender's mediator queue"
                    );
                }
                kept.dropped(&did, id);
            } else {
                warn!(
                    profile = %self.profile.inner.alias,
                    frame = %id,
                    "could not queue the deletion of an unprocessable inbound message (deletion \
                     handler busy) — it will be redelivered and tried again"
                );
            }
        }
        self.publish_kept();
    }

    /// Put the counts of unreadable frames, which the pickup drains change
    /// too, into the receive health.
    fn publish_kept(&mut self) {
        let counts = self.shared.kept.counts(&self.profile.inner.did);
        self.health.unprocessable_retained = counts.waiting - counts.untried;
        self.health.unprocessable_retained_total = counts.kept_total;
        self.health.unprocessable_deleted = counts.dropped_total;
        self.publish_health();
    }

    /// Offer the frames that could not be read to this transport again, from
    /// the copies held here: the mediator offers what it stores only when live
    /// delivery is turned on.
    ///
    /// Bounded in time, so that this does not hold up the socket.
    async fn retry_kept(&mut self, atm: &ATM) {
        self.offer_kept(atm, |_, _| true).await;
    }

    /// Offer the kept frames that are `wanted`, by their ids, oldest first.
    /// Whether there was the time and the room for all of them.
    async fn offer_kept(&mut self, atm: &ATM, wanted: impl Fn(&Self, &str) -> bool) -> bool {
        let did = self.profile.inner.did.clone();
        let started = tokio::time::Instant::now();
        for copy in self.shared.kept.copies(&did) {
            let id = sha256::digest(&copy);
            if !wanted(self, &id) {
                continue;
            }
            if started.elapsed() >= KEPT_RETRY_BUDGET
                || self.inbound_cache.is_full()
                || self.packed_cache_is_full()
            {
                return false;
            }
            // Read by a drain, or given up, since the list was made.
            if !self.shared.kept.is_kept(&did, &id) {
                continue;
            }
            // Handed on still packed, it waits for the application, which need
            // not have it twice.
            if deliver_packed(self.skip_unpack_messages, &copy)
                && (self.packed_cache.contains(&copy) || !self.shared.kept.hand_over(&did, &id))
            {
                continue;
            }
            self.process_inbound_didcomm_message(atm, copy).await;
        }
        true
    }

    /// Ask the mediator for the inbox again, when kept frames wait there that
    /// [`Self::retry_kept`] holds no copy of. Under the same settings, and no
    /// more often, than on the mediator's resync signal
    /// ([`Self::redeliver_on_resync`]); otherwise they come with the next
    /// connect.
    fn owe_kept_redelivery(&mut self) {
        if self.may_ask_for_redelivery() && self.shared.kept.has_uncopied(&self.profile.inner.did) {
            self.resync.raise();
        }
    }

    /// Ask for the inbox again when what kept frames without a copy waited for
    /// is there ([`KeptRedelivery`]), or when our mediator's own document is
    /// after it was missing: messages of its may have found no room.
    fn redeliver_ready(&mut self) {
        let kept = &self.shared.kept;
        let mediator = self.profile.dids().ok().map(|(_, mediator)| mediator);
        let returned = mediator.is_some_and(|did| kept.documents.returned(did));
        if !self.may_ask_for_redelivery() {
            return;
        }
        let did = &self.profile.inner.did;
        let now = tokio::time::Instant::now();
        let read = kept.counts(did).read_total;
        if returned || (kept.has_uncopied_ready(did) && self.kept_redelivery.take(now, read)) {
            self.resync.raise();
        }
    }

    fn note_deleted(&mut self) {
        let deleted = self
            .shared
            .kept
            .counts(&self.profile.inner.did)
            .deleted_total;
        self.resync
            .note_deleted(deleted, tokio::time::Instant::now());
    }

    /// Keep the documents ready that reading should not wait for.
    fn tend_documents(&self, atm: &ATM) {
        let mediator = self.profile.dids().ok().map(|(_, mediator)| mediator);
        let resolver = atm.inner.tdk_common.did_resolver();
        self.shared.kept.documents.tend(resolver, mediator);
    }

    /// Whether this transport may turn live delivery off and on to have the
    /// inbox redelivered: it is connected, the application has not turned that
    /// off (`with_inbox_resync`), and does not manage live delivery itself
    /// (`skip_toggle_live_delivery`).
    fn may_ask_for_redelivery(&self) -> bool {
        self.shared.config.inbox_resync()
            && !self.skip_toggle_live_delivery
            && self.web_socket.is_some()
    }

    /// Frames held in the caches, waiting for the application.
    fn held_frames(&self) -> usize {
        self.inbound_cache.len() + self.packed_cache.len()
    }

    /// Keep `held_since` in step with the caches. Run once per loop turn.
    fn track_held_frames(&mut self) {
        let held = self.held_frames();
        match (held, self.held_since) {
            (0, Some(_)) => self.held_since = None,
            (n, None) if n > 0 => self.held_since = Some(tokio::time::Instant::now()),
            _ => {}
        }
        if self.health.held_frames != held as u32 {
            self.health.held_frames = held as u32;
            self.publish_health();
        }
    }

    fn publish_health(&self) {
        self.health_tx.send_if_modified(|current| {
            if *current == self.health {
                false
            } else {
                *current = self.health.clone();
                true
            }
        });
    }

    /// The receive-leg checks, run on each watchdog tick while connected: is
    /// the application still taking frames, and is the mediator still
    /// delivering?
    async fn check_receive_leg(&mut self, atm: &ATM) {
        let now = tokio::time::Instant::now();

        // 1. Consumer stall. Reported, not "fixed" by reconnecting: a reconnect
        //    cannot make an application read, and the mediator's redelivery on
        //    connect would only duplicate frames into the packed cache. The
        //    remedy is in the consumer; the signal is what this layer owes it.
        let held = self.held_frames();
        let stalled = consumer_stalled(
            held,
            self.held_since,
            self.last_take_at,
            now,
            CONSUMER_STALL_AFTER,
        );
        match (stalled, self.health.consumer_stalled_since.is_some()) {
            (true, false) => {
                warn!(
                    profile = %self.profile.inner.alias,
                    held,
                    reads_paused = self.inbound_cache.is_full() || self.packed_cache_is_full(),
                    "inbound messages are not being collected: {held} held for more than {}s \
                     with none taken. Nothing is being deleted at the mediator, so this DID's \
                     inbox is filling and peers writing to it will start being refused \
                     (limits.queue.peer)",
                    CONSUMER_STALL_AFTER.as_secs()
                );
                self.health.consumer_stalled_since = Some(self.shared.config.clock().unix_secs());
                self.publish_health();
            }
            (false, true) => {
                info!(
                    profile = %self.profile.inner.alias,
                    "inbound messages are being collected again"
                );
                self.health.consumer_stalled_since = None;
                self.publish_health();
            }
            _ => {}
        }

        // 2. Receive-leg probe.
        let quiet = held == 0 && !self.inbound_cache.is_full() && !self.packed_cache_is_full();
        let step = probe_step(
            self.shared.config.receive_probe_after(),
            now,
            self.last_data_frame_at,
            self.probe.as_ref().map(|(_, sent)| *sent),
            quiet,
        );
        match step {
            ProbeStep::Idle | ProbeStep::Wait => {}
            ProbeStep::Send => self.send_probe(atm, now).await,
            ProbeStep::Dead => {
                let mediator = self
                    .profile
                    .dids()
                    .map(|(_, m)| m.to_string())
                    .unwrap_or_default();
                let waited = self
                    .probe
                    .as_ref()
                    .map(|(_, sent)| now.saturating_duration_since(*sent).as_secs())
                    .unwrap_or_default();
                warn!(
                    profile = %self.profile.inner.alias,
                    mediator = %mediator,
                    "mediator socket is up but nothing is being delivered to it (live-delivery \
                     probe unanswered for {waited}s); reconnecting"
                );
                self.probe = None;
                self.health.probe_outstanding_since = None;
                self.health.probe_reconnects += 1;
                self.publish_health();
                if let Some(web_socket) = self.web_socket.as_mut() {
                    close_bounded(web_socket).await;
                }
                self.web_socket = None;
                self.awaiting_pong = false;
                self.fail_pending_requests();
                self.on_disconnected();
            }
        }
    }

    /// Remember the id of a pickup request of ours, so its answer is consumed.
    fn remember_own_request(&mut self, msg_id: String) {
        self.own_request_ids.push_back(msg_id);
        while self.own_request_ids.len() > OWN_REQUEST_IDS {
            self.own_request_ids.pop_front();
        }
    }

    /// Whether an unpacked inbound message is the mediator's resync signal and
    /// this transport should act on it. See [`is_resync_signal`] for what is
    /// checked, on top of [`Self::may_ask_for_redelivery`].
    fn resync_signal(
        &self,
        message: &affinidi_messaging_didcomm::message::Message,
        metadata: &crate::messages::compat::UnpackMetadata,
    ) -> bool {
        if !self.may_ask_for_redelivery() {
            return false;
        }
        let Ok((own_did, mediator_did)) = self.profile.dids() else {
            return false;
        };
        is_resync_signal(message, metadata, own_did, mediator_did)
    }

    /// Act on the mediator's resync signal: ask it to redeliver this profile's
    /// stored inbox down the live stream, by turning live delivery off and then
    /// on again on this socket.
    ///
    /// # Why off-then-on
    ///
    /// The mediator redelivers the stored inbox only when live delivery turns
    /// on; a live-delivery `true` on a socket already live is ignored (0.52
    /// onward: "a client repeating it must not be able to re-dump its inbox
    /// each time"), so `true` alone asks for nothing. Off-then-on is a real
    /// transition on every mediator that sends the signal, and stays one on a
    /// mediator that later redelivers on an explicit request, so it needs no
    /// version check. The redelivered messages take the ordinary inbound path
    /// (unpack, mux handling, TSP sniffing, unprocessable handling, the caches
    /// and their backpressure), and their deletion stays the application's, as
    /// for any live message (R1.7). A Message Pickup delivery-request drain
    /// would instead hand back attachments in a reply this task would have to
    /// unwrap and route itself, in batches, beside the live stream.
    ///
    /// # The window between the two
    ///
    /// Both frames are packed before either is written, and written back to
    /// back on this task, so nothing of ours can come between them. A message
    /// that reaches the mediator between the two is stored rather than pushed,
    /// and the redelivery that follows includes it. If the second write fails,
    /// [`Self::write_frame`] drops the socket, and the reconnect turns live
    /// delivery on again. Redelivery is at-least-once: a message the
    /// application already has may arrive again, as after any reconnect.
    ///
    /// The mediator's answers to both changes are consumed here.
    async fn redeliver_on_resync(&mut self, atm: &ATM) {
        self.note_deleted();
        if !self.resync.take(tokio::time::Instant::now()) {
            return;
        }
        let off = Self::pack_live_delivery_change(atm, &self.profile, false).await;
        let on = Self::pack_live_delivery_change(atm, &self.profile, true).await;
        let ((off, off_id), (on, on_id)) = match (off, on) {
            (Ok(off), Ok(on)) => (off, on),
            (Err(e), _) | (_, Err(e)) => {
                // Owed again: the floor just restarted, so the next attempt is
                // at least `RESYNC_MIN_INTERVAL` away.
                warn!(
                    profile = %self.profile.inner.alias,
                    "could not pack the live-delivery changes for a redelivery ({e}); \
                     trying again shortly"
                );
                self.resync.raise();
                return;
            }
        };
        self.remember_own_request(off_id);
        self.remember_own_request(on_id.clone());
        if let Err(e) = self.write_frame(Message::text(off)).await {
            debug!("Resync redelivery not sent ({e}); the reconnect redelivers");
            return;
        }
        if let Err(e) = self.write_frame(Message::text(on)).await {
            debug!("Resync redelivery cut short ({e}); the reconnect turns live delivery on");
            return;
        }
        self.await_live_delivery(on_id);
        info!(
            profile = %self.profile.inner.alias,
            "messages wait at the mediator that it could not push live, or that could not be read \
             yet; asked it to redeliver the inbox"
        );
        self.health.resync_redeliveries += 1;
        self.publish_health();
    }

    /// Expect the mediator's answer to the live-delivery request `msg_id`, just
    /// written to this socket. Not when frames are handed on packed: the answer
    /// is not read here then, so its absence says nothing.
    fn await_live_delivery(&mut self, msg_id: String) {
        if self.skip_unpack_messages {
            self.live_request.clear();
        } else {
            self.live_request.sent(msg_id, tokio::time::Instant::now());
        }
    }

    /// Ask for live delivery again: the mediator has not confirmed the last
    /// request.
    ///
    /// Without live delivery the mediator pushes nothing, while the socket looks
    /// healthy in every other way. A mediator refuses the request, for one,
    /// while it holds an older copy of our DID document than the key the
    /// request was sealed with; the request is packed afresh each time, with
    /// the keys as they are now.
    ///
    /// Bounded in every step and paced by [`LiveRequest`], so a mediator that
    /// never answers costs one small frame a minute and the connection carries
    /// on. A repeated request to a mediator that did turn live delivery on
    /// changes nothing there. The answers are consumed here.
    async fn ask_for_live_delivery_again(&mut self, atm: &ATM) {
        let packed = Self::pack_live_delivery_change(atm, &self.profile, true).await;
        let now = tokio::time::Instant::now();
        let (frame, msg_id) = match packed {
            Ok(packed) => packed,
            Err(e) => {
                debug!("Could not pack the live-delivery request ({e}); trying again later");
                self.live_request.not_sent(now);
                return;
            }
        };
        if self.live_request.asked() == 1 {
            warn!(
                profile = %self.profile.inner.alias,
                "the mediator has not confirmed live delivery, so messages may not arrive as they \
                 come; asking again until it does"
            );
        } else {
            debug!("Live delivery still not confirmed; asking again");
        }
        self.remember_own_request(msg_id.clone());
        self.live_request.sent_again(msg_id, now);
        if let Err(e) = self.write_frame(Message::text(frame)).await {
            debug!("Live-delivery request not sent ({e}); the reconnect sends it");
        }
    }

    /// Pack a live-delivery change for this profile's mediator, within
    /// [`PROBE_PACK_TIMEOUT`] (packing can resolve the mediator's DID).
    async fn pack_live_delivery_change(
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        live_delivery: bool,
    ) -> Result<(String, String), ATMError> {
        tokio::time::timeout(
            PROBE_PACK_TIMEOUT,
            crate::protocols::message_pickup::MessagePickup::packed_live_delivery_change(
                atm,
                profile,
                live_delivery,
            ),
        )
        .await
        .unwrap_or_else(|_| {
            Err(ATMError::TransportError(format!(
                "packing a live-delivery change did not complete within {PROBE_PACK_TIMEOUT:?}"
            )))
        })
    }

    /// Write a receive-leg probe — a live-delivery-change(true) — straight to
    /// the socket. Never via `ATM::send_message`: that queues a command for this
    /// very task and waits for a reply only this task could produce (#611).
    async fn send_probe(&mut self, atm: &ATM, now: tokio::time::Instant) {
        let packed = tokio::time::timeout(
            PROBE_PACK_TIMEOUT,
            crate::protocols::message_pickup::MessagePickup::packed_live_delivery_change(
                atm,
                &self.profile,
                true,
            ),
        )
        .await;
        let (frame, msg_id) = match packed {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                debug!("Could not pack a receive-leg probe ({e}); trying next tick");
                return;
            }
            Err(_) => {
                debug!("Packing a receive-leg probe timed out; trying next tick");
                return;
            }
        };
        let Some(web_socket) = self.web_socket.as_mut() else {
            return;
        };
        match tokio::time::timeout(SOCKET_WRITE_TIMEOUT, web_socket.send(Message::text(frame)))
            .await
        {
            Ok(Ok(())) => {
                debug!("Receive-leg probe sent (inbound silent)");
                self.probe = Some((msg_id.clone(), now));
                self.remember_own_request(msg_id);
                self.health.probe_outstanding_since = Some(self.shared.config.clock().unix_secs());
                self.publish_health();
            }
            // A socket that cannot take a write is for the ping watchdog to
            // judge; it will on its next tick.
            Ok(Err(e)) => debug!("Receive-leg probe write failed ({e})"),
            Err(_) => debug!("Receive-leg probe write timed out"),
        }
    }

    /// Let go of the socket for a proactive token refresh, keeping every
    /// in-flight request waiter.
    ///
    /// Unlike every other disconnect, this one is ours and is not a loss: a
    /// request already written was taken by the mediator, and its reply waits
    /// in our inbox and is delivered on the fresh socket moments later.
    /// Failing the waiter here (as this path once did, through
    /// [`Self::fail_pending_requests`]) left that reply with nobody to take it,
    /// so it was routed to the consumer's general handler as an unsolicited
    /// message — a VTC answered a mediator `message/status` `#response` with a
    /// 422 every token lifetime (OpenVTC/verifiable-trust-infrastructure#1949).
    /// Every waiter keeps its own timeout and cancel, and if the reconnect then
    /// fails, that failure's path fails them as before.
    fn drop_socket_for_token_refresh(&mut self) {
        self.web_socket = None;
        self.awaiting_pong = false;
        let _ = self.conn_state_tx.send(ConnState::Disconnected);
        if let Some(mux) = &self.mux {
            mux.reset();
        }
        // Self-initiated reconnect (not a failure): keep the immediate retry,
        // but clear the stability marker so the fresh socket has to earn its
        // own reset.
        self.connected_at = None;
        self.connect_delay = 0;
        self.connect_delay_timer = None;
    }

    /// Notify every in-flight request waiter that the connection was lost.
    ///
    /// Called on each disconnect transition so callers (`live_stream_get` /
    /// `live_stream_next`) return immediately instead of blocking until their
    /// own timeout elapses. These requests are gone — the mediator never saw
    /// them, or their response was lost with the socket — so they will not be
    /// answered on the reconnected socket.
    fn fail_pending_requests(&mut self) {
        // Every websocket drop funnels through here (missed pong, server close,
        // reset, socket error, forced token-refresh reconnect), so this is the
        // single place that publishes the `Disconnected` transition. The
        // reconnect loop republishes `Connected` on the next successful connect.
        let _ = self.conn_state_tx.send(ConnState::Disconnected);

        let mut notified = 0usize;

        // Pending `Next` waiters
        for (_, sender) in self.next_requests.drain() {
            let _ = sender.send(WebSocketResponses::Disconnected);
            notified += 1;
        }
        self.next_requests_list.clear();

        // Pending `GetMessage` (wanted) waiters
        for sender in self.inbound_cache.drain_wanted() {
            let _ = sender.send(WebSocketResponses::Disconnected);
            notified += 1;
        }

        if notified > 0 {
            debug!(
                count = notified,
                "Failed in-flight requests after websocket disconnect"
            );
        }
    }

    /// Record that the live socket went away, and pick the next reconnect delay.
    ///
    /// A socket that survived [`STABLE_CONNECTION`] proved the endpoint healthy,
    /// so its loss earns an immediate retry. A socket that died young did *not*.
    ///
    /// This distinction is load-bearing: resetting the backoff on connect alone
    /// makes a connect-then-immediately-closed cycle unthrottled, because every
    /// attempt "succeeds" before being killed. That is exactly what happens when
    /// two clients for the same DID duel over the mediator's one-socket-per-DID
    /// slot — each eviction is preceded by a successful connect, so the delay
    /// never escalates past the first step and the pair reconnect at ~1 Hz
    /// forever. Escalating on short-lived connections lets the duel decay to the
    /// 60s cap instead.
    fn on_disconnected(&mut self) {
        let connected_for = self.connected_at.map(|since| since.elapsed());
        self.connected_at = None;

        let next = delay_after_disconnect(self.connect_delay, connected_for);
        if next > self.connect_delay {
            debug!(
                connect_delay = next,
                "Short-lived websocket connection; escalating reconnect backoff"
            );
        }
        self.connect_delay = next;
        self.connect_delay_timer = None;
    }

    /// Calculate exponential backoff delay: 0→1→2→4→8→16→32→60s (capped).
    /// Jitter is applied separately at timer-creation time
    /// ([`jittered_backoff`]) so this base sequence stays deterministic.
    fn backoff_delay(&mut self) {
        self.connect_delay = escalate_delay(self.connect_delay);
        self.connect_delay_timer = None;
    }

    // Wrapper that handles all of the logic of setting up a connection to the mediator
    async fn _handle_connection(&mut self, atm: &ATM) -> Result<WebSocket, ATMError> {
        debug!("Starting websocket connection");

        let mut web_socket = match self._create_socket().await {
            Ok(ws) => ws,
            Err(e) => {
                error!("Error creating websocket connection: {:?}", e);
                // A 401 at the upgrade means the mediator no longer honours
                // the cached access token (it lost its sessions, say). Drop
                // the pair's tokens so the next attempt authenticates afresh
                // instead of retrying a dead token until it is due for
                // refresh (#1193). The auth task handles commands in order, so
                // this lands before the next attempt's `authenticate`.
                if upgrade_refused_unauthorized(&e)
                    && let Ok((profile_did, mediator_did)) = self.profile.dids()
                {
                    warn!(
                        "Mediator {mediator_did} refused the websocket upgrade with 401; \
                         dropping cached tokens to re-authenticate"
                    );
                    self.access_expires_at = None;
                    self.shared
                        .tdk_common
                        .authentication()
                        .invalidate(profile_did.to_string(), mediator_did.to_string())
                        .await;
                }
                self.backoff_delay();
                if let Some(retry_after) = e.http_status().and_then(|s| s.retry_after_secs) {
                    self.connect_delay = honour_retry_after(self.connect_delay, retry_after);
                }
                return Err(e);
            }
        };

        debug!("Websocket connected. Next enable live streaming");

        // Do toggle_live_delivery on this socket if not skipped
        if self.skip_toggle_live_delivery {
            debug!("Skipping toggle_live_delivery as requested");
            self.live_request.clear();
            // NB: the backoff is deliberately NOT reset here — connecting is not
            // the same as staying connected. `on_disconnected` resets it once
            // this socket has survived `STABLE_CONNECTION`.
            self.connect_delay_timer = None;
            self.connected_at = Some(tokio::time::Instant::now());
            self.awaiting_pong = false;
            Ok(web_socket)
        } else {
            // Pack the live-delivery-change frame and write it DIRECTLY to the
            // socket we are holding. This code runs on the transport task
            // itself, so it must not go through `ATM::send_message`: that
            // enqueues a `SendMessage` command into this task's own channel and
            // awaits a reply that only this (currently busy) task could
            // produce — a deadlock that timed out every connect attempt (#611).
            //
            // Both steps are bounded, as the receive-leg probe's are: packing
            // can resolve the mediator's DID, and the write can stall on a
            // socket that is not really up.
            let packed = tokio::time::timeout(
                PROBE_PACK_TIMEOUT,
                crate::protocols::message_pickup::MessagePickup::packed_live_delivery_change(
                    atm,
                    &self.profile,
                    true,
                ),
            )
            .await
            .unwrap_or_else(|_| {
                Err(ATMError::TransportError(format!(
                    "packing the live-delivery request did not complete within {PROBE_PACK_TIMEOUT:?}"
                )))
            });
            let send_result = match packed {
                Ok((frame, msg_id)) => {
                    match tokio::time::timeout(
                        SOCKET_WRITE_TIMEOUT,
                        web_socket.send(Message::text(frame)),
                    )
                    .await
                    {
                        Ok(Ok(())) => Ok(msg_id),
                        Ok(Err(e)) => Err(ATMError::TransportError(format!(
                            "websocket write failed: {e}"
                        ))),
                        Err(_) => Err(ATMError::TransportError(format!(
                            "enabling live delivery: websocket write did not complete within \
                             {SOCKET_WRITE_TIMEOUT:?}"
                        ))),
                    }
                }
                Err(e) => Err(e),
            };
            match send_result {
                Ok(msg_id) => {
                    debug!("Live streaming requested");
                    self.await_live_delivery(msg_id);
                    // See the sibling branch: the backoff reset belongs to
                    // `on_disconnected`, not to a bare successful connect.
                    self.connect_delay_timer = None;
                    self.connected_at = Some(tokio::time::Instant::now());
                    self.awaiting_pong = false;
                    Ok(web_socket)
                }
                Err(e) => {
                    error!("Error enabling live streaming: {:?}", e);
                    close_bounded(&mut web_socket).await;
                    self.backoff_delay();
                    Err(e)
                }
            }
        }
    }

    // Responsible for creating a websocket connection to the mediator
    async fn _create_socket(&mut self) -> Result<WebSocket, ATMError> {
        let (profile_did, mediator_did) = self.profile.dids()?;
        // Check if authenticated
        let tokens = self
            .shared
            .tdk_common
            .authentication()
            .authenticate(profile_did.to_string(), mediator_did.to_string(), 3, None)
            .await?;
        // Remember when this token expires so we can refresh+reconnect before
        // the mediator force-closes the socket at expiry.
        self.access_expires_at = Some(tokens.access_expires_at);

        debug!("Creating websocket connection");
        // Create a custom websocket request, turn this into a client_request
        // Allows adding custom headers later

        let Some(mediator) = &*self.profile.inner.mediator else {
            return Err(ATMError::ConfigError(format!(
                "Profile ({}) is missing a valid mediator configuration!",
                self.profile.inner.alias
            )));
        };

        let Some(address) = &mediator.websocket_endpoint else {
            return Err(ATMError::ConfigError(format!(
                "Profile ({}) is missing a valid websocket endpoint!",
                self.profile.inner.alias
            )));
        };

        let uri: Uri = match address.parse() {
            Ok(uri) => uri,
            Err(err) => {
                error!(
                    "Mediator {}: Invalid ServiceEndpoint address {}: {}",
                    mediator.did, address, err
                );
                return Err(ATMError::TransportError(format!(
                    "Mediator {}: Invalid ServiceEndpoint address {}: {}",
                    mediator.did, address, err
                )));
            }
        };

        let host = uri.host().unwrap_or_default().to_string();
        let port = uri
            .port_u16()
            .unwrap_or(if uri.scheme_str() == Some("wss") {
                443
            } else {
                80
            });

        let mut builder = ClientRequestBuilder::new(uri)
            .with_header("Authorization", ["Bearer ", &tokens.access_token].concat());
        if let Some(mux) = &self.mux {
            // Every socket is a new mux session with a new nonce.
            mux.reset();
            builder = builder.with_sub_protocol(crate::protocols::mux::MUX_SUBPROTOCOL);
        }

        let (web_socket, response) = super::proxy::connect_websocket(
            builder,
            &host,
            port,
            self.shared.config.websocket_tls.clone(),
        )
        .await
        .map_err(|e| match e {
            // Keep a refused upgrade typed, so a caller can see it was
            // rate-limited and by whom.
            ATMError::HttpStatus(status) => {
                let mut status = *status;
                status.context = format!(
                    "Profile '{}' → mediator {} websocket: {}",
                    self.profile.inner.alias, mediator.did, status.context
                );
                ATMError::from(status.with_url(address.as_str()))
            }
            e => ATMError::TransportError(format!(
                "Profile '{}' → mediator {} websocket {} ({}:{}): {}",
                self.profile.inner.alias, mediator.did, address, host, port, e
            )),
        })?;

        debug!("Completed websocket connection");

        // A mux connection is only one if the mediator selected the marker; a
        // mediator with mux disabled does not, and that is a refusal, not a
        // cue to carry on as an ordinary socket. Selection is necessary, not
        // sufficient: a mediator that predates mux may echo any token it is
        // offered. The `ready` event confirms the connection (`mux_ready()`),
        // and nothing is reported reachable before it.
        if self.mux.is_some() {
            let selected = response
                .headers()
                .get("sec-websocket-protocol")
                .and_then(|v| v.to_str().ok());
            if selected != Some(crate::protocols::mux::MUX_SUBPROTOCOL) {
                return Err(ATMError::ConfigError(format!(
                    "Profile '{}' → mediator {}: the mediator did not accept a DID-multiplexing \
                     connection (it must select the `{}` subprotocol; mux may be disabled)",
                    self.profile.inner.alias,
                    mediator.did,
                    crate::protocols::mux::MUX_SUBPROTOCOL
                )));
            }
        }

        Ok(web_socket)
    }
}

impl std::fmt::Debug for WebSocketTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocketTransport")
            .field("profile", &self.profile)
            .field("web_socket", &self.web_socket.is_some())
            .field("connect_delay", &self.connect_delay)
            .field("awaiting_pong", &self.awaiting_pong)
            .field("skip_toggle_live_delivery", &self.skip_toggle_live_delivery)
            .field("skip_unpack_messages", &self.skip_unpack_messages)
            .finish()
    }
}

/// Apply ±15% random jitter to a base backoff delay (in seconds). When the
/// mediator recovers, clients that all disconnected together would otherwise
/// reconnect in lock-step and stampede it; jitter spreads the reconnections
/// out. Non-cryptographic randomness is fine here.
fn jittered_backoff(base_secs: u8) -> Duration {
    let factor = rand::rng().random_range(0.85..1.15);
    Duration::from_secs_f64(base_secs as f64 * factor)
}

/// Next backoff step: 0→1→2→4→8→16→32→60s (capped).
fn escalate_delay(current: u8) -> u8 {
    match current {
        0 => 1,
        d if d < 60 => (d * 2).min(60),
        _ => 60,
    }
}

/// The mediator refused the websocket upgrade with HTTP 401: the access token
/// the socket carried is no longer accepted.
fn upgrade_refused_unauthorized(err: &ATMError) -> bool {
    matches!(err, ATMError::HttpStatus(_)) && err.http_status().is_some_and(|s| s.status == 401)
}

/// Never reconnect sooner than a refusing server's `Retry-After` asked, within
/// the backoff's 60s cap. A shorter wait is a reconnect the limiter is certain
/// to refuse again, and each one spends another token of the client's quota.
fn honour_retry_after(current: u8, retry_after_secs: u64) -> u8 {
    let retry_after = u8::try_from(retry_after_secs.min(60)).unwrap_or(60);
    current.max(retry_after)
}

/// Next `connect_delay` after the live socket went away.
///
/// `connected_for` is how long the socket that just died had been up (`None` if
/// there was no live socket — i.e. the connect attempt itself failed). Only a
/// connection that lasted [`STABLE_CONNECTION`] earns a reset; see
/// [`WebSocketTransport::on_disconnected`] for why anything else must escalate.
fn delay_after_disconnect(current: u8, connected_for: Option<Duration>) -> u8 {
    match connected_for {
        Some(lifetime) if lifetime >= STABLE_CONNECTION => 0,
        _ => escalate_delay(current),
    }
}

/// The longest remaining token lifetime the proactive refresh plans for. The
/// lifetime comes from the authentication service; a longer one is treated as
/// this, so the socket is refreshed at least every ~24 days and the deadline
/// always fits the timer.
const MAX_REFRESH_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// How long after connecting to proactively refresh the access token and
/// reconnect: 80% of the token's remaining lifetime (capped at
/// [`MAX_REFRESH_TTL_SECS`]), leaving the final ~20% as budget to refresh +
/// reconnect before the mediator force-closes the socket at expiry.
fn refresh_after_secs(ttl_secs: u64) -> u64 {
    let ttl_secs = ttl_secs.min(MAX_REFRESH_TTL_SECS);
    ttl_secs / 5 * 4 + ttl_secs % 5 * 4 / 5
}

/// Should this inbound frame be delivered **packed** rather than DIDComm-
/// unpacked?
///
/// Two reasons to skip the unpacker: the consumer asked for packed frames
/// (`skip_unpack`), or the frame is TSP and the unpacker would only mangle it.
///
/// A free function purely so the decision is testable in *both* feature
/// configurations — see [`tests::a_tsp_frame_is_delivered_packed_in_every_build`].
/// The TSP half must never be gated on the `tsp` feature: gating it is precisely
/// the defect this replaced, where an unrecognised TSP frame reached
/// `atm.unpack` and surfaced as `Cannot parse message as JSON`.
fn deliver_packed(skip_unpack: bool, message: &str) -> bool {
    skip_unpack || crate::tsp_wire::looks_like_tsp(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mediator that answers the upgrade with 401 is recognised, so the
    /// transport drops its cached tokens before the next attempt (#1193).
    /// Other refusals keep the cached token.
    #[tokio::test]
    async fn a_401_upgrade_is_recognised_as_a_dead_token() {
        async fn refuse_with(status_line: &'static str) -> ATMError {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        format!("{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .as_bytes(),
                    )
                    .await;
            });
            let uri: Uri = format!("ws://127.0.0.1:{port}/ws").parse().unwrap();
            let request =
                ClientRequestBuilder::new(uri).with_header("Authorization", "Bearer dead-token");
            match super::super::proxy::connect_websocket(request, "127.0.0.1", port, None).await {
                Err(e) => e,
                Ok(_) => panic!("the upgrade should be refused"),
            }
        }

        let unauthorized = refuse_with("HTTP/1.1 401 Unauthorized").await;
        assert!(
            upgrade_refused_unauthorized(&unauthorized),
            "{unauthorized:?}"
        );

        for status_line in ["HTTP/1.1 429 Too Many Requests", "HTTP/1.1 403 Forbidden"] {
            let other = refuse_with(status_line).await;
            assert!(
                !upgrade_refused_unauthorized(&other),
                "{status_line}: {other:?}"
            );
        }
        assert!(!upgrade_refused_unauthorized(&ATMError::TransportError(
            "connection refused".into()
        )));
    }

    #[test]
    fn retry_after_is_a_floor_on_the_reconnect_delay() {
        // Backoff already longer than the server asked: keep it.
        assert_eq!(honour_retry_after(16, 4), 16);
        // Backoff shorter: wait as long as the server asked.
        assert_eq!(honour_retry_after(1, 4), 4);
        // Capped with the backoff, so a hostile value cannot park the socket.
        assert_eq!(honour_retry_after(1, u64::MAX), 60);
    }

    /// The regression guard for the gating defect. This test compiles and runs
    /// in **every** feature configuration, so re-introducing a
    /// `#[cfg(feature = "tsp")]` around the TSP classification fails the default
    /// build rather than silently restoring the silent-drop behaviour.
    #[test]
    fn a_tsp_frame_is_delivered_packed_in_every_build() {
        use base64::prelude::*;
        let tsp = BASE64_URL_SAFE_NO_PAD.encode([crate::tsp_wire::TSP_MAGIC_BYTE, 0x41, 0x42]);

        assert!(
            deliver_packed(false, &tsp),
            "a TSP frame must bypass the DIDComm unpacker even when the consumer did not ask \
             for packed frames, and even in a build without the `tsp` feature — otherwise it \
             dies in serde_json as `invalid number at line 1 column 2`"
        );
    }

    /// The other direction: DIDComm still goes to the unpacker unless the
    /// consumer opted out. A classifier that over-claimed would divert real
    /// DIDComm traffic into the packed path — a worse failure than the one fixed.
    #[test]
    fn didcomm_still_goes_to_the_unpacker() {
        let didcomm =
            r#"{"protected":"eyJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLWVuY3J5cHRlZCtqc29uIn0"}"#;
        assert!(!deliver_packed(false, didcomm));
        // ...unless the consumer explicitly wants packed frames.
        assert!(deliver_packed(true, didcomm));
    }

    #[test]
    fn a_long_lived_connection_earns_an_immediate_retry() {
        // A socket that proved itself and then dropped should come straight
        // back, whatever the delay had climbed to beforehand.
        for current in [0u8, 1, 8, 60] {
            assert_eq!(
                delay_after_disconnect(current, Some(STABLE_CONNECTION)),
                0,
                "a stable connection must reset the backoff"
            );
        }
        assert_eq!(
            delay_after_disconnect(4, Some(STABLE_CONNECTION + Duration::from_secs(3600))),
            0
        );
    }

    #[test]
    fn a_short_lived_connection_escalates_instead_of_resetting() {
        // The duel case: connect succeeds, then the peer is evicted moments
        // later. Every attempt "succeeds", so if success alone reset the delay
        // this pair would reconnect at ~1Hz forever. Walk the full ladder to
        // the cap to prove it decays instead.
        let brief = Some(Duration::from_millis(200));
        let mut delay = 0u8;
        for expected in [1u8, 2, 4, 8, 16, 32, 60] {
            delay = delay_after_disconnect(delay, brief);
            assert_eq!(delay, expected, "backoff must escalate on a short session");
        }
        // Capped, not wrapping (u8 would overflow at 128).
        for _ in 0..10 {
            delay = delay_after_disconnect(delay, brief);
            assert_eq!(delay, 60);
        }
    }

    #[test]
    fn a_failed_connect_attempt_escalates() {
        // No socket ever came up, so there is nothing to have been stable.
        assert_eq!(delay_after_disconnect(0, None), 1);
        assert_eq!(delay_after_disconnect(16, None), 32);
        assert_eq!(delay_after_disconnect(60, None), 60);
    }

    #[test]
    fn stability_threshold_outlasts_the_watchdog_interval() {
        // "Stable" must mean at least one completed ping/pong round-trip,
        // otherwise a connection we never proved could reset the backoff.
        assert!(
            STABLE_CONNECTION > WATCHDOG_INTERVAL,
            "STABLE_CONNECTION must exceed the watchdog interval"
        );
        // Just under the threshold still escalates — no off-by-one grace.
        assert_eq!(
            delay_after_disconnect(2, Some(STABLE_CONNECTION - Duration::from_millis(1))),
            4
        );
    }

    #[test]
    fn refresh_fires_before_expiry_with_budget_to_spare() {
        // Always strictly before expiry (so we beat the mediator's forced
        // close) and never zero for a non-trivial TTL (so we don't hot-loop).
        for ttl in [10u64, 60, 300, 900, 86_400] {
            let after = refresh_after_secs(ttl);
            assert!(
                after < ttl,
                "ttl {ttl}: refresh at {after} not before expiry"
            );
            assert!(after > 0, "ttl {ttl}: refresh delay must be positive");
            // ~80% of the lifetime.
            assert_eq!(after, (ttl * 4) / 5);
        }
        // Degenerate inputs don't panic.
        assert_eq!(refresh_after_secs(0), 0);
        assert_eq!(refresh_after_secs(1), 0);
    }

    #[test]
    fn refresh_after_is_80_percent_for_every_remainder() {
        for ttl in 0..=100u64 {
            assert_eq!(refresh_after_secs(ttl), ttl * 4 / 5, "ttl {ttl}");
        }
        let at_cap = MAX_REFRESH_TTL_SECS;
        assert_eq!(refresh_after_secs(at_cap), at_cap * 4 / 5);
    }

    /// A lifetime from the server beyond the cap, up to `u64::MAX`, neither
    /// overflows nor schedules a deadline the timer cannot hold.
    #[test]
    fn a_huge_ttl_is_capped() {
        let capped = MAX_REFRESH_TTL_SECS * 4 / 5;
        for ttl in [
            MAX_REFRESH_TTL_SECS + 1,
            u64::MAX / 4,
            u64::MAX / 4 + 1,
            u64::MAX - 1,
            u64::MAX,
        ] {
            assert_eq!(refresh_after_secs(ttl), capped, "ttl {ttl}");
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_secs(refresh_after_secs(u64::MAX)));
        assert!(deadline.is_some());
    }

    #[test]
    fn jittered_backoff_stays_within_15_percent() {
        // Sample repeatedly: every jittered delay must land within ±15% of
        // the base and never be zero/negative.
        for base in [1u8, 2, 4, 8, 16, 32, 60] {
            for _ in 0..1000 {
                let d = jittered_backoff(base).as_secs_f64();
                assert!(
                    d >= base as f64 * 0.85 && d < base as f64 * 1.15,
                    "jittered {base}s -> {d}s out of ±15% band"
                );
                assert!(d > 0.0);
            }
        }
    }

    /// The missed-pong rule. Before this, `awaiting_pong` was never set, so the
    /// `Dead` arm was unreachable and a half-open socket (peer gone, no FIN) sat
    /// `Connected` indefinitely.
    #[test]
    fn watchdog_pings_then_declares_a_silent_socket_dead() {
        assert_eq!(watchdog_step(false, false), WatchdogStep::Ping);
        assert_eq!(watchdog_step(true, false), WatchdogStep::Dead);
    }

    /// With reads paused on full caches a pong cannot have been read, so its
    /// absence proves nothing — closing then would drop a healthy socket.
    #[test]
    fn watchdog_waits_while_reads_are_paused() {
        assert_eq!(watchdog_step(true, true), WatchdogStep::Wait);
        assert_eq!(watchdog_step(false, true), WatchdogStep::Ping);
    }

    /// The 2026-10-11 failure, reproduced on tokio's own timer: a watchdog built
    /// the old way (default `Burst`, never re-armed) that goes unpolled for a
    /// disconnection fires its missed ticks back to back on reconnect, so the
    /// ping and the missed-pong verdict land at the same instant. This is the
    /// control for the test below — without it, that one could pass because
    /// paused time never produces a burst at all.
    #[tokio::test(start_paused = true)]
    async fn an_unarmed_burst_watchdog_judges_a_new_socket_at_once() {
        let mut watchdog = interval_at(
            tokio::time::Instant::now() + WATCHDOG_INTERVAL,
            WATCHDOG_INTERVAL,
        );
        // Disconnected for five intervals: the `select!` arm is not polled.
        tokio::time::sleep(WATCHDOG_INTERVAL * 5).await;
        let reconnected = tokio::time::Instant::now();
        watchdog.tick().await; // ping
        watchdog.tick().await; // "Missed Pong"
        assert_eq!(
            tokio::time::Instant::now(),
            reconnected,
            "the old timer pings and gives up on a new socket in the same instant"
        );
    }

    /// The fix: after the same disconnection, a re-armed watchdog waits a whole
    /// interval before the first ping and another before it can find that ping
    /// unanswered.
    #[tokio::test(start_paused = true)]
    async fn a_reconnected_socket_gets_a_full_interval_before_any_verdict() {
        let mut watchdog = new_watchdog();
        tokio::time::sleep(WATCHDOG_INTERVAL * 5).await;
        let reconnected = tokio::time::Instant::now();
        rearm_watchdog(&mut watchdog);
        watchdog.tick().await; // ping
        assert_eq!(tokio::time::Instant::now() - reconnected, WATCHDOG_INTERVAL);
        watchdog.tick().await; // the earliest a missed pong can be declared
        assert_eq!(
            tokio::time::Instant::now() - reconnected,
            WATCHDOG_INTERVAL * 2
        );
    }

    /// Belt and braces for a path that reconnects without reaching the success
    /// site: ticks missed while unpolled are not replayed even un-armed.
    #[tokio::test(start_paused = true)]
    async fn missed_ticks_are_not_replayed() {
        let mut watchdog = new_watchdog();
        tokio::time::sleep(WATCHDOG_INTERVAL * 5).await;
        let resumed = tokio::time::Instant::now();
        watchdog.tick().await; // one overdue tick, at once
        watchdog.tick().await; // the next is a full interval later, not another at once
        assert_eq!(tokio::time::Instant::now() - resumed, WATCHDOG_INTERVAL);
    }

    /// Any frame from the peer counts as the answer to an outstanding ping.
    #[tokio::test]
    async fn any_inbound_frame_clears_an_outstanding_ping() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        ws.awaiting_pong = true;
        ws.handle_inbound_message(&atm, Ok(Message::Ping(Bytes::new())))
            .await;
        assert!(!ws.awaiting_pong);
    }

    /// A minimal, disconnected [`WebSocketTransport`] for unit-testing inbound
    /// message handling without a real socket. Mirrors the field set built by
    /// [`WebSocketTransport::start`].
    fn test_transport(atm: &ATM) -> WebSocketTransport {
        use crate::profiles::{ATMProfile, ATMProfileInner};
        let profile = Arc::new(ATMProfile {
            inner: Arc::new(ATMProfileInner {
                did: "did:peer:fake".to_string(),
                alias: "test".to_string(),
                mediator: Arc::new(None),
            }),
        });
        let (conn_state_tx, _rx) = watch::channel(ConnState::Connecting);
        let (health_tx, _rx) = watch::channel(ReceiveHealth::default());
        WebSocketTransport::new(
            profile,
            atm.inner.clone(),
            None,
            false,
            false,
            conn_state_tx,
            health_tx,
        )
    }

    /// A live-delivery frame that fails to unpack (here a plaintext the secure
    /// default policy rejects) is dropped by the WebSocket handler *and*
    /// reported on the unprocessable-message channel, so a consumer can observe /
    /// quarantine it instead of losing it to a log line.
    #[tokio::test]
    async fn live_delivery_reports_unprocessable_on_the_channel() {
        use crate::config::ATMConfig;
        use affinidi_messaging_didcomm::message::Message as DcMessage;
        use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};
        use serde_json::json;

        let config = ATMConfig::builder()
            .with_unprocessable_message_channel(16)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        let atm = ATM::new(config, tdk).await.unwrap();
        let mut rx = atm
            .get_unprocessable_message_channel()
            .expect("unprocessable channel");

        let mut ws = test_transport(&atm);

        // A plaintext DIDComm message: unauthenticated, so the secure default
        // policy rejects it on unpack and the live handler drops it.
        let plaintext = DcMessage::build(
            "evil".to_string(),
            "example/v1".to_string(),
            json!({"x": 1}),
        )
        .from("did:example:sender".to_string())
        .to("did:example:recipient".to_string())
        .finalize();
        let raw = serde_json::to_string(&plaintext).unwrap();
        // The mediator derives a message's id as `sha256(packed message)` and
        // live-delivers those exact bytes (see the mediator store's
        // `store_message` / `store_and_stream`), so hashing the received frame
        // reproduces the mediator message id — the same identifier the pickup
        // drain reports and deletes by.
        let hash = sha256::digest(&raw);

        ws.process_inbound_didcomm_message(&atm, raw.clone()).await;

        let p = rx
            .try_recv()
            .expect("a live unprocessable frame must be reported");
        assert_eq!(p.raw, raw, "the raw frame is retained for quarantine");
        assert_eq!(
            p.attachment_id.as_deref(),
            Some(hash.as_str()),
            "reported with the mediator message id (sha256 of the delivered frame)"
        );
        assert!(!p.reason.is_empty(), "a rejection reason is included");
        assert!(rx.try_recv().is_err(), "exactly one unprocessable event");
    }

    /// An ATM that accepts plaintext, so a test frame unpacks without keys.
    async fn plaintext_atm() -> ATM {
        use crate::config::{ATMConfig, MessageWrappingType, UnpackPolicy};
        use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};

        let config = ATMConfig::builder()
            .with_unpack_policy(UnpackPolicy {
                expected: vec![MessageWrappingType::Plaintext],
                ..UnpackPolicy::default()
            })
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        ATM::new(config, tdk).await.unwrap()
    }

    fn plaintext_frame(id: &str, thid: Option<&str>) -> String {
        use affinidi_messaging_didcomm::message::Message as DcMessage;
        let mut msg = DcMessage::build(
            id.to_string(),
            "example/v1".to_string(),
            serde_json::json!({ "n": id }),
        )
        .from("did:example:sender".to_string())
        .to("did:example:recipient".to_string());
        if let Some(thid) = thid {
            msg = msg.thid(thid.to_string());
        }
        serde_json::to_string(&msg.finalize()).unwrap()
    }

    /// Park a `Next` waiter the way `live_stream_next` does, and return its
    /// receiver so the test decides whether it is still listening.
    fn park_next(ws: &mut WebSocketTransport, id: u32) -> oneshot::Receiver<WebSocketResponses> {
        let (tx, rx) = oneshot::channel();
        ws.next_requests.insert(id, tx);
        ws.next_requests_list.push_back(id);
        rx
    }

    /// A `live_stream_next` whose poll window has just elapsed has dropped its
    /// receiver, but its `CancelNext` has not reached the task yet. A message
    /// that arrives in that gap used to be handed to the dead waiter and lost
    /// (`let _ = sender.send(..)`). About one message in twenty was lost to a
    /// caller polling in 500 ms windows. It must be cached instead.
    #[tokio::test]
    async fn a_message_for_a_gone_next_waiter_is_cached_not_lost() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        drop(park_next(&mut ws, 1)); // the poll timed out

        ws.process_inbound_didcomm_message(&atm, plaintext_frame("m1", None))
            .await;

        let (cached, _) = ws
            .inbound_cache
            .next()
            .expect("the message must be cached, not lost with the gone waiter");
        assert_eq!(cached.id, "m1");
        assert!(ws.next_requests.is_empty() && ws.next_requests_list.is_empty());
    }

    /// The mediator re-pushes the undelivered inbox when live delivery is
    /// enabled, so a message still in the cache can arrive again. It is held
    /// once, and the cache drains back to nothing held.
    #[tokio::test]
    async fn a_redelivered_message_is_held_once() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        let frame = plaintext_frame("m1", None);

        ws.process_inbound_didcomm_message(&atm, frame.clone())
            .await;
        ws.process_inbound_didcomm_message(&atm, frame).await;
        assert_eq!(ws.held_frames(), 1);

        assert_eq!(ws.inbound_cache.next().expect("cached").0.id, "m1");
        assert!(ws.inbound_cache.next().is_none());
        assert_eq!(ws.held_frames(), 0);
    }

    /// A gone waiter hands the message on to the next live one, oldest first.
    #[tokio::test]
    async fn a_message_skips_a_gone_next_waiter_for_a_live_one() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        drop(park_next(&mut ws, 1)); // timed out
        let live = park_next(&mut ws, 2); // still listening

        ws.process_inbound_didcomm_message(&atm, plaintext_frame("m2", None))
            .await;

        // Bounded: before the fix the gone waiter swallowed the message and
        // this waiter was never answered.
        let answered = tokio::time::timeout(Duration::from_secs(2), live)
            .await
            .expect("the live waiter must be answered, not starved by the gone one");
        match answered.expect("the live waiter must be answered") {
            WebSocketResponses::MessageReceived(msg, _) => assert_eq!(msg.id, "m2"),
            _ => panic!("expected the unpacked message"),
        }
        assert!(
            ws.inbound_cache.next().is_none(),
            "delivered once, not also cached"
        );
    }

    /// A `live_stream_get` that gave up a moment early must not take the reply
    /// with it: the reply is cached for a retry or a `Next`.
    #[tokio::test]
    async fn a_reply_for_a_gone_get_waiter_is_cached_not_lost() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        let (tx, rx) = oneshot::channel();
        assert!(ws.inbound_cache.get_or_add_wanted("thread-1", tx).is_none());
        drop(rx); // the get timed out

        ws.process_inbound_didcomm_message(&atm, plaintext_frame("reply-1", Some("thread-1")))
            .await;

        let (cached, _) = ws
            .inbound_cache
            .next()
            .expect("the reply must be cached, not lost with the gone waiter");
        assert_eq!(cached.id, "reply-1");
    }

    /// A proactive token-refresh reconnect is not a loss: the waiter for a
    /// reply survives it and takes the reply the fresh socket delivers (#1949).
    #[tokio::test]
    async fn a_token_refresh_reconnect_keeps_a_reply_waiter() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        let (tx, mut rx) = oneshot::channel();
        assert!(ws.inbound_cache.get_or_add_wanted("thread-1", tx).is_none());

        ws.drop_socket_for_token_refresh();
        assert!(
            rx.try_recv().is_err(),
            "the waiter must not be answered by the refresh"
        );

        ws.process_inbound_didcomm_message(&atm, plaintext_frame("reply-1", Some("thread-1")))
            .await;
        match rx.await {
            Ok(WebSocketResponses::MessageReceived(msg, _)) => assert_eq!(msg.id, "reply-1"),
            Ok(_) => panic!("expected the reply, got another response"),
            Err(e) => panic!("the waiter was dropped: {e}"),
        }
    }

    /// A frame that can never unpack — here a plaintext the secure default
    /// policy rejects — is deleted from the mediator, keyed by the sha256 of
    /// the frame, and the deletion is queued without blocking the task.
    /// Before, it was only logged (and, with a channel configured, reported),
    /// so it stayed in the inbox counting against its sender's per-peer quota.
    #[tokio::test]
    async fn a_permanently_unprocessable_frame_is_deleted() {
        use crate::config::ATMConfig;
        use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};

        let config = ATMConfig::builder()
            .with_unprocessable_message_channel(16)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        let atm = ATM::new(config, tdk).await.unwrap();
        let mut rx = atm.get_unprocessable_message_channel().unwrap();
        let mut ws = test_transport(&atm);

        let raw = plaintext_frame("poison", None);
        tokio::time::timeout(
            Duration::from_secs(2),
            ws.process_inbound_didcomm_message(&atm, raw.clone()),
        )
        .await
        .expect("handling an unprocessable frame must not block the transport task");

        assert_eq!(ws.health.unprocessable_deleted, 1, "queued for deletion");
        assert_eq!(
            atm.inner.kept.counts(&ws.profile.inner.did).waiting,
            0,
            "nothing left to retry"
        );
        let reported = rx.try_recv().expect("still reported on the channel");
        assert_eq!(reported.attachment_id, Some(sha256::digest(&raw)));
    }

    /// Opting out keeps the old behaviour.
    #[tokio::test]
    async fn deletion_can_be_turned_off() {
        use crate::config::ATMConfig;
        use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};

        let config = ATMConfig::builder()
            .with_delete_unprocessable(false)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        let atm = ATM::new(config, tdk).await.unwrap();
        let mut ws = test_transport(&atm);
        ws.process_inbound_didcomm_message(&atm, plaintext_frame("kept", None))
            .await;
        assert_eq!(ws.health.unprocessable_deleted, 0);
    }

    /// A transient failure (a resolver hiccup) is not poison: the frame is left
    /// for redelivery, and deleted only once it has failed three times *and*
    /// for at least `TRANSIENT_UNPACK_MIN_AGE` — quick redeliveries during a
    /// short outage are not enough.
    #[tokio::test(start_paused = true)]
    async fn a_transiently_unprocessable_frame_is_deleted_only_when_old_and_repeated() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        let err = ATMError::DIDError("could not resolve did:web:flaky".into());
        let raw = plaintext_frame("flaky", None);
        let id = sha256::digest(&raw);

        ws.handle_unprocessable(&atm, &id, &raw, &err);
        ws.handle_unprocessable(&atm, &id, &raw, &err);
        assert_eq!(ws.health.unprocessable_deleted, 0, "kept for redelivery");
        assert_eq!(ws.health.unprocessable_retained, 1);

        ws.handle_unprocessable(&atm, &id, &raw, &err);
        assert_eq!(
            ws.health.unprocessable_deleted, 0,
            "three quick offers are not enough"
        );

        tokio::time::advance(super::super::receive_leg::TRANSIENT_UNPACK_MIN_AGE).await;
        ws.handle_unprocessable(&atm, &id, &raw, &err);
        assert_eq!(
            ws.health.unprocessable_deleted, 1,
            "old and repeated: deleted"
        );
        assert_eq!(ws.health.unprocessable_retained, 0);
    }

    /// A frame sent to a key this profile has not loaded is a legitimate
    /// message, not poison: it is never deleted, however often or long.
    #[tokio::test(start_paused = true)]
    async fn a_frame_for_a_missing_local_key_is_never_deleted() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        let err = ATMError::SecretsError("no secret for did:example:me#key-2".into());
        let raw = plaintext_frame("rotated", None);
        let id = sha256::digest(&raw);
        for _ in 0..5 {
            ws.handle_unprocessable(&atm, &id, &raw, &err);
            tokio::time::advance(super::super::receive_leg::TRANSIENT_UNPACK_MIN_AGE).await;
        }
        assert_eq!(ws.health.unprocessable_deleted, 0);
    }

    /// A frame that could not be read is offered again from the copy held here,
    /// without the mediator redelivering it, and is handed on once it reads.
    #[tokio::test]
    async fn a_kept_frame_is_read_from_its_copy_once_its_key_is_loaded() {
        use crate::config::ATMConfig;
        use crate::profiles::ATMProfileInner;
        use affinidi_messaging_didcomm::message::Message as DcMessage;
        use affinidi_secrets_resolver::SecretsResolver;
        use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};

        let (me, my_secret) = peer_party();
        let (sender, sender_secret) = peer_party();
        let atm_holding = |secret| async {
            let tdk = Arc::new(
                TDKSharedState::new(TDKConfig::headless().unwrap())
                    .await
                    .unwrap(),
            );
            tdk.secrets_resolver().insert(secret).await;
            ATM::new(ATMConfig::builder().build().unwrap(), tdk)
                .await
                .unwrap()
        };
        let theirs = atm_holding(sender_secret).await;
        let msg = DcMessage::build(
            "late".to_string(),
            "example/v1".to_string(),
            serde_json::json!({}),
        )
        .from(sender.clone())
        .to(me.clone())
        .finalize();
        let frame = theirs
            .pack_encrypted(&msg, &me, Some(&sender), None)
            .await
            .unwrap()
            .0;

        let mut unrelated = my_secret.clone();
        unrelated.id = "did:example:other#k".into();
        let atm = atm_holding(unrelated).await;
        let mut ws = test_transport(&atm);
        ws.profile = Arc::new(ATMProfile {
            inner: Arc::new(ATMProfileInner {
                did: me.clone(),
                alias: "me".into(),
                mediator: Arc::new(None),
            }),
        });
        ws.profile = atm.profile_add(&ws.profile, false).await.unwrap();

        let loaded = atm.kept_messages_readable(&ws.profile);
        ws.process_inbound_didcomm_message(&atm, frame).await;
        assert_eq!(ws.health.unprocessable_retained, 1);
        assert_eq!(ws.health.unprocessable_retained_total, 1);
        assert_eq!(ws.held_frames(), 0);
        atm.inner.look_for_awaited_keys(&ws.profile.inner.did).await;
        assert!(!loaded.has_changed().unwrap());

        atm.get_tdk().secrets_resolver().insert(my_secret).await;
        atm.inner.look_for_awaited_keys(&ws.profile.inner.did).await;
        assert!(loaded.has_changed().unwrap(), "noticed without being told");
        ws.retry_kept(&atm).await;
        assert_eq!(ws.held_frames(), 1, "handed on");
        ws.publish_kept();
        assert_eq!(ws.health.unprocessable_retained, 0);
        assert_eq!(ws.health.unprocessable_deleted, 0);
        ws.retry_kept(&atm).await;
        assert_eq!(ws.held_frames(), 1, "once");
    }

    /// Frames that wait at the mediator with no copy here make the transport
    /// ask for the inbox again; those it holds a copy of do not.
    #[tokio::test]
    async fn kept_frames_without_a_copy_are_asked_for_again() {
        let world = resync_world(true).await;
        let mut ws = world.transport();
        let (client, _frames, _server) = recording_socket().await;
        ws.web_socket = Some(client);
        let err = ATMError::KeyNotAvailable("not loaded".into());
        let keep = |ws: &mut WebSocketTransport, n: usize| {
            ws.handle_unprocessable(&world.atm, &format!("f{n}"), "frame", &err);
        };
        keep(&mut ws, 0);
        ws.owe_kept_redelivery();
        assert!(!ws.resync.is_owed(), "it has a copy");
        for n in 1..200 {
            keep(&mut ws, n);
        }
        assert_eq!(ws.health.unprocessable_retained, 200, "none deleted");
        ws.owe_kept_redelivery();
        assert!(ws.resync.is_owed());

        ws.resync.clear();
        ws.skip_toggle_live_delivery = true;
        ws.owe_kept_redelivery();
        assert!(!ws.resync.is_owed(), "the application does it");
    }

    /// A packed frame waits for the application once, however slow it is, and
    /// is handed over again only after the application could not read it.
    #[tokio::test]
    async fn a_kept_packed_frame_is_never_queued_twice() {
        use base64::prelude::*;
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        let frame = BASE64_URL_SAFE_NO_PAD.encode([crate::tsp_wire::TSP_MAGIC_BYTE, 1, 2, 3]);
        let id = sha256::digest(&frame);
        let could_not_read = |ws: &WebSocketTransport| {
            let err = ATMError::KeyNotAvailable("not loaded".into());
            assert!(!atm.give_up_on_frame(&ws.profile, &id, &frame, &err));
        };
        ws.process_inbound_didcomm_message(&atm, frame.clone())
            .await;
        could_not_read(&ws);
        for _ in 0..5 {
            ws.retry_kept(&atm).await;
            assert_eq!(ws.held_frames(), 1, "still queued");
        }
        ws.pop_packed().unwrap();
        ws.retry_kept(&atm).await;
        assert_eq!(ws.held_frames(), 1, "tried again");
        ws.pop_packed().unwrap();
        ws.retry_kept(&atm).await;
        assert_eq!(ws.held_frames(), 0, "the application has it");
        could_not_read(&ws);
        ws.retry_kept(&atm).await;
        assert_eq!(ws.held_frames(), 1);
    }

    /// The mediator's answer to our own receive-leg probe is ours: it must not
    /// reach the application, which never asked for it.
    #[tokio::test]
    async fn a_probe_answer_is_consumed_not_delivered() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        ws.own_request_ids.push_back("probe-1".to_string());
        let waiter = park_next(&mut ws, 1);

        let status = {
            use affinidi_messaging_didcomm::message::Message as DcMessage;
            serde_json::to_string(
                &DcMessage::build(
                    "status-1".to_string(),
                    STATUS_TYPE.to_string(),
                    serde_json::json!({"message_count": 0}),
                )
                .thid("probe-1".to_string())
                .from("did:example:mediator".to_string())
                .to("did:example:recipient".to_string())
                .finalize(),
            )
            .unwrap()
        };
        ws.process_inbound_didcomm_message(&atm, status).await;

        assert!(ws.inbound_cache.next().is_none(), "not cached");
        assert_eq!(
            ws.next_requests_list.len(),
            1,
            "the waiter is still waiting"
        );
        drop(waiter);

        // A status answering somebody else's request still goes through.
        ws.process_inbound_didcomm_message(&atm, plaintext_frame("other", Some("not-a-probe")))
            .await;
        assert!(ws.inbound_cache.next().is_some() || ws.next_requests_list.is_empty());
    }

    /// Any inbound data frame answers an outstanding probe; a pong does not —
    /// it proves the socket, not that the mediator is delivering to it.
    #[tokio::test]
    async fn a_data_frame_answers_the_probe_and_a_pong_does_not() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        ws.probe = Some(("p".into(), tokio::time::Instant::now()));

        ws.handle_inbound_message(&atm, Ok(Message::Pong(Bytes::new())))
            .await;
        assert!(ws.probe.is_some(), "a pong is not evidence of delivery");

        ws.handle_inbound_message(&atm, Ok(Message::text(plaintext_frame("d", None))))
            .await;
        assert!(ws.probe.is_none(), "a data frame answers the probe");
        assert!(ws.health.last_data_frame_at.is_some());
    }

    /// Frames held with no consumer taking them are reported as a stall, and
    /// the report clears once they are taken.
    #[tokio::test]
    async fn held_frames_nobody_takes_are_reported_as_a_stall() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        ws.process_inbound_didcomm_message(&atm, plaintext_frame("held", None))
            .await;
        ws.track_held_frames();
        assert_eq!(ws.health.held_frames, 1);

        // Pretend it has been held past the threshold.
        ws.held_since = Some(tokio::time::Instant::now() - CONSUMER_STALL_AFTER);
        ws.check_receive_leg(&atm).await;
        assert!(ws.health.consumer_stalled(), "a stall is reported");

        let _ = ws.inbound_cache.next();
        ws.track_held_frames();
        ws.check_receive_leg(&atm).await;
        assert!(!ws.health.consumer_stalled(), "and clears once drained");
    }

    /// A full direct channel does not lose a message (#1011): it goes to the
    /// cache, whose limits pause reading, and moves to the channel once the
    /// application makes room.
    #[tokio::test]
    async fn a_full_direct_channel_hands_the_message_to_the_cache() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        let (tx, mut rx) = mpsc::channel(1);
        ws.direct_channel = Some(tx);

        ws.process_inbound_didcomm_message(&atm, plaintext_frame("first", None))
            .await;
        ws.process_inbound_didcomm_message(&atm, plaintext_frame("second", None))
            .await;

        let Some(WebSocketResponses::MessageReceived(first, _)) = rx.try_recv().ok() else {
            panic!("the first message goes to the direct channel");
        };
        assert_eq!(first.id, "first");
        assert_eq!(ws.inbound_cache.len(), 1, "the second waits in the cache");

        // The channel has room again: the run loop's drain arm gets a slot and
        // moves the held message across.
        let permit = WebSocketTransport::direct_channel_room(ws.direct_channel.clone())
            .await
            .expect("room in the direct channel");
        let (held, meta) = ws.inbound_cache.next().expect("held message");
        permit.send(WebSocketResponses::MessageReceived(
            Box::new(held),
            Box::new(meta),
        ));
        let Some(WebSocketResponses::MessageReceived(second, _)) = rx.recv().await else {
            panic!("the held message reaches the direct channel");
        };
        assert_eq!(second.id, "second");
    }

    /// A transport with no direct channel never offers a slot, so the drain
    /// arm stays idle.
    #[tokio::test]
    async fn no_direct_channel_offers_no_room() {
        assert!(
            WebSocketTransport::direct_channel_room(None)
                .await
                .is_none()
        );
        let (tx, rx) = mpsc::channel::<WebSocketResponses>(1);
        drop(rx);
        assert!(
            WebSocketTransport::direct_channel_room(Some(tx))
                .await
                .is_none(),
            "a closed channel offers no room either"
        );
    }

    /// A websocket client connected to a local server that completes the
    /// upgrade and then never reads.
    async fn unread_socket() -> (WebSocket, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            // Hold the socket open, reading nothing.
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let (client, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}/"))
            .await
            .unwrap();
        (client, server)
    }

    /// A write that cannot complete — the peer has stopped reading and the
    /// socket buffers are full — fails within `SOCKET_WRITE_TIMEOUT` and drops
    /// the socket as a disconnect, instead of parking the transport task
    /// (#1010).
    #[tokio::test]
    async fn a_stalled_write_times_out_and_drops_the_socket() {
        let atm = plaintext_atm().await;
        let mut ws = test_transport(&atm);
        let mut state = ws.conn_state_tx.subscribe();
        let (client, server) = unread_socket().await;
        ws.web_socket = Some(client);
        ws.connected_at = Some(tokio::time::Instant::now());

        // Far more than the loopback socket buffers hold.
        let frame = "x".repeat(64 * 1024 * 1024);
        let started = std::time::Instant::now();
        let result = ws.write_frame(Message::text(frame)).await;

        assert!(result.is_err(), "a stalled write must fail");
        assert!(
            started.elapsed() < SOCKET_WRITE_TIMEOUT + Duration::from_secs(5),
            "and within its bound"
        );
        assert!(ws.web_socket.is_none(), "the dead socket is dropped");
        assert_eq!(*state.borrow_and_update(), ConnState::Disconnected);
        server.abort();
    }

    // ─── the mediator's resync signal ────────────────────────────────────

    /// A did:peer:2 with an Ed25519 verification key and an X25519 key
    /// agreement key (`#key-2`), and that key's secret.
    fn peer_party() -> (String, affinidi_secrets_resolver::secrets::Secret) {
        use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose, PeerKeyType};
        use affinidi_secrets_resolver::secrets::Secret;
        let mut secret = Secret::generate_x25519(Some("temp"), None).unwrap();
        let multibase = secret.get_public_keymultibase().unwrap();
        let keys = vec![
            PeerCreateKey::new(PeerKeyPurpose::Verification, PeerKeyType::Ed25519),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, multibase),
        ];
        let (did, _) = DID::generate_peer(&keys, None).unwrap();
        let did = did.to_string();
        secret.id = format!("{did}#key-2");
        (did, secret)
    }

    /// A profile, its mediator and a stranger, as real did:peer DIDs, with an
    /// ATM holding all their keys: it packs as the mediator (or the stranger)
    /// and unpacks what the profile writes to the mediator. Default (secure)
    /// unpack policy.
    struct ResyncWorld {
        atm: ATM,
        me: String,
        mediator: String,
        stranger: String,
        profile: Arc<ATMProfile>,
    }

    async fn resync_world(inbox_resync: bool) -> ResyncWorld {
        use crate::config::ATMConfig;
        use affinidi_secrets_resolver::SecretsResolver;
        use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};

        let (me, my_secret) = peer_party();
        let (mediator, mediator_secret) = peer_party();
        let (stranger, stranger_secret) = peer_party();
        let config = ATMConfig::builder()
            .with_inbox_resync(inbox_resync)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        for secret in [my_secret, mediator_secret, stranger_secret] {
            tdk.secrets_resolver().insert(secret).await;
        }
        let atm = ATM::new(config, tdk).await.unwrap();
        let profile = Arc::new(
            ATMProfile::new(
                &atm,
                Some("resync".to_string()),
                me.clone(),
                Some(mediator.clone()),
            )
            .await
            .unwrap(),
        );
        ResyncWorld {
            atm,
            me,
            mediator,
            stranger,
            profile,
        }
    }

    impl ResyncWorld {
        fn transport(&self) -> WebSocketTransport {
            let (conn_state_tx, _rx) = watch::channel(ConnState::Connecting);
            let (health_tx, _rx) = watch::channel(ReceiveHealth::default());
            WebSocketTransport::new(
                self.profile.clone(),
                self.atm.inner.clone(),
                None,
                false,
                false,
                conn_state_tx,
                health_tx,
            )
        }

        /// A pickup `status` to this profile, authcrypted by `from`.
        async fn status(&self, from: &str, thid: Option<&str>, body: serde_json::Value) -> String {
            use affinidi_messaging_didcomm::message::Message as DcMessage;
            let mut msg = DcMessage::build(
                uuid::Uuid::new_v4().to_string(),
                STATUS_TYPE.to_string(),
                body,
            )
            .from(from.to_string())
            .to(self.me.clone());
            if let Some(thid) = thid {
                msg = msg.thid(thid.to_string());
            }
            self.atm
                .pack_encrypted(&msg.finalize(), &self.me, Some(from), None)
                .await
                .unwrap()
                .0
        }

        /// What the mediator sends after a dropped live push.
        async fn mediator_signal(&self) -> String {
            self.status(
                &self.mediator,
                None,
                serde_json::json!({
                    "recipient_did": self.me, "message_count": 2, "live_delivery": true
                }),
            )
            .await
        }
    }

    /// A websocket client connected to a local server that forwards every text
    /// frame it reads, standing in for the mediator's end of the socket.
    async fn recording_socket() -> (
        WebSocket,
        mpsc::UnboundedReceiver<String>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(frame)) = ws.next().await {
                if let Message::Text(text) = frame {
                    let _ = tx.send(text.to_string());
                }
            }
        });
        let (client, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}/"))
            .await
            .unwrap();
        (client, rx, server)
    }

    /// The application-visible messages the transport is holding.
    fn held_types(ws: &mut WebSocketTransport) -> Vec<(String, Option<String>)> {
        let mut held = Vec::new();
        while let Some((msg, _)) = ws.inbound_cache.next() {
            held.push((msg.typ, msg.thid));
        }
        held
    }

    /// The whole loop against a stand-in mediator: signals are recognised and
    /// coalesced, one off-then-on redelivery is written to the socket, the
    /// mediator's answers to it are consumed, and the signal itself still
    /// reaches the application.
    #[tokio::test]
    async fn the_resync_signal_asks_for_one_redelivery_and_still_reaches_the_app() {
        let world = resync_world(true).await;
        let mut ws = world.transport();
        let (client, mut frames, server) = recording_socket().await;
        ws.web_socket = Some(client);

        for _ in 0..3 {
            let signal = world.mediator_signal().await;
            ws.process_inbound_didcomm_message(&world.atm, signal).await;
        }
        assert!(ws.resync.is_owed(), "the signal owes a redelivery");
        let held = held_types(&mut ws);
        assert_eq!(held.len(), 3, "each status still reaches the application");
        assert!(
            held.iter()
                .all(|(t, thid)| t == STATUS_TYPE && thid.is_none())
        );

        ws.redeliver_on_resync(&world.atm).await;
        assert!(!ws.resync.is_owed(), "three signals were one redelivery");
        assert_eq!(ws.health.resync_redeliveries, 1);

        // The stand-in mediator reads: live delivery off, then on, from this
        // profile, and nothing else.
        let mut changes = Vec::new();
        for _ in 0..2 {
            let frame = tokio::time::timeout(Duration::from_secs(5), frames.recv())
                .await
                .expect("a live-delivery change reaches the mediator")
                .unwrap();
            let (msg, meta) = world.atm.unpack(&frame).await.unwrap();
            assert_eq!(
                msg.typ,
                "https://didcomm.org/messagepickup/3.0/live-delivery-change"
            );
            assert_eq!(msg.to.as_deref(), Some(&[world.mediator.clone()][..]));
            assert!(meta.authenticated, "authcrypted by the profile");
            changes.push((msg.id, msg.body["live_delivery"].as_bool()));
        }
        assert_eq!(
            changes.iter().map(|(_, on)| *on).collect::<Vec<_>>(),
            vec![Some(false), Some(true)],
            "off first, then on: the transition that redelivers the inbox"
        );

        // A signal straight after is owed, not acted on: the floor holds it.
        let signal = world.mediator_signal().await;
        ws.process_inbound_didcomm_message(&world.atm, signal).await;
        ws.redeliver_on_resync(&world.atm).await;
        assert!(ws.resync.is_owed(), "held for the floor, not dropped");
        assert_eq!(ws.health.resync_redeliveries, 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), frames.recv())
                .await
                .is_err(),
            "nothing written inside the floor"
        );
        held_types(&mut ws);

        // The mediator's threaded answers to both changes are ours.
        for (id, on) in &changes {
            let answer = world
                .status(
                    &world.mediator,
                    Some(id),
                    serde_json::json!({"message_count": 2, "live_delivery": on}),
                )
                .await;
            ws.process_inbound_didcomm_message(&world.atm, answer).await;
        }
        assert!(
            held_types(&mut ws).is_empty(),
            "answers to our own changes do not reach the application"
        );
        server.abort();
    }

    /// Statuses that are not the connected mediator's resync signal are passed
    /// on and owe nothing.
    #[tokio::test]
    async fn a_status_not_from_the_connected_mediator_owes_nothing() {
        let world = resync_world(true).await;
        let mut ws = world.transport();
        let (client, _frames, server) = recording_socket().await;
        ws.web_socket = Some(client);

        let waiting = serde_json::json!({"recipient_did": world.me, "message_count": 1});
        let not_signals = [
            // Authcrypted by someone else, claiming nothing.
            world.status(&world.stranger, None, waiting.clone()).await,
            // A peer naming the mediator in `from` cannot authcrypt as it:
            // anoncrypt carries no sender, so this is anonymous.
            {
                use affinidi_messaging_didcomm::message::Message as DcMessage;
                let msg =
                    DcMessage::build("anon".to_string(), STATUS_TYPE.to_string(), waiting.clone())
                        .to(world.me.clone())
                        .finalize();
                world
                    .atm
                    .pack_encrypted(&msg, &world.me, None, None)
                    .await
                    .unwrap()
                    .0
            },
            // The mediator, but threaded, empty, or about another inbox.
            world
                .status(&world.mediator, Some("theirs"), waiting.clone())
                .await,
            world
                .status(
                    &world.mediator,
                    None,
                    serde_json::json!({"recipient_did": world.me, "message_count": 0}),
                )
                .await,
            world
                .status(
                    &world.mediator,
                    None,
                    serde_json::json!({"recipient_did": world.stranger, "message_count": 4}),
                )
                .await,
        ];
        for frame in not_signals {
            ws.process_inbound_didcomm_message(&world.atm, frame).await;
            assert!(!ws.resync.is_owed());
        }
        server.abort();
    }

    /// Off by configuration, or with no socket to ask on, the signal owes
    /// nothing; a reconnect forgets what was owed.
    #[tokio::test]
    async fn the_signal_is_ignored_when_disabled_or_disconnected() {
        let world = resync_world(false).await;
        let mut ws = world.transport();
        let (client, _frames, server) = recording_socket().await;
        ws.web_socket = Some(client);
        ws.process_inbound_didcomm_message(&world.atm, world.mediator_signal().await)
            .await;
        assert!(!ws.resync.is_owed(), "turned off with `with_inbox_resync`");
        assert_eq!(held_types(&mut ws).len(), 1, "still passed on");
        server.abort();

        let world = resync_world(true).await;
        let mut ws = world.transport();
        ws.process_inbound_didcomm_message(&world.atm, world.mediator_signal().await)
            .await;
        assert!(!ws.resync.is_owed(), "no socket: its reconnect redelivers");

        let mut ws = world.transport();
        ws.skip_toggle_live_delivery = true;
        let (client, _frames, server) = recording_socket().await;
        ws.web_socket = Some(client);
        ws.process_inbound_didcomm_message(&world.atm, world.mediator_signal().await)
            .await;
        assert!(
            !ws.resync.is_owed(),
            "an application that manages live delivery itself is left to it"
        );
        server.abort();
    }

    // ─── the transport task against a stand-in mediator ──────────────────

    /// Access tokens without a mediator to ask for them.
    struct NoLogin;

    impl affinidi_did_authentication::CustomAuthHandler for NoLogin {
        fn authenticate<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a affinidi_did_resolver_cache_sdk::DIDCacheClient,
            _: &'a reqwest::Client,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = affinidi_did_authentication::errors::Result<
                            affinidi_did_authentication::AuthorizationTokens,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async {
                let expires = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 86_400;
                Ok(affinidi_did_authentication::AuthorizationTokens {
                    access_token: "test".into(),
                    access_expires_at: expires,
                    refresh_token: "test".into(),
                    refresh_expires_at: expires,
                })
            })
        }
    }

    /// A [`ResyncWorld`] whose mediator has a websocket endpoint: the returned
    /// listener.
    async fn dialled_world() -> (ResyncWorld, tokio::net::TcpListener) {
        use crate::config::ATMConfig;
        use affinidi_did_common::{
            DID, PeerCreateKey, PeerKeyPurpose, PeerKeyType, PeerService, PeerServiceEndpoint,
            PeerServiceEndpointShort, one_or_many::OneOrMany,
        };
        use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
        use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};

        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (me, my_secret) = peer_party();
        let mut mediator_secret = Secret::generate_x25519(Some("temp"), None).unwrap();
        let keys = vec![
            PeerCreateKey::new(PeerKeyPurpose::Verification, PeerKeyType::Ed25519),
            PeerCreateKey::from_multibase(
                PeerKeyPurpose::Encryption,
                mediator_secret.get_public_keymultibase().unwrap(),
            ),
        ];
        let service = PeerService {
            type_: "dm".into(),
            endpoint: PeerServiceEndpoint::Short(OneOrMany::One(PeerServiceEndpointShort {
                uri: format!("ws://{}/", server.local_addr().unwrap()),
                a: vec!["didcomm/v2".into()],
                r: vec![],
            })),
            id: None,
        };
        let mediator = DID::generate_peer(&keys, Some(&[service]))
            .unwrap()
            .0
            .to_string();
        mediator_secret.id = format!("{mediator}#key-2");

        let tdk = Arc::new(
            TDKSharedState::new(
                TDKConfig::builder()
                    .with_load_environment(false)
                    .with_custom_auth_handlers(
                        affinidi_did_authentication::CustomAuthHandlers::new()
                            .with_auth_handler(Arc::new(NoLogin)),
                    )
                    .build()
                    .unwrap(),
            )
            .await
            .unwrap(),
        );
        for secret in [my_secret, mediator_secret] {
            tdk.secrets_resolver().insert(secret).await;
        }
        let atm = ATM::new(ATMConfig::builder().build().unwrap(), tdk)
            .await
            .unwrap();
        let profile = Arc::new(
            ATMProfile::new(&atm, None, me.clone(), Some(mediator.clone()))
                .await
                .unwrap(),
        );
        let world = ResyncWorld {
            atm,
            me,
            stranger: mediator.clone(),
            mediator,
            profile,
        };
        (world, server)
    }

    /// The mediator's end of a websocket.
    struct MediatorEnd<'a> {
        world: &'a ResyncWorld,
        socket: WebSocketStream<TcpStream>,
    }

    impl<'a> MediatorEnd<'a> {
        async fn accept(world: &'a ResyncWorld, server: &tokio::net::TcpListener) -> Self {
            let (stream, _) = tokio::time::timeout(Duration::from_secs(30), server.accept())
                .await
                .expect("the transport connects")
                .unwrap();
            let socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            Self { world, socket }
        }

        /// The next text frame within `wait`, answering pings meanwhile.
        async fn next_frame(&mut self, wait: Duration) -> Option<String> {
            tokio::time::timeout(wait, async {
                loop {
                    match self.socket.next().await {
                        Some(Ok(Message::Text(text))) => return text.to_string(),
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                        other => panic!("the connection ended: {other:?}"),
                    }
                }
            })
            .await
            .ok()
        }

        /// The id of the next live-delivery request within `wait`.
        async fn live_request(&mut self, wait: Duration) -> Option<String> {
            let frame = self.next_frame(wait).await?;
            let (msg, _) = self.world.atm.unpack(&frame).await.unwrap();
            assert_eq!(
                msg.typ,
                "https://didcomm.org/messagepickup/3.0/live-delivery-change"
            );
            assert_eq!(msg.body["live_delivery"].as_bool(), Some(true));
            Some(msg.id)
        }

        async fn send(&mut self, frame: String) {
            self.socket.send(Message::text(frame)).await.unwrap();
        }

        async fn confirm(&mut self, request: &str) {
            let status = self
                .world
                .status(
                    &self.world.mediator,
                    Some(request),
                    serde_json::json!({"message_count": 0, "live_delivery": true}),
                )
                .await;
            self.send(status).await;
        }

        /// A refusal, which need not name the request it refuses.
        async fn refuse(&mut self) {
            use affinidi_messaging_didcomm::message::Message as DcMessage;
            let report = DcMessage::build(
                uuid::Uuid::new_v4().to_string(),
                "https://didcomm.org/report-problem/2.0/problem-report".to_string(),
                serde_json::json!({"code": "w.m.message.unpack", "comment": "refused"}),
            )
            .from(self.world.mediator.clone())
            .to(self.world.me.clone())
            .finalize();
            let (mediator, me) = (&self.world.mediator, &self.world.me);
            let (packed, _) = self
                .world
                .atm
                .pack_encrypted(&report, me, Some(mediator), None)
                .await
                .unwrap();
            self.send(packed).await;
        }
    }

    /// The next message the application gets, asked for as `Next` number `id`.
    async fn next_for_app(commands: &Sender<WebSocketCommands>, id: u32) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        commands
            .send(WebSocketCommands::Next(id, tx))
            .await
            .unwrap();
        match tokio::time::timeout(Duration::from_millis(500), rx).await {
            Ok(Ok(WebSocketResponses::MessageReceived(msg, _))) => Some(msg.typ),
            Ok(other) => panic!("unexpected response: {other:?}"),
            Err(_) => None,
        }
    }

    /// A mediator that refuses to turn live delivery on is asked again, until
    /// it confirms, and not after that.
    #[tokio::test]
    async fn a_refused_live_delivery_request_is_asked_again_until_confirmed() {
        let (world, server) = dialled_world().await;
        let (_, commands, _) =
            WebSocketTransport::start(world.profile.clone(), world.atm.inner.clone(), None).await;
        let mut mediator = MediatorEnd::accept(&world, &server).await;

        mediator
            .live_request(Duration::from_secs(20))
            .await
            .expect("asked on connect");
        mediator.refuse().await;
        let again = mediator
            .live_request(Duration::from_secs(20))
            .await
            .expect("asked again after the refusal");
        mediator.confirm(&again).await;

        assert_eq!(
            next_for_app(&commands, 1).await.as_deref(),
            Some("https://didcomm.org/report-problem/2.0/problem-report"),
            "the application still sees the refusal"
        );
        assert_eq!(
            next_for_app(&commands, 2).await,
            None,
            "the answer to the transport's own request is not handed on"
        );
        // The next request would have been due four seconds after the last.
        assert_eq!(
            mediator.live_request(Duration::from_secs(7)).await,
            None,
            "not asked again once confirmed"
        );
        commands.send(WebSocketCommands::Stop).await.unwrap();
    }

    /// Live delivery that a redelivery turned off, and that did not come on
    /// again, is asked for until it is confirmed, however many redeliveries
    /// there were.
    #[tokio::test]
    async fn live_delivery_lost_in_a_redelivery_is_turned_on_again() {
        let world = resync_world(true).await;
        let mut ws = world.transport();
        let (client, mut frames, _server) = recording_socket().await;
        ws.web_socket = Some(client);
        // All that may follow each other are used up by the last.
        let mut now = tokio::time::Instant::now() - Duration::from_secs(25);
        ws.resync.raise();
        while ws.resync.take(now) {
            now += Duration::from_secs(5);
            ws.resync.raise();
            if ws.resync.due_at(now).is_some_and(|due| due > now) {
                break;
            }
        }
        ws.redeliver_on_resync(&world.atm).await;
        assert_eq!(ws.health.resync_redeliveries, 0, "none is left");

        ws.await_live_delivery("lost".into());
        for _ in 0..3 {
            assert!(ws.live_request.due_at().is_some(), "still asked for");
            ws.ask_for_live_delivery_again(&world.atm).await;
            let frame = frames.recv().await.unwrap();
            let (asked, _) = world.atm.unpack(&frame).await.unwrap();
            assert_eq!(asked.body["live_delivery"].as_bool(), Some(true));
            if ws.live_request.asked() == 4 {
                let on = serde_json::json!({"message_count": 1, "live_delivery": true});
                let answer = world.status(&world.mediator, Some(&asked.id), on).await;
                ws.process_inbound_didcomm_message(&world.atm, answer).await;
            }
        }
        assert_eq!(ws.live_request.due_at(), None, "confirmed");
    }

    /// The answer to the request sent on connect goes to the application, as it
    /// always did, and nothing is asked again.
    #[tokio::test]
    async fn a_confirmed_live_delivery_request_is_asked_once() {
        let (world, server) = dialled_world().await;
        let (_, commands, _) =
            WebSocketTransport::start(world.profile.clone(), world.atm.inner.clone(), None).await;
        let mut mediator = MediatorEnd::accept(&world, &server).await;
        let request = mediator
            .live_request(Duration::from_secs(20))
            .await
            .expect("asked on connect");
        mediator.confirm(&request).await;
        assert_eq!(mediator.live_request(Duration::from_secs(5)).await, None);
        assert_eq!(
            next_for_app(&commands, 1).await.as_deref(),
            Some(STATUS_TYPE)
        );
        commands.send(WebSocketCommands::Stop).await.unwrap();
    }

    /// A mediator that never answers holds nothing up: the socket stays
    /// connected, and sends and receives work between the requests.
    #[tokio::test]
    async fn a_mediator_that_never_answers_holds_nothing_up() {
        let (world, server) = dialled_world().await;
        let (_, commands, state) =
            WebSocketTransport::start(world.profile.clone(), world.atm.inner.clone(), None).await;
        let mut mediator = MediatorEnd::accept(&world, &server).await;
        mediator
            .live_request(Duration::from_secs(20))
            .await
            .expect("asked on connect");

        for round in 1..=2 {
            let (reply, sent) = oneshot::channel();
            commands
                .send(WebSocketCommands::SendMessage("ping".into(), reply))
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), sent)
                    .await
                    .expect("the send is not held up")
                    .unwrap(),
                Ok(())
            );
            assert_eq!(
                mediator.next_frame(Duration::from_secs(1)).await.as_deref(),
                Some("ping")
            );
            let signal = world.status(&world.mediator, None, serde_json::json!({}));
            mediator.send(signal.await).await;
            assert_eq!(
                next_for_app(&commands, round).await.as_deref(),
                Some(STATUS_TYPE),
                "the receive is not held up"
            );
            mediator
                .live_request(Duration::from_secs(20))
                .await
                .expect("asked again");
        }
        assert_eq!(*state.borrow(), ConnState::Connected, "never reconnected");
        commands.send(WebSocketCommands::Stop).await.unwrap();
    }

    /// An application that turns live delivery off is not overruled by a
    /// request still unconfirmed.
    #[tokio::test]
    async fn turning_live_delivery_off_ends_the_requests() {
        let (world, server) = dialled_world().await;
        let enable = world.atm.profile_enable_websocket(&world.profile);
        let accept = MediatorEnd::accept(&world, &server);
        let (enabled, mut mediator) = tokio::join!(enable, accept);
        enabled.unwrap();
        mediator
            .live_request(Duration::from_secs(20))
            .await
            .expect("asked on connect");
        world
            .atm
            .message_pickup()
            .toggle_live_delivery(&world.profile, false)
            .await
            .unwrap();
        let frame = mediator
            .next_frame(Duration::from_secs(5))
            .await
            .expect("the change reaches the mediator");
        let (msg, _) = world.atm.unpack(&frame).await.unwrap();
        assert_eq!(msg.body["live_delivery"].as_bool(), Some(false));
        assert_eq!(mediator.live_request(Duration::from_secs(5)).await, None);
        world.profile.stop_websocket().await.unwrap();
    }

    /// Frames handed on packed are not read here, the mediator's answer
    /// included, so nothing is asked again for want of one.
    #[tokio::test]
    async fn an_answer_that_would_not_be_read_is_not_waited_for() {
        let world = resync_world(true).await;
        let mut ws = world.transport();
        ws.await_live_delivery("a".into());
        assert!(ws.live_request.due_at().is_some());
        ws.skip_unpack_messages = true;
        ws.await_live_delivery("b".into());
        assert_eq!(ws.live_request.due_at(), None);
    }

    /// `Stop` ends a connect attempt that is under way: the socket is not
    /// opened after all, where it would take the place of a newer one for the
    /// same DID.
    #[tokio::test]
    async fn stop_ends_a_connect_attempt_under_way() {
        use tokio::io::AsyncReadExt;
        let (world, server) = dialled_world().await;
        let (task, commands, _) =
            WebSocketTransport::start(world.profile.clone(), world.atm.inner.clone(), None).await;
        // The mediator takes the connection and does not answer the upgrade.
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(30), server.accept())
            .await
            .expect("the transport connects")
            .unwrap();
        let mut request = [0u8; 1];
        stream.read_exact(&mut request).await.unwrap();

        // Asked for before `Stop`, and so ahead of it in the channel.
        let (waiting, waiter) = oneshot::channel();
        commands
            .send(WebSocketCommands::NotifyConnection(waiting))
            .await
            .unwrap();
        commands.send(WebSocketCommands::Stop).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the transport ends while the upgrade is unanswered")
            .unwrap();
        assert!(waiter.await.is_err(), "nobody is told it connected");
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
            .await
            .expect("its connection is closed")
            .unwrap();
    }

    /// Commands that come in during a connect attempt are carried out after it,
    /// in the order they came.
    #[tokio::test]
    async fn commands_wait_for_the_connect_attempt_in_order() {
        let (world, server) = dialled_world().await;
        let (_, commands, _) =
            WebSocketTransport::start(world.profile.clone(), world.atm.inner.clone(), None).await;
        let (stream, _) = tokio::time::timeout(Duration::from_secs(30), server.accept())
            .await
            .expect("the transport connects")
            .unwrap();
        // More than the channel holds.
        let mut replies = Vec::new();
        for n in 0..40 {
            let (reply, sent) = oneshot::channel();
            tokio::time::timeout(
                Duration::from_secs(5),
                commands.send(WebSocketCommands::SendMessage(n.to_string(), reply)),
            )
            .await
            .expect("taken while connecting")
            .unwrap();
            replies.push(sent);
        }
        let socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let mut mediator = MediatorEnd {
            world: &world,
            socket,
        };
        mediator
            .live_request(Duration::from_secs(20))
            .await
            .expect("asked on connect");
        for (n, sent) in replies.into_iter().enumerate() {
            assert_eq!(sent.await.unwrap(), Ok(()));
            assert_eq!(
                mediator.next_frame(Duration::from_secs(5)).await,
                Some(n.to_string())
            );
        }
        commands.send(WebSocketCommands::Stop).await.unwrap();
    }

    /// The transport with senders whose documents have to be looked up.
    mod look_ups {
        use super::*;
        use crate::messages::sender_documents::tests::{
            Answer, Hosts, MEDIATOR, Receiver, Sender, receiver,
        };

        const SECOND: Duration = Duration::from_secs(1);

        /// The transport of `to`, connected to a mediator that has `queue`, the
        /// messages not read yet, by id and oldest first.
        struct Connected<'a> {
            to: &'a Receiver,
            ws: WebSocketTransport,
            queue: Vec<(String, String)>,
            read: Vec<String>,
            redeliveries: usize,
            /// How many messages those had in all.
            offered: usize,
            /// The application never deletes what it has read.
            keeps: bool,
            seconds: u32,
            _mediator: tokio::task::JoinHandle<()>,
        }

        impl<'a> Connected<'a> {
            async fn new(to: &'a Receiver) -> Self {
                let (conn_state_tx, _rx) = watch::channel(ConnState::Connecting);
                let (health_tx, _rx) = watch::channel(ReceiveHealth::default());
                let mut ws = WebSocketTransport::new(
                    to.profile.clone(),
                    to.atm.inner.clone(),
                    None,
                    false,
                    false,
                    conn_state_tx,
                    health_tx,
                );
                let (client, _frames, _mediator) = recording_socket().await;
                ws.web_socket = Some(client);
                to.atm.inner.kept.set_mediator(&to.did, MEDIATOR);
                Self {
                    to,
                    ws,
                    queue: Vec::new(),
                    read: Vec::new(),
                    redeliveries: 0,
                    offered: 0,
                    keeps: false,
                    seconds: 0,
                    _mediator,
                }
            }

            /// Note what the application was given, which has it deleted.
            fn take(&mut self) {
                while let Some((message, _)) = self.ws.inbound_cache.next() {
                    if !self.keeps {
                        self.queue.retain(|(id, _)| *id != message.id);
                        self.to.atm.inner.kept.note_deleted(&self.to.did, 1);
                    }
                    self.read.push(message.id);
                }
            }

            /// A message arrives, and is offered.
            async fn arrives(&mut self, id: &str, frame: String) {
                self.queue.push((id.to_string(), frame.clone()));
                self.ws
                    .process_inbound_didcomm_message(&self.to.atm, frame)
                    .await;
                self.take();
            }

            /// The mediator offers all it has.
            async fn redeliver(&mut self) {
                for (_, frame) in self.queue.clone() {
                    self.ws
                        .process_inbound_didcomm_message(&self.to.atm, frame)
                        .await;
                    self.take();
                }
            }

            /// What the transport does in a second.
            async fn second(&mut self) {
                tokio::time::sleep(SECOND).await;
                self.seconds += 1;
                let (to, now) = (self.to, tokio::time::Instant::now());
                let due = |ws: &WebSocketTransport, id: &str| ws.shared.kept.documents.due(id);
                self.ws.offer_kept(&to.atm, due).await;
                if self.seconds.is_multiple_of(30) {
                    self.ws.retry_kept(&to.atm).await;
                }
                self.ws.redeliver_ready();
                self.ws.note_deleted();
                if self.seconds.is_multiple_of(5) {
                    self.ws.tend_documents(&to.atm);
                }
                self.take();
                if self.ws.resync.take(now) {
                    self.redeliveries += 1;
                    self.offered += self.queue.len();
                    self.redeliver().await;
                    // The mediator had no room to queue its answer.
                    if self.queue.len() > 8 {
                        self.ws.resync.raise();
                    }
                }
            }

            fn copies(&self) -> usize {
                self.to.atm.inner.kept.copies(&self.to.did).len()
            }
        }

        /// After a restart with a full inbox: two hundred messages, no document
        /// held, and copies of less than a third of them.
        #[tokio::test(start_paused = true)]
        async fn a_full_inbox_is_read_in_the_order_of_each_sender() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let mut ws = Connected::new(&to).await;
            let senders: Vec<Sender> = (0..100)
                .map(|n| Sender::new(&format!("did:web:h{n}.d{}.example", n % 7)))
                .collect();
            for (n, sender) in senders.iter().enumerate() {
                hosts.publish(sender, SECOND * (n as u32 % 4));
            }
            for round in 0..2 {
                for (n, sender) in senders.iter().enumerate() {
                    let id = format!("{n}/{round}");
                    ws.arrives(&id, sender.didcomm(&to, &id)).await;
                }
            }
            while !ws.queue.is_empty() {
                ws.second().await;
                assert!(ws.seconds < 90, "{} left", ws.queue.len());
            }
            assert_eq!(ws.read.len(), 200, "each once");
            for n in 0..senders.len() {
                let place = |round| {
                    let id = format!("{n}/{round}");
                    ws.read.iter().position(|read| *read == id)
                };
                assert!(place(0) < place(1), "sender {n}");
            }
            assert_eq!(ws.to.atm.inner.kept.counts(&to.did).kept_total, 0);
        }

        /// Messages that cannot be read do not have the inbox handed out over
        /// and over, and one that the mediator could not push is still read.
        #[tokio::test(start_paused = true)]
        async fn an_inbox_that_cannot_be_read_is_asked_for_less_and_less() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let mut ws = Connected::new(&to).await;
            let known = Sender::new("did:web:known.example");
            hosts.publish(&known, SECOND);
            ws.arrives("first", known.didcomm(&to, "first")).await;
            for n in 0..120 {
                let sender = Sender::new(&format!("did:web:host.d{n}.example"));
                hosts.answer(&sender.did, SECOND, Answer::Failure);
                let id = format!("unreadable {n}");
                ws.arrives(&id, sender.didcomm(&to, &id)).await;
            }
            // The first push that found no room.
            ws.ws.resync.raise();
            let mut each = Vec::new();
            for _ in 0..10 {
                let before = ws.offered;
                for _ in 0..60 {
                    ws.second().await;
                }
                each.push(ws.offered - before);
            }
            assert_eq!(ws.read, ["first"]);
            assert!(each[0] <= 5 * 121, "{each:?}");
            assert!(each[1..].iter().all(|n| *n <= 120), "{each:?}");

            // Nor does one wait long whose document has to be looked up, though
            // there is room for no more copies, and none in the resolver's cache:
            // it is offered twice, each time after a minute at most.
            let new = Sender::new("did:web:new.example");
            hosts.publish(&new, Duration::ZERO);
            for (sender, longest) in [(&known, 61), (&new, 122)] {
                let frame = sender.didcomm(&to, &sender.did);
                ws.queue.push((sender.did.clone(), frame));
                ws.ws.resync.raise();
                let asked = ws.seconds;
                while !ws.read.contains(&sender.did) {
                    ws.second().await;
                    to.atm
                        .inner
                        .tdk_common
                        .did_resolver()
                        .remove(&new.did)
                        .await;
                    let waited = ws.seconds - asked;
                    assert!(waited <= longest, "{} waits {waited} s", sender.did);
                }
            }
        }

        /// Nor do messages that can be read and are never deleted.
        #[tokio::test(start_paused = true)]
        async fn an_inbox_that_is_never_deleted_is_asked_for_less_and_less() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let mut ws = Connected::new(&to).await;
            ws.keeps = true;
            let sender = Sender::new("did:web:sender.example");
            hosts.publish(&sender, SECOND);
            for n in 0..20 {
                let id = n.to_string();
                ws.arrives(&id, sender.didcomm(&to, &id)).await;
            }
            ws.ws.resync.raise();
            let mut each = Vec::new();
            for _ in 0..6 {
                let before = ws.redeliveries;
                for _ in 0..60 {
                    ws.second().await;
                }
                each.push(ws.redeliveries - before);
            }
            assert!(ws.read.len() >= 5 * 20, "they were read again and again");
            assert!(each[0] <= 5, "{each:?}");
            assert!(each[1..].iter().all(|n| *n <= 1), "{each:?}");
        }

        #[tokio::test(start_paused = true)]
        async fn a_burst_during_the_first_look_up_arrives_in_order() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let mut ws = Connected::new(&to).await;
            let sender = Sender::new("did:web:sender.example");
            hosts.publish(&sender, SECOND);
            let ids: Vec<String> = (0..30).map(|n| n.to_string()).collect();
            for (n, id) in ids.iter().enumerate() {
                ws.arrives(id, sender.didcomm(&to, id)).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                if n % 20 == 0 {
                    ws.second().await;
                }
            }
            ws.second().await;
            assert_eq!(ws.read, ids);
        }

        /// An anonymous message, `anoncrypt(sign(..))`, whose encryption header
        /// carries a `skid`, which that kind has no use for.
        fn anonymous(to: &Receiver, signer: &Sender, skid: &str) -> String {
            use affinidi_crypto::jose::{
                aes_kw, content_encryption, ecdh, key_agreement::EphemeralKeyPair,
            };
            use affinidi_messaging_didcomm::jws::sign::{JwsSigner, sign_multi};
            use base64::prelude::*;
            let encode = |bytes: &[u8]| BASE64_URL_SAFE_NO_PAD.encode(bytes);
            let payload = serde_json::json!({
                "id": "anonymous", "type": "example/v1", "from": signer.did, "body": {}
            });
            let kid = format!("{}#ed", signer.did);
            let private = signer.ed.get_private_bytes().try_into().unwrap();
            let signature = JwsSigner::Ed25519 {
                kid: &kid,
                private: &private,
            };
            let signed = sign_multi(payload.to_string().as_bytes(), &[signature]).unwrap();
            let to_public = to.public();
            let ephemeral = EphemeralKeyPair::generate(to_public.curve());
            let apv = b"recipient";
            let protected = encode(
                serde_json::json!({
                    "alg": "ECDH-ES+A256KW", "enc": "A256CBC-HS512", "skid": skid,
                    "apv": encode(apv), "epk": ephemeral.public.to_jwk(),
                })
                .to_string()
                .as_bytes(),
            );
            let cek = content_encryption::generate_cek();
            let iv = content_encryption::generate_iv();
            let aad = protected.as_bytes();
            let (ciphertext, tag) =
                content_encryption::encrypt(signed.as_bytes(), &cek, &iv, aad).unwrap();
            let kek = ecdh::derive_sender_key(&ephemeral, &to_public, &[], apv).unwrap();
            serde_json::json!({
                "protected": protected,
                "recipients": [{
                    "header": { "kid": to.x.id },
                    "encrypted_key": encode(&aes_kw::wrap(&kek, cek.as_slice()).unwrap()),
                }],
                "iv": encode(&iv), "ciphertext": encode(&ciphertext), "tag": encode(&tag),
            })
            .to_string()
        }

        /// The order goes by the documents reading needs, not by names nothing
        /// vouches for.
        #[tokio::test(start_paused = true)]
        async fn only_the_documents_reading_needs_are_looked_up_and_waited_for() {
            use affinidi_messaging_didcomm::jws::sign::{JwsSigner, sign_multi};
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let mut ws = Connected::new(&to).await;
            let absent = Sender::new("did:web:absent.example");
            let friend = Sender::new("did:web:friend.org");
            hosts.publish(&friend, SECOND);
            let named = format!("{}#x", friend.did);
            ws.arrives("a", anonymous(&to, &absent, &named)).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(hosts.asked_for(&absent.did).len(), 1, "it opened");

            // The same with a `kid` outside what is signed.
            let kid = format!("{}#ed", absent.did);
            let private = [9; 32];
            let signature = JwsSigner::Ed25519 {
                kid: &kid,
                private: &private,
            };
            let signed = sign_multi(b"{}", &[signature]).unwrap();
            let mut signed: serde_json::Value = serde_json::from_str(&signed).unwrap();
            signed["signatures"][0]["header"] = serde_json::json!({ "kid": named });
            ws.arrives("b", signed.to_string()).await;
            assert!(hosts.asked_for(&friend.did).is_empty());

            ws.arrives("c", friend.didcomm(&to, "c")).await;
            ws.second().await;
            ws.second().await;
            assert_eq!(ws.read, ["c"]);
        }

        /// The mediator's messages to this connection are not stored, so they
        /// are held even when others have taken all the room for copies.
        #[tokio::test(start_paused = true)]
        async fn our_mediators_messages_have_room_of_their_own() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let mut ws = Connected::new(&to).await;
            to.atm
                .get_tdk()
                .did_resolver()
                .clone()
                .remove(MEDIATOR)
                .await;
            for n in 0..80 {
                let sender = Sender::new(&format!("did:web:h{n}.example"));
                ws.arrives("absent", sender.didcomm(&to, "absent")).await;
            }
            let copies = ws.copies();
            assert!(copies < 80);
            let mediator = Sender::new(MEDIATOR);
            hosts.publish(&mediator, 3 * SECOND);
            for id in ["1", "2", "3"] {
                ws.arrives(id, mediator.didcomm(&to, id)).await;
            }
            assert_eq!(ws.copies(), copies + 3);
            for _ in 0..12 {
                ws.second().await;
            }
            assert_eq!(ws.read, ["1", "2", "3"]);
            assert_eq!(ws.redeliveries, 1, "one may have found no room");
        }

        /// Messages whose documents do not come do not make the
        /// transport ask for the inbox again and again.
        #[tokio::test(start_paused = true)]
        async fn documents_that_do_not_come_cause_no_redelivery() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let mut ws = Connected::new(&to).await;
            for n in 0..200 {
                let sender = Sender::new(&format!("did:web:h{n}.d{n}.example"));
                ws.arrives("absent", sender.didcomm(&to, "absent")).await;
            }
            for _ in 0..600 {
                ws.second().await;
            }
            assert_eq!(ws.redeliveries, 0);
            assert_eq!(ws.queue.len(), 200, "none given up");
        }

        /// A sender verified before goes ahead of those that are not, also when
        /// its document has expired.
        #[tokio::test(start_paused = true)]
        async fn a_known_sender_is_read_while_all_places_are_taken() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let mut ws = Connected::new(&to).await;
            let known = Sender::new("did:web:known.org");
            hosts.publish(&known, SECOND);
            ws.arrives("1", known.didcomm(&to, "1")).await;
            ws.second().await;
            ws.second().await;
            assert_eq!(ws.read, ["1"]);
            to.atm
                .get_tdk()
                .did_resolver()
                .clone()
                .remove(&known.did)
                .await;
            tokio::time::sleep(61 * SECOND).await;
            for n in 0..200 {
                let sender = Sender::new(&format!("did:web:h{n}.d{n}.example"));
                hosts.answer(&sender.did, Duration::ZERO, Answer::None);
                ws.arrives("absent", sender.didcomm(&to, "absent")).await;
            }
            ws.arrives("2", known.didcomm(&to, "2")).await;
            for _ in 0..23 {
                ws.second().await;
            }
            assert_eq!(ws.read, ["1", "2"]);
        }
    }
}
