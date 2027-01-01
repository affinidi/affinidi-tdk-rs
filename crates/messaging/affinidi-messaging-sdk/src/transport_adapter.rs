//! `DidCommTransport` — a [`MessageTransport`] over the DIDComm ATM wire.
//!
//! Binds the now-conformant SDK (truthful send, a live `watch<ConnState>`
//! connection signal, ack-after-handoff) to the transport-agnostic contract in
//! `affinidi-messaging-core`, so the delivery layer can build reliability on
//! DIDComm through the same trait it will use for TSP and REST.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_core::{
    ConnState, DeliveryScope, Inbound, InboundAck, MessageTransport, MessagingError, OutboxStatus,
    Protocol, ReceivedMessage, SendReceipt, TransportKind,
};
#[cfg(feature = "tsp")]
use affinidi_messaging_core::{InboundKind, RelationshipRequest};
use affinidi_messaging_didcomm::Message;
#[cfg(feature = "tsp")]
use affinidi_tsp::message::control::ControlType;
use futures_util::{
    future::BoxFuture,
    stream::{self, BoxStream},
};
use sha256::digest;
use tokio::sync::watch;

use crate::errors::ATMError;
use crate::messages::Folder;
use crate::messages::compat::UnpackMetadata;
use crate::messages::waiting::{Frame, Given, Ready, Waiting};
use crate::protocols::message_pickup::InboundFrame;
#[cfg(feature = "tsp")]
use crate::protocols::tsp::InboundTsp;
use crate::{ATM, profiles::ATMProfile};

/// How long each inbound `live_stream_next` poll waits for a message before
/// looping — also the reconnect-retry cadence.
const INBOUND_POLL_WAIT: Duration = Duration::from_secs(10);
/// Backoff after a transient inbound error (e.g. a websocket reconnect) so the
/// stream doesn't spin.
const INBOUND_ERROR_BACKOFF: Duration = Duration::from_millis(500);

/// Attempts (including the first) at unpacking one inbound TSP frame in
/// process. A frame still failing transiently after them is left queued at the
/// mediator for a later reconnect or sync; one failing deterministically is
/// deleted as undeliverable.
///
/// Deliberately small: the inbound stream is **sequential**, so every retry here
/// stalls all other inbound traffic for this profile. Matches the trust
/// registry's own TSP retry budget (`trust-registry`'s `UNPACK_MAX_ATTEMPTS`),
/// which faces the identical failure and settled on the same number.
#[cfg(feature = "tsp")]
const TSP_UNPACK_MAX_ATTEMPTS: u32 = 3;
/// Backoff before the second unpack attempt; doubles up to
/// [`TSP_UNPACK_MAX_BACKOFF`].
#[cfg(feature = "tsp")]
const TSP_UNPACK_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
/// Ceiling on the unpack backoff, bounding the stall a poison frame can impose
/// on the shared inbound stream.
#[cfg(feature = "tsp")]
const TSP_UNPACK_MAX_BACKOFF: Duration = Duration::from_millis(800);

/// Ceiling on one TSP unpack attempt. The inbound stream is sequential: an
/// unbounded await here stalls every frame behind it (R1.2). A timed-out
/// attempt counts as transient, inside the same retry budget.
#[cfg(feature = "tsp")]
const TSP_UNPACK_TIMEOUT: Duration = Duration::from_secs(20);

/// Ceiling on recording an inbound TSP control message (it persists to the
/// relationship store, which may be remote).
#[cfg(feature = "tsp")]
const TSP_RECORD_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// Ceiling on handing a frame's deletion to the deletion handler. The enqueue
/// is itself bounded (`delete_message_background`); this keeps the stream from
/// depending on that.
#[cfg(feature = "tsp")]
const RELEASE_TIMEOUT: Duration = Duration::from_secs(10);

/// A [`MessageTransport`] over the DIDComm ATM wire for one profile.
///
/// Construct with [`DidCommTransport::new`] (async — it captures the profile's
/// connection-state signal once). `send` is truthful: an untransmitted frame is
/// an `Err`, never a false `Ok` (SDK ≥ 0.18.52). `inbound` yields messages the
/// transport has **not** acked; the caller acks via [`MessageTransport::ack`]
/// only after a durable handoff.
pub struct DidCommTransport {
    atm: ATM,
    profile: Arc<ATMProfile>,
    conn_state: watch::Receiver<ConnState>,
}

impl DidCommTransport {
    /// Bind a transport to `profile`'s DIDComm websocket wire.
    ///
    /// Errors if the profile has no websocket transport running (enable it with
    /// `profile_enable_websocket` first). The connection-state receiver is
    /// captured here and tracks socket reconnects for the life of the transport
    /// task; a full task teardown + restart would need a fresh
    /// `DidCommTransport`.
    pub async fn new(atm: ATM, profile: Arc<ATMProfile>) -> Result<Self, MessagingError> {
        let conn_state = profile.connection_state().await.ok_or_else(|| {
            MessagingError::Transport(
                "profile has no websocket transport (enable it before binding a DidCommTransport)"
                    .to_string(),
            )
        })?;
        Ok(Self {
            atm,
            profile,
            conn_state,
        })
    }
}

#[async_trait::async_trait]
impl MessageTransport for DidCommTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::Didcomm
    }

    async fn send(&self, dest: &str, packed: Vec<u8>) -> Result<SendReceipt, MessagingError> {
        let packed = String::from_utf8(packed)
            .map_err(|e| MessagingError::Transport(format!("packed message is not UTF-8: {e}")))?;
        // Deliver to `dest` by **forwarding** the packed message through the
        // recipient's mediator (a DIDComm routing/2.0 `forward` envelope). A bare
        // `send_message` only pushes bytes to our own mediator and does NOT wrap a
        // forward, so a standard mediator never routes it to the recipient — the
        // message is silently undelivered. (`send_message` "worked" for a
        // same-DID self-send, which is why this went unnoticed until a real
        // cross-DID round trip.) Fire-and-forget: the delivery layer's outbox
        // owns end-to-end confirmation, so we don't wait for a response.
        // `forward_and_send_message` is truthful — `Err` if the frame wasn't
        // written.
        let msg_id = uuid::Uuid::new_v4().to_string();
        let mediator_did = self
            .profile
            .inner
            .mediator
            .as_ref()
            .as_ref()
            .map(|m| m.did.clone())
            .ok_or_else(|| {
                MessagingError::Transport("profile has no mediator to forward through".to_string())
            })?;
        // `hop_id` correlates a later outbox-drain confirmation (§5a). It is the
        // `sha256` of the inner packed frame; the outbox-drain path must key on
        // the same value the mediator exposes in `Folder::Outbox` for a forwarded
        // message (re-validate before Guaranteed/outbox-drain relies on it).
        let hop_id = digest(packed.as_str());
        self.atm
            .forward_and_send_message(
                &self.profile,
                false,
                &packed,
                Some(&msg_id),
                &mediator_did,
                dest,
                None,
                None,
                false,
            )
            .await
            .map(|_| SendReceipt {
                via: TransportKind::Didcomm,
                hop_id: Some(hop_id),
            })
            .map_err(|e| transport_error("didcomm forward+send failed", e))
    }

    fn connection_state(&self) -> watch::Receiver<ConnState> {
        self.conn_state.clone()
    }

    fn inbound(&self) -> BoxStream<'static, Inbound> {
        let atm = self.atm.clone();
        let profile = self.profile.clone();
        // Own the ATM + profile so the stream is `'static`; re-borrow per poll.
        // `auto_delete = false` so the mediator keeps its copy until the caller
        // acks after a durable handoff (never ack-before-handoff).
        //
        // The **frame** variant surfaces BOTH DIDComm and TSP frames off the one
        // socket — a mediator multiplexes both to a single DID, and a consumer
        // (e.g. the VTA) receives both. `Inbound.message.protocol` tags which, so
        // the delivery layer routes each frame to its handler; without this a
        // DIDComm-only `live_stream_next` would silently drop inbound TSP.
        Box::pin(stream::unfold(
            Receiving::new(atm, profile),
            |mut receiving| async move {
                let inbound = receiving.inbound().await?;
                Some((inbound, receiving))
            },
        ))
    }

    async fn ack(&self, ack: InboundAck) -> Result<(), MessagingError> {
        self.atm
            .delete_message_background(&self.profile, &ack.0)
            .await
            .map_err(|e| transport_error("ack (delete) failed", e))
    }

    async fn outbox_message_ids(&self) -> Result<Option<Vec<String>>, MessagingError> {
        // The mediator holds a sent message in the sender's `Outbox` until the
        // recipient acks pickup, then deletes it; each row's `msg_id` is the
        // `sha256(packed)` this transport returns as a `SendReceipt::hop_id`. A
        // hop-id that has drained from this list was picked up or expired; the
        // listing cannot say which.
        let list = self
            .atm
            .list_messages(&self.profile, Folder::Outbox)
            .await
            .map_err(|e| transport_error("list outbox failed", e))?;
        Ok(Some(list.into_iter().map(|m| m.msg_id).collect()))
    }

    async fn outbox_status(
        &self,
        hop_ids: &[String],
    ) -> Result<Option<std::collections::HashMap<String, OutboxStatus>>, MessagingError> {
        use crate::tasks::messaging::message::status::v0_2::MessageState;

        if hop_ids.is_empty() {
            return Ok(Some(std::collections::HashMap::new()));
        }
        // A mediator that predates receipts refuses the task as unsupported.
        // That is not a failure of this send: answer `None`, and the delivery
        // layer falls back to the outbox listing. Any other failure (a timeout,
        // a rate limit, an unreachable mediator) is an error, so the poll
        // reports it and asks again on its next tick rather than reading the
        // listing as if the mediator had no receipts.
        let response = match self
            .atm
            .trust_tasks()
            .message_status(&self.profile, hop_ids)
            .await
        {
            Ok(response) => response,
            Err(e) if is_unsupported_task(&e) => {
                tracing::debug!(error = %e, "message status not served; using the outbox listing");
                return Ok(None);
            }
            Err(e) => return Err(transport_error("message status failed", e)),
        };
        // Keyed by the id each status names, and only for ids that were asked
        // about, so an answer can never settle a message it does not name.
        Ok(Some(
            response
                .statuses
                .into_iter()
                .filter(|status| {
                    hop_ids
                        .iter()
                        .any(|id| id.as_str() == status.msg_id.as_str())
                })
                .map(|status| {
                    let state = match status.state {
                        MessageState::Queued => OutboxStatus::Queued,
                        MessageState::Delivered => OutboxStatus::Delivered,
                        MessageState::Collected => OutboxStatus::Collected,
                        MessageState::Withdrawn => OutboxStatus::Withdrawn,
                        MessageState::Discarded => OutboxStatus::Discarded,
                        _ => OutboxStatus::Unknown,
                    };
                    (status.msg_id.to_string(), state)
                })
                .collect(),
        ))
    }

    /// Read from `dest`'s DID document ([`ATM::delivery_scope`]): whether the
    /// profile's mediator holds a message to `dest` or relays it onward.
    async fn delivery_scope(&self, dest: &str) -> DeliveryScope {
        self.atm.delivery_scope(&self.profile, dest).await
    }
}

/// The mediator does not serve the Trust Task asked of it: it refused the type
/// (`protocol.trust_task.unsupported`), or it predates Trust Tasks and refused
/// the message as not implemented (`me.not_implemented`).
fn is_unsupported_task(err: &ATMError) -> bool {
    crate::protocols::trust_task_versions::is_unsupported_error(err)
        || matches!(err, ATMError::ProblemReport(code, ..) if code.ends_with("me.not_implemented"))
}

/// Carry an ATM failure across the [`MessageTransport`] boundary.
///
/// An HTTP status — the mediator's `429` on the send, or on the authentication
/// in front of it — becomes [`MessagingError::HttpStatus`], so the status, the
/// refusing service and `Retry-After` survive through `MessagingService` rather
/// than being flattened into text. `what` is prefixed onto its context.
/// Everything else stays [`MessagingError::Transport`], as before.
fn transport_error(what: &str, err: ATMError) -> MessagingError {
    match err.http_status() {
        Some(status) => {
            let context = format!("{what}: {}", status.context);
            MessagingError::from(status.clone().with_context(context))
        }
        None => MessagingError::Transport(format!("{what}: {err}")),
    }
}

/// Is this inbound-poll error one the stream can never recover from?
///
/// [`ATMError::ProfileError`] means the profile has no mediator at all, or its
/// `ws_channel_tx` slot is empty. That slot is only ever emptied by an explicit
/// teardown — `stop_websocket` or `cleanup_failed_websocket` — and **never** by
/// a reconnect, which happens inside the transport task and keeps the same
/// command sender. So nothing short of a fresh `profile_enable_websocket` can
/// refill it, and that installs a new transport with a new stream anyway.
///
/// Everything else (a socket reconnecting, a transient mediator fault) is
/// recoverable, and the stream must stay alive across it.
fn is_terminal_inbound_error(err: &ATMError) -> bool {
    matches!(err, ATMError::ProfileError(_))
}

/// Is this TSP unpack failure worth retrying, or is the frame poison?
///
/// Delegates to [`ATMError::is_transient_unpack_failure`], the classifier the
/// DIDComm live stream uses too, so both halves of one socket agree. Mirrors
/// the trust registry's classification of the same failure.
#[cfg(feature = "tsp")]
fn is_transient_unpack_error(err: &ATMError) -> bool {
    err.is_transient_unpack_failure()
}

/// The state of one inbound stream.
struct Receiving {
    atm: ATM,
    profile: Arc<ATMProfile>,
    /// TSP frames that wait for a DID document.
    waiting: Waiting,
    /// Frames whose document was looked up, to read before any other.
    ready: VecDeque<(Frame, Arc<Given>)>,
    /// The poll for the next frame. Kept while looked-up frames are read, as
    /// dropping it could lose a frame just handed over.
    next: Option<BoxFuture<'static, Result<Option<InboundFrame>, ATMError>>>,
    #[cfg(feature = "tsp")]
    left: Left,
}

impl Receiving {
    fn new(atm: ATM, profile: Arc<ATMProfile>) -> Self {
        let mediator = profile
            .dids()
            .ok()
            .map(|(_, mediator)| mediator.to_string());
        Self {
            waiting: Waiting::new(
                atm.inner.tdk_common.did_resolver().clone(),
                atm.inner.refetches.clone(),
                mediator,
            ),
            atm,
            profile,
            ready: VecDeque::new(),
            next: None,
            #[cfg(feature = "tsp")]
            left: Left::default(),
        }
    }

    /// The next message, or `None` when this profile's transport is gone.
    ///
    /// A DIDComm frame arrives already unpacked; a TSP frame is unpacked here
    /// (see [`tsp_to_inbound`]).
    async fn inbound(&mut self) -> Option<Inbound> {
        loop {
            if let Some((frame, given)) = self.ready.pop_front() {
                if let Some(inbound) = self.read_tsp(frame, Some(given)).await {
                    return Some(inbound);
                }
                continue;
            }
            let next = self.next.get_or_insert_with(|| {
                let (atm, profile) = (self.atm.clone(), self.profile.clone());
                Box::pin(async move {
                    atm.message_pickup()
                        .live_stream_next_frame(&profile, Some(INBOUND_POLL_WAIT), false)
                        .await
                })
            });
            let polled = tokio::select! {
                biased;
                ready = self.waiting.next() => {
                    let Ready { frames, given } = ready;
                    self.ready
                        .extend(frames.into_iter().map(|frame| (frame, given.clone())));
                    continue;
                }
                polled = next => polled,
            };
            self.next = None;
            match polled {
                Ok(Some(InboundFrame::DidComm(message, meta))) => {
                    if let Some(inbound) = to_inbound(*message, &meta) {
                        return Some(inbound);
                    }
                    // Un-mappable: skip and keep polling.
                }
                Ok(Some(InboundFrame::Tsp(packed))) => {
                    if let Some(inbound) = self.read_tsp(Frame::new(*packed), None).await {
                        return Some(inbound);
                    }
                }
                // Poll window elapsed with no message — poll again.
                Ok(None) => {}
                Err(e) if is_terminal_inbound_error(&e) => {
                    // The profile has no transport and will never grow one
                    // on its own (see `is_terminal_inbound_error`). End the
                    // stream so the consumer learns the transport is gone;
                    // backing off here instead meant an endless 2Hz poll
                    // against a torn-down profile, one warning per attempt,
                    // for the life of the process.
                    tracing::warn!(
                        profile = %self.profile.inner.alias,
                        error = %e,
                        "inbound stream ending: this profile has no live websocket transport",
                    );
                    return None;
                }
                Err(_) => {
                    // Transient (e.g. websocket reconnecting). Back off so we
                    // don't spin; the stream stays alive across reconnects.
                    tokio::time::sleep(INBOUND_ERROR_BACKOFF).await;
                }
            }
        }
    }

    /// Unpack a TSP frame. One that needs a DID document not held here waits
    /// in [`Self::waiting`] instead, and comes back with what was looked up
    /// (`given`). So do later frames of a sender whose earlier one waits: a
    /// payload is only admitted once the invite before it is recorded.
    #[cfg(feature = "tsp")]
    async fn read_tsp(&mut self, mut frame: Frame, given: Option<Arc<Given>>) -> Option<Inbound> {
        let sender = self
            .atm
            .tsp()
            .decode(&frame.text)
            .ok()
            .and_then(|qb2| affinidi_tsp::MetaEnvelope::parse(&qb2).ok())
            .map(|meta| meta.sender);
        let mut missing = sender
            .as_deref()
            .and_then(|sender| self.waiting.awaited_by(sender));
        if missing.is_none() {
            let reading = self.waiting.reading(given);
            let after_one_left = sender
                .as_deref()
                .is_some_and(|sender| self.left.has_before(sender, &frame.id));
            let read = tsp_to_inbound(&self.atm, &self.profile, &frame.text, after_one_left);
            let read = reading.run(read).await;
            missing = reading.missing();
            if missing.is_none() {
                if let Some(sender) = &sender {
                    match &read {
                        Ok(read) => {
                            self.left.settle(sender, &frame.id);
                            if read.is_some() {
                                self.waiting.verified(sender);
                            }
                        }
                        Err(LeftQueued) => self.left.add(sender, &frame.id),
                    }
                }
                return read.unwrap_or(None);
            }
        }
        if let Some(missing) = missing {
            // The envelope only claims its sender. A frame that did not check
            // out against the document held here holds up no other.
            frame.sender = sender.clone().filter(|_| !missing.later);
            let id = frame.id.clone();
            if !self.waiting.hold(missing, frame) {
                if let Some(sender) = &sender {
                    self.left.add(sender, &id);
                }
                tracing::debug!(
                    frame = %id,
                    "no room to hold a TSP frame until a DID document is looked up; left at the \
                     mediator for redelivery",
                );
            }
        }
        None
    }

    #[cfg(not(feature = "tsp"))]
    async fn read_tsp(&mut self, frame: Frame, _given: Option<Arc<Given>>) -> Option<Inbound> {
        tsp_to_inbound(&self.atm, &self.profile, &frame.text)
            .await
            .unwrap_or(None)
    }
}

/// A frame that was left at the mediator, which offers it again.
struct LeftQueued;

/// Senders of whom TSP frames were left at the mediator. What follows them may
/// need them.
#[cfg(feature = "tsp")]
#[derive(Default)]
struct Left(std::collections::HashMap<String, LeftOf>);

#[cfg(feature = "tsp")]
struct LeftOf {
    /// The first ones, with when that was.
    ids: Vec<(String, tokio::time::Instant)>,
    /// When one beyond them was last left. The same one may be left again.
    more: Option<tokio::time::Instant>,
}

#[cfg(feature = "tsp")]
impl LeftOf {
    /// Forget what was left too long ago. Whether anything remains.
    fn expire(&mut self) -> bool {
        self.ids.retain(|(_, at)| at.elapsed() < Left::TTL);
        self.more = self.more.filter(|at| at.elapsed() < Left::TTL);
        !self.ids.is_empty() || self.more.is_some()
    }
}

#[cfg(feature = "tsp")]
impl Left {
    const MAX: usize = 1024;
    const MAX_IDS: usize = 8;
    const TTL: Duration = Duration::from_secs(24 * 3600);

    fn add(&mut self, sender: &str, id: &str) {
        self.0.retain(|_, left| left.expire());
        if self.0.len() >= Self::MAX && !self.0.contains_key(sender) {
            let first = |left: &LeftOf| left.ids.first().map(|(_, at)| *at).or(left.more);
            let oldest = self.0.iter().min_by_key(|(_, left)| first(left));
            if let Some(oldest) = oldest.map(|(sender, _)| sender.clone()) {
                self.0.remove(&oldest);
            }
        }
        let now = tokio::time::Instant::now();
        let left = self.0.entry(sender.to_string()).or_insert(LeftOf {
            ids: Vec::new(),
            more: None,
        });
        if left.ids.iter().any(|(left, _)| left == id) {
            return;
        }
        // One behind those of `more` is not among the first.
        if left.more.is_none() && left.ids.len() < Self::MAX_IDS {
            left.ids.push((id.to_string(), now));
        } else {
            left.more = Some(now);
        }
    }

    /// Whether one before `id` was left.
    fn has_before(&self, sender: &str, id: &str) -> bool {
        self.0.get(sender).is_some_and(|left| {
            // Those from `id` on came later.
            let before = left.ids.iter().take_while(|(left, _)| left != id);
            let is_one = left.ids.iter().any(|(left, _)| left == id);
            let more = left.more.filter(|_| !is_one);
            before
                .map(|(_, at)| *at)
                .chain(more)
                .any(|at| at.elapsed() < Self::TTL)
        })
    }

    /// `id` was read or deleted.
    fn settle(&mut self, sender: &str, id: &str) {
        if let Some(left) = self.0.get_mut(sender) {
            left.ids.retain(|(left, _)| left != id);
            if !left.expire() {
                self.0.remove(sender);
            }
        }
    }
}

/// Map an inbound TSP frame to the neutral [`Inbound`]. `unpack_message`
/// authenticates the sender (resolves + verifies the VID), so `sender` is the
/// cryptographically-authenticated VID and `verified` is `true`. `protocol` is
/// [`Protocol::TSP`] so the consumer routes it to its TSP handler.
///
/// # Why `unpack_message` and not `unpack`
///
/// `unpack` returns `(payload, sender)` and **cannot say what kind of message
/// arrived**. The SDK says so itself where it refuses to return a padding
/// message through that signature: "this signature has no way to say so …
/// `unpack_message` is the API that can actually express the distinction."
///
/// Using it here meant a TSP **control** message — an invite, an accept, a
/// cancellation — was unpacked as though it were application data and its frame
/// contents handed to the consumer, which could only fail to parse them. Worse,
/// nothing ever called `record_incoming_control`, so no relationship was ever
/// recorded, so §7.2.2 discarded every application message that followed. The
/// endpoint went silent and said nothing about why, which is the exact failure
/// [`InboundKind`] documents.
///
/// So this recognises all four kinds, records control messages (framework
/// behaviour), and leaves *answering* them to the consumer (policy).
///
/// `after_one_left`: an earlier frame that names this sender is still at the
/// mediator, so that there is no relationship yet is not final.
#[cfg(feature = "tsp")]
async fn tsp_to_inbound(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    packed: &str,
    after_one_left: bool,
) -> Result<Option<Inbound>, LeftQueued> {
    // The mediator keys a stored TSP frame on `sha256(packed)` — the id the frame
    // stream would delete on ack, so it is the ack handle here too.
    let ack = digest(packed);
    // The multiplexed pickup socket (`live_stream_next_frame`) surfaces a TSP
    // frame as the **qb64** stored string — base64url of qb2, i.e. `-E…` *text* —
    // NOT raw qb2. Use `unpack`, which base64url-decodes first. Feeding
    // `packed.as_bytes()` to `unpack_bytes` (which expects raw qb2) would push the
    // ASCII `'-','E',…` bytes straight into the CESR parser and fail with "missing
    // -E envelope wrapper", so every inbound TSP frame — e.g. a trust-ping — is
    // silently skipped and never answered. Mirrors the framework listener's
    // `dispatch_tsp` (the raw-TSP `connect_websocket` path yields already-decoded
    // qb2 and correctly uses `unpack_bytes`; this DIDComm-multiplexed path does not).
    // `unpack_message` takes raw qb2; the pickup socket hands us the **qb64**
    // stored string (base64url of qb2, i.e. `-E…` as text). Feeding the string
    // straight in would push the ASCII `'-','E',…` bytes into the CESR parser
    // and fail with "missing -E envelope wrapper" on every frame. `unpack` used
    // to hide this by decoding internally; doing it here is the cost of an API
    // that can name the message kind.
    //
    // Decoded once, outside the retry loop: a base64url failure is a property
    // of the bytes and will not become true on a second attempt.
    let qb2 = match atm.tsp().decode(packed) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(
                error = %e,
                frame = %ack,
                "inbound TSP frame is not valid base64url — releasing it",
            );
            release_frame(atm, profile, &ack).await;
            return Ok(None);
        }
    };

    let mut backoff = TSP_UNPACK_INITIAL_BACKOFF;
    let mut attempt = 1;
    let unpacked = loop {
        let attempt_result =
            match tokio::time::timeout(TSP_UNPACK_TIMEOUT, atm.tsp().unpack_message(profile, &qb2))
                .await
            {
                Ok(result) => result,
                // A hung resolver is the transient case by definition.
                Err(_) => Err(ATMError::TransportError(format!(
                    "unpacking the inbound TSP frame did not complete within {TSP_UNPACK_TIMEOUT:?}"
                ))),
            };
        match attempt_result {
            Ok(v) => break v,
            // The frame is read again once the document was looked up.
            Err(_) if crate::messages::waiting::is_missing() => return Err(LeftQueued),
            Err(e)
                if !matches!(e, ATMError::DIDError(_))
                    && is_transient_unpack_error(&e)
                    && attempt < TSP_UNPACK_MAX_ATTEMPTS =>
            {
                // A hiccup of the relationship store must not cost us the
                // frame. Retry in-process rather than waiting for the next
                // redelivery — the bytes are still in hand, and the stream is
                // sequential, so the budget is deliberately tight. A DID that
                // did not resolve was looked up beside the stream already.
                tracing::warn!(
                    error = %e,
                    attempt,
                    "failed to unpack inbound TSP frame — retrying in {backoff:?}",
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(TSP_UNPACK_MAX_BACKOFF);
                attempt += 1;
            }
            Err(e) if is_transient_unpack_error(&e) => {
                // Out of in-process attempts on a failure that may still clear
                // — a resolver outage, or a sender whose key state is not yet
                // confirmed after a silence (Rev 3 §7.4.2). Deleting it would
                // lose a message that may well be valid, so it is left at the
                // mediator (this stream polls with `auto_delete = false`) and
                // offered again on the next reconnect or offline sync.
                tracing::warn!(
                    error = %e,
                    attempts = attempt,
                    frame = %ack,
                    "cannot unpack an inbound TSP frame yet — leaving it queued at the mediator \
                     for a later retry",
                );
                return Err(LeftQueued);
            }
            Err(e) if after_one_left && crate::protocols::tsp::is_no_relationship(&e) => {
                // The one left may be the invite that this one follows.
                tracing::debug!(
                    frame = %ack,
                    "an earlier TSP message of this sender was left at the mediator — leaving \
                     this one too",
                );
                return Err(LeftQueued);
            }
            Err(e) => {
                // Bytes that can never unpack.
                //
                // Delete the frame. This stream polls with `auto_delete = false`,
                // so the mediator still holds it, and a frame that never becomes
                // an `Inbound` never reaches the delivery layer that would ack it
                // — the ack handle computed above is the only chance anyone gets
                // to release it. Left alone it is redelivered on every reconnect
                // and every restart until the mediator's own expiry, which is how
                // a single unresolvable sender turns into a permanent boot-time
                // error on the receiving node.
                //
                // Only a deterministic failure gets here: a transient one (a
                // resolver outage, unconfirmed key state) is left queued above,
                // so an outage longer than the retry budget does not discard a
                // frame that would have been valid. Logged at error level, with
                // the frame id, so the deletion is auditable.
                tracing::error!(
                    error = %e,
                    attempts = attempt,
                    frame = %ack,
                    "cannot unpack an inbound TSP frame — deleting it from the mediator so it \
                     stops being redelivered",
                );
                release_frame(atm, profile, &ack).await;
                return Ok(None);
            }
        }
    };
    // Each kind is answered here or handed up; none may fall through to the
    // application path, which is what the old `unpack` forced on all four.
    //
    // Exhaustive with no catch-all, and it compiles because `InboundTsp` is
    // defined in *this* crate — `#[non_exhaustive]` binds other crates, not its
    // own. So a kind added later is a compile error here rather than something
    // that quietly takes the application path, which is the defect this
    // function exists to fix.
    let (payload, sender) = match unpacked {
        InboundTsp::Application { payload, sender } => (payload, sender),

        InboundTsp::Control {
            control,
            sender,
            thread_digest,
        } => {
            // Record it. This is the whole fix: recording is what admits the
            // application messages that follow, because
            // `RelationshipState::admits_application_message` is true for any
            // recorded relationship and not only a completed one (§7.2.2 with
            // §3.6). Nothing has to *accept* for traffic to flow.
            //
            // Then surface it. Recording is framework behaviour; *answering*
            // is policy, and depends on an ACL this layer cannot see.
            //
            // A refusal to record is not surfaced. It means a protocol rule
            // rejected the message — a cancellation for a relationship we do
            // not hold, the losing side of the §7.2.3 invite race, or a copy
            // of an invite already acted on — so
            // there is no relationship for a consumer to make a decision
            // about, and handing it one to answer would invite a reply to a
            // message TSP has already discarded.
            let recorded = match tokio::time::timeout(
                TSP_RECORD_CONTROL_TIMEOUT,
                atm.tsp()
                    .record_incoming_control(profile, &sender, &control),
            )
            .await
            {
                Ok(recorded) => recorded,
                Err(_) => {
                    // Unknown whether it was recorded. NOT released: the frame
                    // stays at the mediator and is offered again, where
                    // recording a repeated invite/accept is idempotent.
                    tracing::warn!(
                        sender = %sender,
                        frame = %ack,
                        timeout_secs = TSP_RECORD_CONTROL_TIMEOUT.as_secs(),
                        "recording an inbound TSP control message timed out — leaving the frame \
                         at the mediator for redelivery",
                    );
                    return Err(LeftQueued);
                }
            };
            let incoming = match recorded {
                Ok(incoming) => {
                    tracing::debug!(
                        sender = %sender,
                        state = ?incoming.state,
                        frame = %ack,
                        "recorded an inbound TSP control message",
                    );
                    incoming
                }
                // The VID it introduces is being looked up.
                Err(_) if crate::messages::waiting::is_missing() => return Err(LeftQueued),
                // That VID, or the relationship store, may be had later. Only
                // what a rule refused is final.
                Err(e) if !matches!(e, ATMError::MsgReceiveError(_) | ATMError::ConfigError(_)) => {
                    tracing::warn!(
                        error = %e,
                        frame = %ack,
                        "cannot record an inbound TSP control message yet — leaving it queued at \
                         the mediator for a later retry",
                    );
                    return Err(LeftQueued);
                }
                Err(e) => {
                    tracing::debug!(
                        error = %e,
                        sender = %sender,
                        frame = %ack,
                        "inbound TSP control message not recorded — a protocol rule refused it \
                         (a cancellation for a relationship we do not hold, the losing side of \
                         the §7.2.3 invite race, or a copy of an invite already acted on)",
                    );
                    release_frame(atm, profile, &ack).await;
                    return Ok(None);
                }
            };

            let request = match control.control_type {
                ControlType::RelationshipFormingInvite => RelationshipRequest::Invite,
                ControlType::RelationshipFormingAccept => RelationshipRequest::Accept,
                ControlType::RelationshipCancel => RelationshipRequest::Cancel,
            };
            // `record_incoming_control` verifies a referral's signature before
            // returning `Ok`, so reading it here cannot surface an unvouched-for
            // VID to a consumer.
            let introduces = control.referral.as_ref().map(|r| r.new_vid.clone());

            // A control message carries no user data, and §3.6's
            // user-data-alongside-an-invite is delivered by TSP as its own
            // application message. An empty payload is therefore the honest
            // representation rather than a placeholder.
            let received = ReceivedMessage {
                id: ack.clone(),
                sender: Some(sender),
                recipient: profile.inner.did.clone(),
                payload: Vec::new(),
                protocol: Protocol::TSP,
                verified: true,
                encrypted: true,
            };
            // The digest an answer echoes. For an invite that is the invite's
            // own digest; for a cancellation it is the relationship the
            // cancellation *names* — the frame's own digest identifies nothing
            // a reply could refer to. The §7.3 answer to a cancellation has
            // already been sent by `record_incoming_control`, so a consumer
            // only needs this to retry one that failed (`reply_expected`),
            // through `answer_cancellation`.
            let thread_digest = match control.control_type {
                ControlType::RelationshipCancel => control.reply.unwrap_or(thread_digest),
                _ => thread_digest,
            };
            return Ok(Some(
                Inbound::new(received, None, InboundAck(ack)).with_kind(
                    InboundKind::RelationshipControl {
                        request,
                        thread_digest,
                        reply_expected: incoming.reply_expected,
                        introduces,
                    },
                ),
            ));
        }

        InboundTsp::UpperLayerControl { sender, .. } => {
            // `XCTL`: the sender marked it control for a layer above TSP. This
            // adapter serves no such layer, so it is dropped — but dropped *by
            // name*, not as unrecognised user data.
            tracing::debug!(
                sender = %sender,
                frame = %ack,
                "ignoring an upper-layer TSP control message (XCTL); this transport has no \
                 upper layer to route it to",
            );
            release_frame(atm, profile, &ack).await;
            return Ok(None);
        }

        InboundTsp::Padding { sender } => {
            // §9.4: discard silently. "Silently" is about not answering the
            // peer, not about leaving it in the mailbox — it still has to be
            // released, which is why the SDK reports padding rather than
            // swallowing it.
            tracing::trace!(sender = %sender, frame = %ack, "discarding a TSP padding message");
            release_frame(atm, profile, &ack).await;
            return Ok(None);
        }
    };

    let received = ReceivedMessage {
        // TSP frames carry no DIDComm message id; the frame hash is a stable id.
        id: ack.clone(),
        sender: Some(sender),
        recipient: profile.inner.did.clone(),
        payload,
        protocol: Protocol::TSP,
        verified: true,
        encrypted: true,
    };
    // TSP correlation is out of band, not the DIDComm `thid` demux. A receipt
    // request is the binding envelope's `deliveryId`.
    let delivery_id = crate::delivery::tsp_delivery_id(&received.payload);
    let inbound = Inbound::new(received, None, InboundAck(ack));
    Ok(Some(match delivery_id {
        Some(delivery_id) => inbound.with_delivery_id(delivery_id),
        None => inbound,
    }))
}

/// Release a frame the delivery layer will never ack, because it never becomes
/// an [`Inbound`].
///
/// The pickup stream polls with `auto_delete = false`, so the mediator still
/// holds anything that returns `None` above. Left alone it is redelivered on
/// every reconnect and every restart until the mediator's own expiry — which is
/// how one padding message becomes a permanent boot-time loop.
#[cfg(feature = "tsp")]
async fn release_frame(atm: &ATM, profile: &Arc<ATMProfile>, ack: &str) {
    match tokio::time::timeout(RELEASE_TIMEOUT, atm.delete_message_background(profile, ack)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!(
            error = %e,
            frame = %ack,
            "could not release a TSP frame — it will be redelivered",
        ),
        Err(_) => tracing::warn!(
            frame = %ack,
            "releasing a TSP frame timed out — it will be redelivered",
        ),
    }
}

/// Fallback when the `tsp` feature is off: an inbound TSP frame can't be
/// unpacked (no `atm.tsp()`), so it is skipped rather than dropping the whole
/// stream.
///
/// **Reachable, and reached in production.** This used to carry the note "a
/// DIDComm-only build never advertises TSP, so this is unreachable in
/// practice" — but a build does not control what its operator's DID document
/// advertises. One advertised `#tsp` against a binary compiled without the
/// feature, and because frame *classification* was gated on that same feature,
/// the frame never got here: it went to the DIDComm unpacker and surfaced as a
/// JSON parse error naming nothing relevant. Classification is unconditional
/// now (see [`crate::tsp_wire`]), so this arm runs and can say what happened.
///
/// The message names the transport, why this build cannot read it, and both
/// remedies — a rejection an operator can act on, rather than one that reads
/// like a corrupt message.
#[cfg(not(feature = "tsp"))]
async fn tsp_to_inbound(
    _atm: &ATM,
    _profile: &Arc<ATMProfile>,
    packed: &str,
) -> Result<Option<Inbound>, LeftQueued> {
    tracing::error!(
        bytes = packed.len(),
        "received a well-formed inbound TSP frame, but this build of \
         affinidi-messaging-sdk was compiled without the `tsp` feature and cannot unpack it — \
         dropping. The frame is not corrupt; this binary simply has no TSP support. Either \
         rebuild with `--features tsp`, or stop advertising a `TSPTransport` service in this \
         DID's document so senders fall back to a transport this build serves."
    );
    Ok(None)
}

/// Map a DIDComm plaintext message + unpack metadata to the neutral [`Inbound`]
/// the delivery layer consumes. `None` if the message can't be serialised
/// (should not happen for a valid unpacked message).
fn to_inbound(message: Message, meta: &UnpackMetadata) -> Option<Inbound> {
    let payload = message.to_json().ok()?;
    let recipient = message
        .to
        .as_ref()
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_default();
    // Anti-spoof: the plaintext `from` header is sender-controlled, so trust it
    // ONLY when it matches the DID of the key that actually authcrypted the
    // envelope. An attacker can authcrypt with their own key (so `authenticated`
    // is true) while claiming a victim's `from`; that mismatch yields NO
    // authenticated sender. So `sender` (and the `verified` flag derived from
    // it) mean "cryptographically-bound sender" — safe for a consumer to use for
    // authorization without re-deriving the check.
    let sender = authenticated_sender(&message, meta);
    let verified = sender.is_some();
    let received = ReceivedMessage {
        id: message.id.clone(),
        sender,
        recipient,
        payload,
        protocol: Protocol::DIDComm,
        verified,
        encrypted: meta.encrypted,
    };
    let inbound = Inbound::new(
        received,
        message.thid.clone(),
        InboundAck(meta.sha256_hash.clone()),
    );
    // A receipt request is the `delivery_id` header, never `thid`.
    Some(match crate::delivery::didcomm_delivery_id(&message) {
        Some(delivery_id) => inbound.with_delivery_id(delivery_id),
        None => inbound,
    })
}

/// The cryptographically-authenticated sender DID of an authcrypt message, or
/// `None` when the message is anonymous, not authenticated, or its plaintext
/// `from` does not match the key that encrypted it (a spoof attempt).
///
/// This is the binding the DIDComm authcrypt model guarantees: the sender is
/// the owner of `encrypted_from_kid`, not whoever the (unprotected) `from`
/// header names. Requiring `from == DID(encrypted_from_kid)` rejects a message
/// authcrypted by one key but claiming another party's `from`.
fn authenticated_sender(message: &Message, meta: &UnpackMetadata) -> Option<String> {
    if !meta.authenticated || meta.anonymous_sender {
        return None;
    }
    let kid = meta.encrypted_from_kid.as_deref()?;
    // The DID that owns the authcrypt key. A key id without a `#fragment`
    // names no key, so it authenticates no one.
    let (key_did, _) = kid.split_once('#')?;
    // By DID, ignoring a did:scid `src` locator: a did:scid sender may name
    // itself `did:scid:vh:1:<scid>?src=…` in `from` and in its `skid`, or in
    // only one of them. The sender is returned as `from` presents it.
    match message.from.as_deref() {
        Some(from) if affinidi_did_common::scid::same_reference(from, key_did) => {
            Some(from.to_string())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Only a mediator that does not serve the status task sends the delivery
    /// layer to the outbox listing; any other failure is reported as one.
    #[test]
    fn only_an_unserved_status_task_falls_back_to_the_outbox_listing() {
        assert!(is_unsupported_task(&ATMError::ProblemReport(
            "e.p.protocol.trust_task.unsupported".into(),
            String::new(),
            String::new(),
        )));
        assert!(is_unsupported_task(&ATMError::ProblemReport(
            "e.p.me.not_implemented".into(),
            String::new(),
            String::new(),
        )));
        assert!(!is_unsupported_task(&ATMError::ProblemReport(
            "e.p.message.trust_task.rejected".into(),
            String::new(),
            String::new(),
        )));
        assert!(!is_unsupported_task(&ATMError::TransportError(
            "request timed out".into()
        )));
    }

    /// A mediator 429 on the send keeps its type across the transport boundary.
    #[test]
    fn a_send_http_status_survives_as_a_typed_messaging_error() {
        use crate::errors::HttpStatusError;
        let err = transport_error(
            "didcomm forward+send failed",
            ATMError::from(HttpStatusError::from_parts(
                "send DIDComm message",
                429,
                Some("mediator"),
                Some("4"),
                "",
            )),
        );
        assert!(err.is_rate_limited(), "{err:?}");
        let status = err.http_status().unwrap();
        assert_eq!(status.rate_limit_source.as_deref(), Some("mediator"));
        assert_eq!(status.retry_after_secs, Some(4));
        assert_eq!(
            status.context,
            "didcomm forward+send failed: send DIDComm message"
        );
    }

    /// So does one from the authentication in front of the send, including
    /// after the retry loop gave up.
    #[test]
    fn an_authentication_http_status_survives_as_a_typed_messaging_error() {
        use affinidi_did_authentication::errors::DIDAuthError;
        let auth = DIDAuthError::RetriesExhausted {
            attempts: 3,
            last: Box::new(DIDAuthError::from(
                crate::errors::HttpStatusError::from_parts(
                    "authentication request",
                    429,
                    Some("mediator"),
                    Some("2"),
                    "",
                ),
            )),
        };
        let atm = ATMError::from(auth);
        assert!(matches!(atm, ATMError::DIDAuth(_)));
        assert!(atm.is_rate_limited());
        assert!(
            atm.to_string().starts_with("Authentication error: "),
            "{atm}"
        );

        let err = transport_error("didcomm forward+send failed", atm);
        assert!(err.is_rate_limited(), "{err:?}");
        assert_eq!(err.http_status().unwrap().retry_after_secs, Some(2));
    }

    #[test]
    fn other_failures_stay_transport_strings() {
        let err = transport_error(
            "ack (delete) failed",
            ATMError::TransportError("socket closed".into()),
        );
        let MessagingError::Transport(text) = &err else {
            panic!("expected Transport, got {err:?}");
        };
        assert!(text.starts_with("ack (delete) failed: "), "{text}");
        assert!(err.http_status().is_none());
    }

    #[test]
    fn only_a_dead_profile_ends_the_inbound_stream() {
        // The case this exists for: `ProfileError` means the profile's websocket
        // channel slot is empty, and only an explicit teardown empties it — a
        // reconnect keeps the same sender. Retrying it is an endless 2Hz poll
        // against a transport that will never come back, one warning per attempt.
        assert!(is_terminal_inbound_error(&ATMError::ProfileError(
            "No WebSocket channel set for profile".into()
        )));

        // Everything else must keep the stream alive — a socket reconnecting is
        // precisely what the backoff path is for, and ending the stream there
        // would drop inbound traffic on every blip.
        assert!(!is_terminal_inbound_error(&ATMError::TransportError(
            "websocket reconnecting".into()
        )));
        assert!(!is_terminal_inbound_error(&ATMError::Disconnected(
            "socket closed".into()
        )));
        assert!(!is_terminal_inbound_error(&ATMError::MsgReceiveError(
            "bad frame".into()
        )));
    }

    #[cfg(feature = "tsp")]
    #[test]
    fn resolver_failures_are_retried_and_bad_bytes_are_not() {
        // A momentary resolver outage must not cost us a frame we still hold.
        assert!(is_transient_unpack_error(&ATMError::DIDError(
            "couldn't resolve TSP VID did:web:peer".into()
        )));
        assert!(is_transient_unpack_error(&ATMError::TransportError(
            "connection reset".into()
        )));
        assert!(is_transient_unpack_error(&ATMError::TDKError(
            "resolver cache miss".into()
        )));

        // Bytes that cannot decrypt or parse will never succeed however often we
        // try, and our own key material being absent is local misconfiguration.
        // Retrying either just delays the delete.
        assert!(!is_transient_unpack_error(&ATMError::MsgReceiveError(
            "couldn't unpack TSP message: bad signature".into()
        )));
        assert!(!is_transient_unpack_error(&ATMError::SecretsError(
            "no Ed25519 authentication key".into()
        )));
    }

    #[test]
    fn to_inbound_maps_didcomm_message_and_meta() {
        let message = Message::build(
            "urn:uuid:msg-1".to_string(),
            "https://example.org/test/1.0".to_string(),
            json!({ "hello": "world" }),
        )
        .from("did:example:alice".to_string())
        .to("did:example:bob".to_string())
        .thid("urn:uuid:thread-9".to_string())
        .finalize();

        let meta = UnpackMetadata {
            authenticated: true,
            encrypted: true,
            // `from` matches the authcrypt key's DID → a genuine sender.
            encrypted_from_kid: Some("did:example:alice#key-1".to_string()),
            sha256_hash: "queue-id-abc".to_string(),
            ..Default::default()
        };

        let inbound = to_inbound(message, &meta).expect("valid message maps to Inbound");

        assert_eq!(inbound.message.id, "urn:uuid:msg-1");
        assert_eq!(inbound.message.sender.as_deref(), Some("did:example:alice"));
        assert_eq!(inbound.message.recipient, "did:example:bob");
        assert_eq!(inbound.message.protocol, Protocol::DIDComm);
        assert!(
            inbound.message.verified,
            "authcrypt key DID matches `from` → verified"
        );
        assert!(inbound.message.encrypted, "meta.encrypted → encrypted");
        // Thread id for demux, and the ack carries the mediator queue-id so the
        // caller can ack this exact delivery after handoff.
        assert_eq!(inbound.thread_id.as_deref(), Some("urn:uuid:thread-9"));
        assert_eq!(inbound.ack, InboundAck("queue-id-abc".to_string()));
        // Payload is the full plaintext message JSON (parseable downstream).
        assert!(!inbound.message.payload.is_empty());
        // No `delivery_id` header: no receipt asked for, whatever the thread.
        assert_eq!(inbound.delivery_id, None);
    }

    /// A receipt is asked for by the `delivery_id` header (DIDComm binding 0.2
    /// §2.1), which the delivery layer reads off the `Inbound`.
    #[test]
    fn a_delivery_id_header_is_surfaced_as_a_receipt_request() {
        let message = crate::delivery::request_receipt(
            Message::build(
                "urn:uuid:msg-1".to_string(),
                "https://example.org/test/1.0".to_string(),
                json!({}),
            )
            .from("did:example:alice".to_string())
            .to("did:example:bob".to_string())
            .finalize(),
            "dlv-1",
        )
        .unwrap();
        let meta = UnpackMetadata {
            authenticated: true,
            encrypted: true,
            encrypted_from_kid: Some("did:example:alice#key-1".to_string()),
            sha256_hash: "queue-id-abc".to_string(),
            ..Default::default()
        };

        let inbound = to_inbound(message, &meta).expect("valid message maps to Inbound");
        assert_eq!(inbound.delivery_id.as_deref(), Some("dlv-1"));
        assert_eq!(inbound.thread_id, None);
    }

    fn msg_from(from: &str) -> Message {
        Message::build(
            "m".to_string(),
            "https://example.org/t/1.0".to_string(),
            json!({}),
        )
        .from(from.to_string())
        .to("did:example:bob".to_string())
        .finalize()
    }

    #[test]
    fn spoofed_from_is_not_an_authenticated_sender() {
        // Authcrypted by mallory's key, but the plaintext `from` claims alice.
        // The mismatch must NOT yield an authenticated sender (no false trust).
        let message = msg_from("did:example:alice");
        let meta = UnpackMetadata {
            authenticated: true,
            encrypted: true,
            encrypted_from_kid: Some("did:example:mallory#key-1".to_string()),
            sha256_hash: "q".to_string(),
            ..Default::default()
        };
        let inbound = to_inbound(message, &meta).unwrap();
        assert_eq!(inbound.message.sender, None, "spoofed from → no sender");
        assert!(!inbound.message.verified, "spoofed from → not verified");
    }

    #[test]
    fn a_did_scid_sender_binds_by_did_whatever_its_src() {
        let bare = "did:scid:vh:1:QmScid";
        let located = "did:scid:vh:1:QmScid?src=alice.example";
        for (from, kid) in [
            (located, format!("{located}#key-1")),
            (located, format!("{bare}#key-1")),
            (bare, format!("{located}#key-1")),
        ] {
            let meta = UnpackMetadata {
                authenticated: true,
                encrypted: true,
                encrypted_from_kid: Some(kid.clone()),
                sha256_hash: "q".to_string(),
                ..Default::default()
            };
            let inbound = to_inbound(msg_from(from), &meta).unwrap();
            assert_eq!(
                inbound.message.sender.as_deref(),
                Some(from),
                "{from} / {kid}"
            );
            assert!(inbound.message.verified);
        }

        // Another SCID is another party.
        let meta = UnpackMetadata {
            authenticated: true,
            encrypted: true,
            encrypted_from_kid: Some("did:scid:vh:1:QmOther?src=alice.example#key-1".into()),
            sha256_hash: "q".to_string(),
            ..Default::default()
        };
        assert_eq!(
            to_inbound(msg_from(located), &meta).unwrap().message.sender,
            None
        );
    }

    #[test]
    fn anonymous_and_unauthenticated_have_no_sender() {
        let message = msg_from("did:example:alice");
        // Anonymous (anoncrypt): authenticated=false / anonymous_sender=true.
        let anon = UnpackMetadata {
            authenticated: false,
            encrypted: true,
            anonymous_sender: true,
            encrypted_from_kid: None,
            sha256_hash: "q".to_string(),
            ..Default::default()
        };
        let inbound = to_inbound(message, &anon).unwrap();
        assert_eq!(inbound.message.sender, None);
        assert!(!inbound.message.verified);
    }

    #[test]
    fn a_sender_kid_without_a_fragment_is_not_an_authenticated_sender() {
        let message = msg_from("did:example:alice");
        let meta = UnpackMetadata {
            authenticated: true,
            encrypted: true,
            encrypted_from_kid: Some("did:example:alice".to_string()),
            sha256_hash: "q".to_string(),
            ..Default::default()
        };
        let inbound = to_inbound(message, &meta).unwrap();
        assert_eq!(inbound.message.sender, None);
        assert!(!inbound.message.verified);
    }

    #[cfg(feature = "tsp")]
    mod look_ups {
        use super::*;
        use crate::messages::waiting::tests::{Hosts, Receiver, Sender, another, receiver};
        use affinidi_tsp::relationship::RelationshipState;
        use affinidi_tsp::{MessageType, message::control::ControlMessage};
        use std::sync::atomic::Ordering;

        const SECOND: Duration = Duration::from_secs(1);

        fn receiving(to: &Receiver) -> Receiving {
            Receiving::new(to.atm.clone(), to.profile.clone())
        }

        /// A frame arrives.
        async fn offer(receiving: &mut Receiving, frame: &str) -> Option<Inbound> {
            receiving
                .read_tsp(Frame::new(frame.to_string()), None)
                .await
        }

        /// What is read next of what waits.
        async fn waited(receiving: &mut Receiving) -> Inbound {
            let next = tokio::time::timeout(3600 * SECOND, next_waited(receiving));
            next.await.expect("nothing waits")
        }

        async fn next_waited(receiving: &mut Receiving) -> Inbound {
            loop {
                while let Some((frame, given)) = receiving.ready.pop_front() {
                    if let Some(inbound) = receiving.read_tsp(frame, Some(given)).await {
                        return inbound;
                    }
                }
                let Ready { frames, given } = receiving.waiting.next().await;
                receiving
                    .ready
                    .extend(frames.into_iter().map(|frame| (frame, given.clone())));
            }
        }

        async fn relate(to: &Receiver, sender: &Sender) {
            let store = to.atm.inner.config.relationship_store();
            let state = RelationshipState::Bidirectional;
            store.set(&to.did, &sender.did, state).await.unwrap();
        }

        #[tokio::test(start_paused = true)]
        async fn a_slow_sender_does_not_hold_up_others() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let mut receiving = receiving(&to);
            let began = tokio::time::Instant::now();
            for n in 0..50u8 {
                let slow = Sender::new(&format!("did:web:slow.d{n}.example"));
                let frame = slow.tsp(&to, MessageType::Direct, &[n]);
                assert!(offer(&mut receiving, &frame).await.is_none());
            }
            assert_eq!(began.elapsed(), Duration::ZERO);
            let good = Sender::new("did:web:good.example");
            hosts.publish(&good, SECOND);
            relate(&to, &good).await;
            let frame = good.tsp(&to, MessageType::Direct, b"hello");
            assert!(offer(&mut receiving, &frame).await.is_none());
            assert_eq!(waited(&mut receiving).await.message.payload, b"hello");
        }

        /// What follows an invite is only admitted once that is recorded.
        #[tokio::test(start_paused = true)]
        async fn an_invite_and_what_follows_it_keep_their_order() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let sender = Sender::new("did:web:down.example");
            hosts.publish(&sender, 3 * SECOND);
            hosts.down.store(2, Ordering::SeqCst);
            let mut receiving = receiving(&to);
            let invite = ControlMessage::invite().encode();
            let invite = sender.tsp(&to, MessageType::Control, &invite);
            assert!(offer(&mut receiving, &invite).await.is_none());
            for text in [b"1", b"2"] {
                let frame = sender.tsp(&to, MessageType::Direct, text);
                assert!(offer(&mut receiving, &frame).await.is_none());
            }
            let first = waited(&mut receiving).await;
            assert!(matches!(
                first.kind,
                InboundKind::RelationshipControl { .. }
            ));
            for text in [b"1", b"2"] {
                assert_eq!(waited(&mut receiving).await.message.payload, text);
            }
        }

        /// The same while the VID that the invite introduces is looked up.
        #[tokio::test(start_paused = true)]
        async fn a_referral_waits_for_the_vid_it_introduces() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let sender = Sender::new("did:web:sender.example");
            let introduced = Sender::new("did:web:introduced.org");
            hosts.publish(&sender, SECOND);
            hosts.publish(&introduced, 3 * SECOND);
            let key = |of: &Sender| of.ed.get_private_bytes().try_into().unwrap();
            let packed = affinidi_tsp::message::direct::pack_referral_invite(
                &ControlMessage::invite_referral(&introduced.did),
                &sender.did,
                &to.did,
                &key(&sender),
                &key(&introduced),
                &to.x.get_public_bytes().try_into().unwrap(),
            );
            let referral = to.atm.tsp().encode(&packed.unwrap().bytes);
            relate(&to, &sender).await;
            let mut receiving = receiving(&to);
            assert!(offer(&mut receiving, &referral).await.is_none());
            let later = sender.tsp(&to, MessageType::Direct, b"later");
            assert!(offer(&mut receiving, &later).await.is_none());
            let read = waited(&mut receiving).await;
            assert!(matches!(
                read.kind,
                InboundKind::RelationshipControl { introduces: Some(did), .. }
                    if did == introduced.did
            ));
            assert_eq!(waited(&mut receiving).await.message.payload, b"later");
        }

        /// It is not refused while that VID cannot be looked up.
        #[tokio::test(start_paused = true)]
        async fn a_referral_is_left_while_its_vid_cannot_be_looked_up() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let sender = Sender::new("did:web:sender.example");
            let introduced = Sender::new("did:web:down.example");
            hosts.publish(&sender, SECOND);
            hosts.publish(&introduced, SECOND);
            hosts.down.store(usize::MAX, Ordering::SeqCst);
            let key = |of: &Sender| of.ed.get_private_bytes().try_into().unwrap();
            let packed = affinidi_tsp::message::direct::pack_referral_invite(
                &ControlMessage::invite_referral(&introduced.did),
                &sender.did,
                &to.did,
                &key(&sender),
                &key(&introduced),
                &to.x.get_public_bytes().try_into().unwrap(),
            );
            let referral = to.atm.tsp().encode(&packed.unwrap().bytes);
            relate(&to, &sender).await;
            let mut receiving = receiving(&to);
            assert!(offer(&mut receiving, &referral).await.is_none());
            let next = tokio::time::timeout(900 * SECOND, next_waited(&mut receiving));
            assert!(next.await.is_err());
            assert!(
                receiving.left.has_before(&sender.did, ""),
                "left, not deleted"
            );
            hosts.down.store(0, Ordering::SeqCst);
            assert!(offer(&mut receiving, &referral).await.is_none());
            waited(&mut receiving).await;
            assert!(receiving.left.0.is_empty());
        }

        /// While a host is down, messages of a sender who was silent for long
        /// do not have it asked over and over.
        #[tokio::test(start_paused = true)]
        async fn a_fetch_that_failed_lately_is_not_repeated_for_each_message() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let sender = Sender::new("did:web:down.example");
            hosts.publish(&sender, SECOND);
            relate(&to, &sender).await;
            let mut receiving = receiving(&to);
            let hello = sender.tsp(&to, MessageType::Direct, b"0");
            assert!(offer(&mut receiving, &hello).await.is_none());
            waited(&mut receiving).await;
            let two_days = 48 * 3600 * 1000;
            let seen = to.atm.inner.config.clock().unix_millis() as u64 - two_days;
            to.atm.inner.tsp_key_state.record_seen(&sender.did, seen);
            hosts.down.store(usize::MAX, Ordering::SeqCst);
            let mut asked = Vec::new();
            for n in 1..8u8 {
                let before = hosts.asked();
                let frame = sender.tsp(&to, MessageType::Direct, &[n]);
                assert!(offer(&mut receiving, &frame).await.is_none());
                let next = tokio::time::timeout(15 * SECOND, next_waited(&mut receiving));
                assert!(next.await.is_err());
                asked.push(hosts.asked() - before);
            }
            assert!(asked[0] > 0);
            assert_eq!(asked[1..4], [0, 0, 0], "{asked:?}");
            assert!(asked[4..].iter().sum::<usize>() > 0, "{asked:?}");
        }

        /// Several profiles of one ATM each get a message from a sender who was
        /// silent for long. Each is offered once.
        #[tokio::test(start_paused = true)]
        async fn receive_loops_share_what_they_fetch_again() {
            for after in [0, 1, 5, 15] {
                let hosts = Hosts::default();
                let first = receiver(&hosts).await;
                let sender = Sender::new("did:web:sender.example");
                hosts.publish(&sender, SECOND);
                relate(&first, &sender).await;
                let hello = sender.tsp(&first, MessageType::Direct, b"0");
                let mut before = receiving(&first);
                assert!(offer(&mut before, &hello).await.is_none());
                waited(&mut before).await;
                let two_days = 48 * 3600 * 1000;
                let seen = first.atm.inner.config.clock().unix_millis() as u64 - two_days;
                first.atm.inner.tsp_key_state.record_seen(&sender.did, seen);
                hosts.publish(&sender, after * SECOND);
                let asked = hosts.asked();

                let mut loops = Vec::new();
                for _ in 0..6 {
                    let to = another(&first).await;
                    relate(&to, &sender).await;
                    let frame = sender.tsp(&to, MessageType::Direct, b"hello");
                    let mut receiving = receiving(&to);
                    let read = offer(&mut receiving, &frame).await;
                    loops.push(tokio::spawn(async move {
                        let read = match read {
                            Some(read) => read,
                            None => waited(&mut receiving).await,
                        };
                        read.message.payload
                    }));
                    tokio::time::sleep(Duration::from_millis(u64::from(after) * 100)).await;
                }
                for read in loops {
                    assert_eq!(read.await.unwrap(), b"hello", "after {after}");
                }
                assert!(hosts.asked() - asked <= 2, "they share it");
            }
        }

        /// Messages that do not check out take nothing away from the sender
        /// they name, and a changed key is found.
        #[tokio::test(start_paused = true)]
        async fn a_later_document_is_fetched_beside_the_stream() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let sender = Sender::new("did:web:down.example");
            hosts.publish(&sender, SECOND);
            relate(&to, &sender).await;
            let mut receiving = receiving(&to);
            let first = sender.tsp(&to, MessageType::Direct, b"0");
            assert!(offer(&mut receiving, &first).await.is_none());
            waited(&mut receiving).await;

            hosts.down.store(1, Ordering::SeqCst);
            let changed = Sender::new(&sender.did);
            let forged = changed.tsp(&to, MessageType::Direct, b"new key");
            assert!(offer(&mut receiving, &forged).await.is_none());
            for n in 1..5u8 {
                let good = sender.tsp(&to, MessageType::Direct, &[n]);
                assert!(offer(&mut receiving, &good).await.is_some(), "still read");
                tokio::task::yield_now().await;
            }
            let failed = tokio::time::timeout(3 * SECOND, next_waited(&mut receiving));
            assert!(failed.await.is_err(), "its host is down");
            let good = sender.tsp(&to, MessageType::Direct, b"5");
            assert!(offer(&mut receiving, &good).await.is_some(), "still held");
        }

        #[tokio::test(start_paused = true)]
        async fn a_changed_key_is_found_and_anything_else_refused() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let sender = Sender::new("did:web:sender.example");
            relate(&to, &sender).await;
            let resolver = to.atm.inner.tdk_common.did_resolver().clone();
            let held = serde_json::from_value(sender.document()).unwrap();
            resolver.clone().add_did_document(&sender.did, held).await;
            let changed = Sender::new(&sender.did);
            hosts.publish(&changed, SECOND);
            let mut receiving = receiving(&to);
            let forged = Sender::new(&sender.did).tsp(&to, MessageType::Direct, b"forged");
            let frame = changed.tsp(&to, MessageType::Direct, b"new key");
            for frame in [&forged, &frame] {
                assert!(offer(&mut receiving, frame).await.is_none());
            }
            let read = waited(&mut receiving).await;
            assert_eq!(read.message.payload, b"new key");
            let idle = tokio::time::timeout(3 * SECOND, next_waited(&mut receiving));
            assert!(idle.await.is_err(), "nothing is left waiting");
        }

        /// After a silence, a message is only read by a key that was fetched
        /// since, whoever else asks for the document meanwhile.
        #[tokio::test(start_paused = true)]
        async fn only_a_fetch_confirms_a_key_after_a_silence() {
            for seed in 1..60u64 {
                let hosts = Hosts::default();
                let to = receiver(&hosts).await;
                let sender = Sender::new("did:web:down.example");
                hosts.publish(&sender, SECOND);
                relate(&to, &sender).await;
                let mut loops = [receiving(&to), receiving(&to)];
                let first = sender.tsp(&to, MessageType::Direct, b"0");
                assert!(offer(&mut loops[0], &first).await.is_none());
                waited(&mut loops[0]).await;
                let two_days = 48 * 3600 * 1000;
                let seen = to.atm.inner.config.clock().unix_millis() as u64 - two_days;
                to.atm.inner.tsp_key_state.record_seen(&sender.did, seen);
                hosts.down.store(usize::MAX, Ordering::SeqCst);
                hosts.fails_after.store(3000, Ordering::SeqCst);

                let resolver = to.atm.inner.tdk_common.did_resolver().clone();
                let old: Vec<String> = (1..9u8)
                    .map(|n| sender.tsp(&to, MessageType::Direct, &[n]))
                    .collect();
                let mut direct = tokio::task::JoinSet::new();
                let mut random = seed;
                for _ in 0..200 {
                    random = random
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1);
                    let (a, b) = ((random >> 40) as usize, (random >> 50) as usize);
                    let frame = &old[a % old.len()];
                    match b % 6 {
                        0 | 1 => {
                            let read = offer(&mut loops[b % 2], frame).await;
                            assert!(read.is_none(), "read by a loop, seed {seed}");
                        }
                        2 => {
                            let (atm, profile) = (to.atm.clone(), to.profile.clone());
                            let qb2 = atm.tsp().decode(frame).unwrap();
                            direct.spawn(async move {
                                atm.tsp().unpack_message(&profile, &qb2).await.is_ok()
                            });
                        }
                        // The document held here expires.
                        3 => drop(resolver.remove(&sender.did).await),
                        _ => {
                            let wait = Duration::from_millis(a as u64 % 4000);
                            for receiving in &mut loops {
                                let read = tokio::time::timeout(wait, next_waited(receiving));
                                assert!(read.await.is_err(), "read late, seed {seed}");
                            }
                        }
                    }
                    while let Some(read) = direct.try_join_next() {
                        assert!(!read.unwrap(), "read directly, seed {seed}");
                    }
                }

                // Its host is back. If it changed its keys, the old one is refused.
                let changed = seed % 2 == 0;
                let now = Sender::new(&sender.did);
                hosts.publish(if changed { &now } else { &sender }, SECOND);
                hosts.down.store(0, Ordering::SeqCst);
                let mut again = receiving(&to);
                let last = sender.tsp(&to, MessageType::Direct, b"last");
                let mut read = false;
                for _ in 0..100 {
                    read |= offer(&mut again, &last).await.is_some();
                    let next = tokio::time::timeout(10 * SECOND, next_waited(&mut again));
                    read |= next.await.is_ok();
                }
                assert_eq!(read, !changed, "seed {seed}");
            }
        }

        /// An invite is given up before a payload that came after it: the
        /// payload is left too, not refused for want of a relationship.
        #[tokio::test(start_paused = true)]
        async fn what_follows_an_invite_that_was_left_is_left_too() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let sender = Sender::new("did:web:down.example");
            hosts.publish(&sender, SECOND);
            hosts.down.store(usize::MAX, Ordering::SeqCst);
            let mut receiving = receiving(&to);
            let invite = ControlMessage::invite().encode();
            let invite = sender.tsp(&to, MessageType::Control, &invite);
            let payload = sender.tsp(&to, MessageType::Direct, b"hello");
            let later = sender.tsp(&to, MessageType::Direct, b"later");
            assert!(offer(&mut receiving, &invite).await.is_none());
            for (wait, frame) in [(300, &payload), (330, &later)] {
                let next = tokio::time::timeout(wait * SECOND, next_waited(&mut receiving));
                assert!(next.await.is_err());
                assert!(offer(&mut receiving, frame).await.is_none());
            }
            assert!(receiving.left.has_before(&sender.did, ""), "the invite");
            hosts.down.store(0, Ordering::SeqCst);
            let next = tokio::time::timeout(600 * SECOND, next_waited(&mut receiving));
            assert!(next.await.is_err());
            // The mediator still has all three, and offers them again.
            let mut read = 0;
            for frame in [&invite, &payload, &later] {
                read += usize::from(offer(&mut receiving, frame).await.is_some());
            }
            assert_eq!(read, 3);
            assert!(receiving.left.0.is_empty());
        }

        /// Without anything before it, such a payload is refused for good.
        #[tokio::test(start_paused = true)]
        async fn a_payload_without_a_relationship_is_still_refused() {
            let hosts = Hosts::default();
            let to = receiver(&hosts).await;
            let sender = Sender::new("did:web:sender.example");
            let resolver = to.atm.inner.tdk_common.did_resolver().clone();
            let held = serde_json::from_value(sender.document()).unwrap();
            resolver.clone().add_did_document(&sender.did, held).await;
            let payload = sender.tsp(&to, MessageType::Direct, b"hello");
            let read = |after| tsp_to_inbound(&to.atm, &to.profile, &payload, after);
            assert!(matches!(read(false).await, Ok(None)));
            assert!(read(true).await.is_err());
        }

        #[tokio::test(start_paused = true)]
        async fn what_is_remembered_of_frames_left_is_bounded() {
            let mut left = Left::default();
            for n in 0..2 * Left::MAX {
                left.add(&format!("did:web:h{n}.example"), "a");
            }
            assert_eq!(left.0.len(), Left::MAX);
            let one = "did:web:one.example";
            for id in ["a", "b", "b"] {
                left.add(one, id);
            }
            assert!(left.has_before(one, "b"));
            assert!(!left.has_before(one, "a"));
            left.settle(one, "a");
            assert!(!left.has_before(one, "b"));
            assert!(left.has_before(one, "c"), "b is still there");
            left.settle(one, "b");
            assert!(!left.has_before(one, "c"));
            for n in 0..2 * Left::MAX_IDS {
                left.add(one, &n.to_string());
            }
            assert_eq!(left.0[one].ids.len(), Left::MAX_IDS);
            for n in 0..Left::MAX_IDS {
                left.settle(one, &n.to_string());
            }
            assert!(left.has_before(one, "c"), "there were more");
            left.add(one, "late");
            assert!(left.has_before(one, "late"), "those came before it");
            tokio::time::advance(Left::TTL).await;
            assert!(!left.has_before(one, "c"));
        }
    }
}
