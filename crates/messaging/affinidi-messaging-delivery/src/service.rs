//! The `MessagingService` front-end — the API services call — over **N
//! transports** + one outbox, with a single merged inbound dispatcher.
//!
//! A service holds any number of transports (add/remove/promote at runtime) so
//! it can run a mediator lifecycle — migrate/rollback/drain — over the delivery
//! layer, while outbound always routes through the current **primary**. The
//! single-transport API (`new`/`with_receipts`) is a thin shim over the
//! multi-transport core: it installs one `"default"` transport as the primary.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use affinidi_messaging_core::{
    ConnState, DeliveryScope, Inbound, InboundAck, MessageTransport, MessagingError, OutboxStatus,
    ReceivedMessage, SendReceipt, TransportKind,
};
use futures_util::stream::{self, BoxStream, StreamExt};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::ack::{AckQueue, AckStats};
use crate::clock::now_unix_ms;
use crate::confirm::confirm_delivered_by;
use crate::inbox::{
    CLASSIFY_TIMEOUT, INBOX_REAP_INTERVAL, InMemoryInboxStore, InboxError, InboxKey, InboxRecord,
    InboxRetention, InboxState, InboxStore, Recorded, SenderClass, SenderClassifier,
};
use crate::outbox::{Key, OutboxEntry, OutboxState, OutboxStore};
use crate::reach::ReceiptReach;
use crate::receipt::{self, PackedReceipt, ReceiptPacker, ReceiptPolicy, ReceiptRequest};

/// The delivery guarantee for a [`MessagingService::send`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Delivery {
    /// Fire-and-forget: send once, surface the hop result, do NOT persist. For
    /// non-critical, self-healing traffic (heartbeats, pings, presence).
    BestEffort,
    /// Delivery-critical: write to the durable outbox and retry until acked or
    /// the window expires. For credential issuance, consent/step-up pushes,
    /// registry writes, webvh publishes.
    Guaranteed {
        /// Dedup anchor: a send under a key that already has an outbox entry
        /// enqueues and transmits nothing, and reports that entry's state.
        /// `None` derives a unique key, returned in
        /// [`Sent::Accepted::idempotency_key`](Sent::Accepted).
        idempotency_key: Option<Key>,
        /// `None` = no ordering constraint; `Some(k)` = per-`k` FIFO of
        /// hop-acceptance (see [`OutboxEntry::ordering_key`]).
        ordering_key: Option<Key>,
        /// The delivery window — the acceptable recovery time before the entry
        /// settles visibly (never a silent success).
        deliver_by: Duration,
    },
}

/// The outcome of a send. Distinguishes handed-off from confirmed, so a caller
/// can no longer log a merely-queued message as "delivered".
///
/// A `Guaranteed` send always names its idempotency key — the one the caller
/// supplied, or the one generated for it — so the caller can follow the
/// delivery with [`MessagingService::delivery_state`]. A `Guaranteed` send
/// under a key that already has an outbox entry reports that entry's state
/// rather than enqueueing it again.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Sent {
    /// Hop-accepted (`BestEffort`, `idempotency_key: None`), or held in the
    /// outbox and not yet settled (`Guaranteed`: queued, or already `Sent`) —
    /// handed off, **not** confirmed delivered.
    Accepted {
        /// The outbox key of a `Guaranteed` send; `None` for `BestEffort`.
        idempotency_key: Option<Key>,
    },
    /// A `Guaranteed` send whose key already settled `Delivered`: positive
    /// end-to-end evidence was received. Nothing was sent again.
    Delivered {
        /// The outbox key.
        idempotency_key: Key,
    },
    /// A `Guaranteed` send whose key already settled `Unconfirmed`: the window
    /// passed with no evidence — a truthful "we can't know". Nothing was sent
    /// again; [`MessagingService::retry`] re-queues it.
    Unconfirmed {
        /// The outbox key.
        idempotency_key: Key,
    },
    /// A `Guaranteed` send whose key already settled `Failed`. Nothing was sent
    /// again; [`MessagingService::retry`] re-queues it.
    Failed {
        /// The outbox key.
        idempotency_key: Key,
    },
}

impl Sent {
    /// The outbox idempotency key, for a `Guaranteed` send.
    pub fn idempotency_key(&self) -> Option<&str> {
        match self {
            Sent::Accepted { idempotency_key } => idempotency_key.as_deref(),
            Sent::Delivered { idempotency_key }
            | Sent::Unconfirmed { idempotency_key }
            | Sent::Failed { idempotency_key } => Some(idempotency_key),
        }
    }

    /// The outcome a `Guaranteed` send reports for an entry in `state`.
    fn of_entry(idempotency_key: Key, state: OutboxState) -> Self {
        match state {
            OutboxState::Delivered => Sent::Delivered { idempotency_key },
            OutboxState::Unconfirmed => Sent::Unconfirmed { idempotency_key },
            OutboxState::Failed => Sent::Failed { idempotency_key },
            // Queued, Sent, or a state added later: held, not settled.
            _ => Sent::Accepted {
                idempotency_key: Some(idempotency_key),
            },
        }
    }
}

/// Aggregated messaging connectivity for a health endpoint — read off each
/// transport's live `connection_state()`, never a boot-time latch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessagingStatus {
    /// The primary is connected AND every other transport is connected.
    Connected,
    /// The primary is connected but at least one secondary transport is down or
    /// reconnecting — outbound is fine, but the service is not at full strength.
    Degraded,
    /// There is no primary, or the primary is down or reconnecting.
    Disconnected,
}

/// Identifies a transport within a [`MessagingService`]. `"default"` is the id
/// of the transport installed by [`MessagingService::new`].
pub type TransportId = String;

/// A `request` waiting for its reply: the peer the request was sent to, and
/// where that peer's reply goes.
struct Waiter {
    peer: String,
    reply: oneshot::Sender<ReceivedMessage>,
}

type WaiterMap = Arc<Mutex<HashMap<String, Waiter>>>;

/// Unsolicited inbound messages buffered per subscriber.
///
/// Each subscriber has its own bounded queue of this many messages, read by
/// its `subscribe()` stream, and in front of it a bounded wait queue of
/// [`SUBSCRIBER_WAIT_BUFFER`] offers served by a task of its own. The
/// dispatcher never waits on a subscriber: it puts a message straight into a
/// queue that has room, and otherwise hands it to that subscriber's task,
/// which waits up to [`SUBSCRIBER_SEND_TIMEOUT`] for room. A stalled
/// subscriber therefore delays nothing else — not request replies, not
/// receipts, not the other subscribers (#1168).
///
/// A message is acked (deleted at the mediator), and receipted, only once it
/// is recorded in the [`InboxStore`] (when the inbox covers it) and every live
/// subscriber it was offered to has taken it into its queue: backpressure, not
/// loss. One that a subscriber could not take — its wait queue was full, or
/// the wait ran out — is left unacked, so the mediator offers it again; the
/// subscribers that did take it are recorded
/// ([`InboxRecord::handed_to`](crate::inbox::InboxRecord::handed_to)), and the
/// copy is offered only to the ones that missed it.
///
/// Taken into a queue is not processed. The inbox record stays
/// [`Pending`](InboxState::Pending) until every subscriber it was queued to
/// has taken it from its stream (or gone away), so a message still buffered
/// here when the process stops is redelivered from a durable inbox by
/// [`MessagingService::redeliver_pending`].
const SUBSCRIBE_BUFFER: usize = 256;

/// Offers waiting, per subscriber, for room in its full queue. Past it a
/// message is missed by that subscriber at once (and re-offered later, see
/// [`SUBSCRIBE_BUFFER`]), so a stalled subscriber holds at most this many
/// waiting offers and one task.
const SUBSCRIBER_WAIT_BUFFER: usize = 64;

/// How long a subscriber's task waits for room in its full queue before that
/// subscriber counts as having missed the message. It runs off the
/// dispatcher, which carries on meanwhile.
pub(crate) const SUBSCRIBER_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Inbound messages queued between the transports and the dispatcher.
///
/// The dispatcher handles one message at a time (a store read, then an ack of
/// up to [`ACK_TIMEOUT`]), so a transport can deliver faster than it drains.
/// When this fills, each transport's forwarder waits for room before it reads
/// the next message from its transport, and the transport holds the rest
/// unacknowledged at its source, where they are redelivered rather than lost.
/// Nothing is dropped; the forwarder logs the stall once per episode.
const INBOUND_BUFFER: usize = 1024;

static KEY_SEQ: AtomicU64 = AtomicU64::new(0);

/// One installed transport plus the forwarder task pumping its `inbound()` into
/// the service's merged inbound channel.
struct TransportSlot {
    transport: Arc<dyn MessageTransport>,
    forwarder: JoinHandle<()>,
}

/// The shared, cloneable core of a [`MessagingService`]. Held behind an `Arc`
/// so the dispatcher, the outbound [`PrimaryTransport`] handle, and the public
/// API all see the same live set of transports and the same primary.
struct ServiceInner {
    /// Every installed transport, keyed by id. Guarded by a `std::sync::Mutex`;
    /// the `Arc<dyn MessageTransport>` is always cloned out before any `.await`.
    transports: Mutex<HashMap<TransportId, TransportSlot>>,
    /// The transport outbound (send/request/drain) currently routes through.
    primary: Mutex<Option<TransportId>>,
    outbox: Arc<dyn OutboxStore>,
    waiters: WaiterMap,
    /// One slot per `subscribe()` stream; closed ones are pruned as they are
    /// found.
    subscribers: Mutex<Vec<SubscriberSlot>>,
    /// The receiving side's record of what it took from a transport: written
    /// before an unsolicited message is acked or receipted, and the dedup
    /// anchor for later copies. Replaceable until the first subscriber exists
    /// ([`MessagingService::with_inbox`]).
    inbox: RwLock<Arc<dyn InboxStore>>,
    /// The handoff of each inbox-covered message being recorded, offered, or
    /// still held in a subscriber queue in this process. An entry exists only
    /// while one of those is true, so the map is bounded by the subscriber
    /// queues. A copy arriving meanwhile is not recorded or queued again.
    handoffs: Mutex<HashMap<InboxKey, KeyHandoff>>,
    /// Decides which senders the inbox admits as known
    /// ([`MessagingService::with_sender_classifier`]); `None` admits every
    /// sender as known.
    classifier: RwLock<Option<Arc<dyn SenderClassifier>>>,
    /// How long inbox records are kept; applied every [`INBOX_REAP_INTERVAL`].
    inbox_retention: RwLock<InboxRetention>,
    /// How many times `redeliver_pending` has handed each pending record over
    /// in this process, so a record no subscriber takes is not re-queued
    /// forever. Pruned to the current pending set on every call.
    redeliveries: Mutex<HashMap<InboxKey, u32>>,
    /// Rate limit for the warning logged when the inbox refuses a record.
    refusal_log: Mutex<RateLimitedLog>,
    /// The same for messages dropped because a name in them is too long.
    dropped_log: Mutex<RateLimitedLog>,
    receipt_packer: Option<Arc<dyn ReceiptPacker>>,
    /// Decides which senders are sent the receipts they ask for, and charges
    /// the work to their bound ([`MessagingService::with_receipt_policy`]);
    /// `None` sends no receipts (VTI-TRN-061).
    receipt_policy: RwLock<Option<Arc<dyn ReceiptPolicy>>>,
    /// Recipients whose receipts have settled one of this service's deliveries
    /// — the recipients known to send receipts (VTI-TRN-064 item 1).
    reach: Arc<ReceiptReach>,
    /// Every transport's forwarder sends `(source id, inbound)` here; the single
    /// dispatcher drains it.
    inbound_tx: mpsc::Sender<(TransportId, Inbound)>,
    /// A permanently-`Disconnected` signal handed out by the primary handle when
    /// there is no primary, so `connection_state()` always returns a live watch.
    fallback_conn: watch::Sender<ConnState>,
    /// Acks that could not be delivered when they fell due, plus the counters
    /// describing what has happened to acks overall. An ack is a delete at the
    /// mediator, so one that is dropped leaves a handled message queued against
    /// its sender — see [`crate::ack`].
    acks: AckQueue,
    /// Until when the dispatcher parks acks without awaiting them, after one
    /// ran the full [`ACK_TIMEOUT`]. See [`ack_via_source`].
    ack_slow_until: Mutex<Option<tokio::time::Instant>>,
}

/// A `subscribe()` stream's id: unique to one stream of one process, and
/// distinct across restarts (it starts with the process id and start time),
/// so a record's [`handed_to`](crate::inbox::InboxRecord::handed_to) never
/// matches a subscriber of a later process.
fn next_subscriber_id() -> String {
    static INSTANCE: OnceLock<String> = OnceLock::new();
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let instance = INSTANCE.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{:x}.{nanos:x}", std::process::id())
    });
    format!("{instance}.{}", SEQ.fetch_add(1, Ordering::Relaxed))
}

/// One `subscribe()` stream, as the dispatcher sees it.
#[derive(Clone)]
struct SubscriberSlot {
    id: String,
    /// The stream's queue ([`SUBSCRIBE_BUFFER`]).
    queue: mpsc::Sender<Queued>,
    /// Offers waiting for room in a full queue ([`SUBSCRIBER_WAIT_BUFFER`]),
    /// served by the subscriber's own task ([`run_subscriber_feeder`]).
    intake: mpsc::Sender<Offer>,
    /// Offers accepted into `intake` and not yet resolved. While any are, the
    /// dispatcher queues behind them rather than overtaking them.
    waiting: Arc<AtomicUsize>,
}

/// One unsolicited message in a subscriber's queue, with the holder that
/// accounts for it in its inbox handoff.
struct Queued {
    inbound: Inbound,
    holder: Option<Holder>,
}

/// A message waiting for room in a subscriber's full queue.
struct Offer {
    queued: Queued,
    deadline: tokio::time::Instant,
    round: Arc<Round>,
}

/// One subscriber's share of an inbox-covered message's handoff ([`KeyHandoff`]).
/// Resolved when it is dropped: taken if the subscriber's stream yielded the
/// message; not taken if it was dropped unread (the subscriber went away, or
/// the offer was missed).
struct Holder {
    inner: Weak<ServiceInner>,
    key: InboxKey,
    taken: bool,
}

impl Holder {
    /// The subscriber's stream yielded the message.
    fn take(mut self) {
        self.taken = true;
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            release_holder(&inner, &self.key, self.taken);
        }
    }
}

/// The in-process handoff of one inbox-covered message.
///
/// The record is marked [`Consumed`](InboxState::Consumed) once nothing is in
/// progress (`busy`, `unresolved`, `holders` all clear), at least one holder
/// was taken, and no live subscriber missed it. Otherwise, once nothing is in
/// progress, the entry goes and the record stays pending — with the
/// subscribers that took it recorded (on a partial handoff), so a re-offer
/// skips them.
#[derive(Default)]
struct KeyHandoff {
    /// The dispatcher (or `redeliver_pending`) is recording or offering it.
    busy: bool,
    /// Subscribers whose queue took it.
    handed: HashSet<String>,
    /// Subscribers that missed it in the latest offer to them.
    missed: HashSet<String>,
    /// Holders not yet resolved (queued, or waiting in a subscriber's task).
    holders: usize,
    /// Offers still waiting in a subscriber's task.
    unresolved: usize,
    /// A holder was taken from a stream.
    any_taken: bool,
    /// The record is being marked consumed.
    consuming: bool,
}

/// What became of one offer to one subscriber.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfferOutcome {
    /// Its queue took it.
    Taken,
    /// Its queue had no room in time (or its wait queue was full).
    Missed,
    /// The subscriber went away.
    Closed,
}

/// One offer of a message to a set of subscribers, and what to do once every
/// offer in it has resolved.
struct Round {
    inner: Weak<ServiceInner>,
    key: Option<InboxKey>,
    /// One for the offering side until it has made every offer, plus one per
    /// offer waiting in a subscriber's task. Whoever brings it to zero settles
    /// the round.
    remaining: AtomicUsize,
    taken: AtomicUsize,
    missed: AtomicUsize,
    then: Mutex<Option<AfterRound>>,
}

/// What settles a [`Round`] that finished off the dispatcher.
enum AfterRound {
    /// A message from a transport: ack and receipt it, or leave it.
    Dispatch(DispatchCtx),
    /// A pending record handed over again by `redeliver_pending`.
    Redeliver,
}

/// What the dispatcher needs to settle one inbound message after its handoff.
#[derive(Clone)]
struct DispatchCtx {
    src_id: TransportId,
    ack: InboundAck,
    receipt: Option<ReceiptRequest>,
    thread_id: Option<String>,
}

impl Round {
    fn new(inner: &Arc<ServiceInner>, key: Option<InboxKey>, then: AfterRound) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::downgrade(inner),
            key,
            remaining: AtomicUsize::new(1),
            taken: AtomicUsize::new(0),
            missed: AtomicUsize::new(0),
            then: Mutex::new(Some(then)),
        })
    }

    fn count(&self, outcome: OfferOutcome) {
        match outcome {
            OfferOutcome::Taken => self.taken.fetch_add(1, Ordering::AcqRel),
            OfferOutcome::Missed => self.missed.fetch_add(1, Ordering::AcqRel),
            OfferOutcome::Closed => 0,
        };
    }

    /// The handoff this round amounts to, once every offer has resolved.
    fn handoff(&self, handed: Vec<String>) -> Handoff {
        let taken = self.taken.load(Ordering::Acquire);
        let missed = self.missed.load(Ordering::Acquire);
        match (taken, missed) {
            (0, _) => Handoff::Leave,
            (_, 0) => Handoff::Ack(self.key.clone()),
            _ => Handoff::Partial {
                key: self.key.clone(),
                handed,
                taken,
                missed,
            },
        }
    }
}

/// One holder of `key` resolved.
fn release_holder(inner: &Arc<ServiceInner>, key: &InboxKey, taken: bool) {
    {
        let mut handoffs = lock_handoffs(inner);
        let Some(st) = handoffs.get_mut(key) else {
            return;
        };
        st.holders = st.holders.saturating_sub(1);
        st.any_taken |= taken;
    }
    maybe_settle(inner, key);
}

/// One offer waiting in `subscriber`'s task resolved.
fn resolve_offer(round: &Arc<Round>, subscriber: &str, outcome: OfferOutcome) {
    round.count(outcome);
    let inner = round.inner.upgrade();
    let mut handed = Vec::new();
    let last = match (&inner, &round.key) {
        (Some(inner), Some(key)) => {
            let mut handoffs = lock_handoffs(inner);
            if let Some(st) = handoffs.get_mut(key) {
                match outcome {
                    OfferOutcome::Taken => {
                        st.handed.insert(subscriber.to_string());
                    }
                    OfferOutcome::Missed => {
                        st.missed.insert(subscriber.to_string());
                    }
                    OfferOutcome::Closed => {}
                }
                st.unresolved = st.unresolved.saturating_sub(1);
            }
            // Under the same lock, so the entry cannot be settled away
            // before the subscribers that took it are read.
            let last = round.remaining.fetch_sub(1, Ordering::AcqRel) == 1;
            if last && let Some(st) = handoffs.get(key) {
                handed = st.handed.iter().cloned().collect();
            }
            last
        }
        _ => round.remaining.fetch_sub(1, Ordering::AcqRel) == 1,
    };
    if last {
        finish_round(round, handed);
    }
    if let (Some(inner), Some(key)) = (&inner, &round.key) {
        maybe_settle(inner, key);
    }
}

/// Settle a round whose last offer resolved off the dispatcher.
fn finish_round(round: &Arc<Round>, handed: Vec<String>) {
    let then = round
        .then
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let (Some(then), Some(inner)) = (then, round.inner.upgrade()) else {
        return;
    };
    let handoff = round.handoff(handed);
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        tracing::warn!("a subscriber handoff finished outside a Tokio runtime; left unacked");
        return;
    };
    runtime.spawn(async move {
        match then {
            AfterRound::Dispatch(ctx) => settle_dispatch(&inner, ctx, handoff).await,
            AfterRound::Redeliver => {
                if let Handoff::Partial {
                    key: Some(key),
                    handed,
                    ..
                } = handoff
                {
                    persist_handed(&inner, &key, &handed).await;
                }
            }
        }
    });
}

/// Settle `key`'s handoff if nothing about it is still in progress.
fn maybe_settle(inner: &Arc<ServiceInner>, key: &InboxKey) {
    // Read before the handoff lock: the two are never held together.
    let live: HashSet<String> = live_subscribers(inner).into_iter().map(|s| s.id).collect();
    let mut handoffs = lock_handoffs(inner);
    let Some(st) = handoffs.get_mut(key) else {
        return;
    };
    if st.busy || st.unresolved > 0 || st.holders > 0 || st.consuming {
        return;
    }
    let missed_by_a_live_subscriber = st.missed.iter().any(|id| live.contains(id));
    if missed_by_a_live_subscriber || !st.any_taken {
        // Stays pending: a live subscriber still lacks it (it is re-offered
        // with the next copy, or by `redeliver_pending`), or nobody took it.
        handoffs.remove(key);
        return;
    }
    st.consuming = true;
    drop(handoffs);
    let inbox = inner.inbox();
    let consumed = key.clone();
    let weak = Arc::downgrade(inner);
    let mark = async move {
        let key = consumed;
        // No readable clock: keep the anchor rather than have the reaper take
        // it at once; the store's bounds still evict it.
        let now = now_unix_ms().unwrap_or(u64::MAX);
        if let Err(e) = inbox.mark_consumed(&key, now).await {
            tracing::warn!(
                error = %e,
                sender = %key.sender,
                id = %key.id,
                "could not mark an inbox record consumed; it stays pending and may be redelivered"
            );
        }
        // Only once the store says consumed: until then a copy arriving finds
        // the entry and is not queued again.
        if let Some(inner) = weak.upgrade() {
            lock_handoffs(&inner).remove(&key);
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            runtime.spawn(mark);
        }
        Err(_) => {
            tracing::warn!(
                "subscribe() stream polled outside a Tokio runtime; the inbox record stays pending"
            );
            lock_handoffs(inner).remove(key);
        }
    }
}

fn lock_handoffs(inner: &ServiceInner) -> std::sync::MutexGuard<'_, HashMap<InboxKey, KeyHandoff>> {
    inner
        .handoffs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Record `handed` as the subscribers that took `key`'s record, so a re-offer
/// skips them.
async fn persist_handed(inner: &ServiceInner, key: &InboxKey, handed: &[String]) {
    if handed.is_empty() {
        return;
    }
    match inner.inbox().mark_handed_off(key, handed).await {
        Ok(true) => {}
        Ok(false) => tracing::debug!(
            sender = %key.sender,
            id = %key.id,
            "the inbox store does not track per-subscriber handoff; a re-offer may reach \
             subscribers that already took the message"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            sender = %key.sender,
            id = %key.id,
            "could not record which subscribers took a partially handed-off message; a re-offer \
             may reach them again"
        ),
    }
}

/// A subscriber's task: put each offer waiting for room into its queue, up to
/// the offer's deadline. Ends once its slot is gone and its offers drained.
async fn run_subscriber_feeder(
    id: String,
    queue: mpsc::Sender<Queued>,
    mut intake: mpsc::Receiver<Offer>,
    waiting: Arc<AtomicUsize>,
) {
    while let Some(Offer {
        queued,
        deadline,
        round,
    }) = intake.recv().await
    {
        let outcome = match tokio::time::timeout_at(deadline, queue.send(queued)).await {
            Ok(Ok(())) => OfferOutcome::Taken,
            Ok(Err(_closed)) => OfferOutcome::Closed,
            Err(_elapsed) => OfferOutcome::Missed,
        };
        waiting.fetch_sub(1, Ordering::AcqRel);
        resolve_offer(&round, &id, outcome);
    }
}

/// A warning logged at most once per [`REFUSAL_LOG_INTERVAL`], counting the
/// occurrences it stood for.
#[derive(Default)]
struct RateLimitedLog {
    last: Option<tokio::time::Instant>,
    suppressed: u64,
}

/// See [`RateLimitedLog`].
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

impl RateLimitedLog {
    /// How many lines were left out since the last one, or `None` when this
    /// one is left out as well.
    fn due(&mut self) -> Option<u64> {
        let now = tokio::time::Instant::now();
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < REFUSAL_LOG_INTERVAL)
        {
            self.suppressed += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// The longest message id and thread id that are taken, in bytes. A Trust Task
/// document id has at most 256 bytes and a delivery id 256 characters.
const MAX_ID_BYTES: usize = 1024;

/// The longest sender and recipient that are taken, in bytes: the longest DID
/// the Trust Task specifications admit.
const MAX_PARTY_BYTES: usize = 8192;

/// Which name in `item` is longer than this service keeps, and its length. The
/// sender chooses all of them, and they are kept long after the payload.
fn too_long(item: &Inbound) -> Option<(&'static str, usize)> {
    let message = &item.message;
    [
        ("message id", message.id.len(), MAX_ID_BYTES),
        (
            "thread id",
            item.thread_id.as_ref().map_or(0, String::len),
            MAX_ID_BYTES,
        ),
        (
            "sender",
            message.sender.as_ref().map_or(0, String::len),
            MAX_PARTY_BYTES,
        ),
        ("recipient", message.recipient.len(), MAX_PARTY_BYTES),
    ]
    .into_iter()
    .find_map(|(name, len, max)| (len > max).then_some((name, len)))
}

/// How many times `redeliver_pending` hands one record over in a process
/// before it stops trying and says so.
const MAX_REDELIVERIES: u32 = 3;

impl ServiceInner {
    fn inbox(&self) -> Arc<dyn InboxStore> {
        self.inbox
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Log an inbox refusal, at most once per [`REFUSAL_LOG_INTERVAL`].
    fn log_refusal(&self, key: &InboxKey, why: &str) {
        let mut log = self
            .refusal_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(suppressed) = log.due() else {
            return;
        };
        tracing::warn!(
            sender = %key.sender,
            reason = why,
            suppressed,
            "inbox refused an inbound message; leaving it unacked at the mediator \
             (backpressure). Further refusals are logged once a minute"
        );
    }

    /// Log a message dropped by [`too_long`], at most once per
    /// [`REFUSAL_LOG_INTERVAL`]. Names the transport's own handle, never the
    /// text that is too long.
    fn log_dropped(&self, transport: &str, ack: &InboundAck, name: &str, bytes: usize) {
        let mut log = self
            .dropped_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(suppressed) = log.due() {
            tracing::warn!(
                transport,
                frame = %ack.0,
                name,
                bytes,
                suppressed,
                "dropping an inbound message: a name in it is too long. Further ones are logged \
                 once a minute"
            );
        }
    }

    fn classifier(&self) -> Option<Arc<dyn SenderClassifier>> {
        self.classifier
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Install `transport` under `id`: spawn its forwarder (pumping `inbound()`
    /// into the merged channel), store the slot, and update the primary.
    ///
    /// Non-async on purpose — it only spawns a task and takes `std::sync`
    /// locks, so the non-async constructors (`new`/`with_receipts`) can call it.
    /// With `make_primary` it becomes the primary unconditionally; otherwise it
    /// becomes the primary only if there is none yet.
    fn add_transport_inner(
        &self,
        id: TransportId,
        transport: Arc<dyn MessageTransport>,
        make_primary: bool,
    ) {
        let forwarder = tokio::spawn(forward_inbound(
            id.clone(),
            transport.inbound(),
            self.inbound_tx.clone(),
        ));

        let slot = TransportSlot {
            transport,
            forwarder,
        };
        if let Some(old) = self
            .transports
            .lock()
            .expect("transports mutex")
            .insert(id.clone(), slot)
        {
            // Replacing an id: stop the old forwarder so it doesn't keep pumping.
            old.forwarder.abort();
        }

        let mut primary = self.primary.lock().expect("primary mutex");
        if make_primary || primary.is_none() {
            *primary = Some(id);
        }
    }

    /// Drop a transport: abort its forwarder, remove the slot, and clear the
    /// primary if it was the one removed.
    fn remove_transport(&self, id: &str) {
        let removed = self.transports.lock().expect("transports mutex").remove(id);
        if let Some(slot) = removed {
            slot.forwarder.abort();
        }
        let mut primary = self.primary.lock().expect("primary mutex");
        if primary.as_deref() == Some(id) {
            *primary = None;
        }
    }

    /// Make `id` the primary. `Err` if `id` is not a currently-installed
    /// transport.
    fn promote(&self, id: &str) -> Result<(), MessagingError> {
        if !self
            .transports
            .lock()
            .expect("transports mutex")
            .contains_key(id)
        {
            return Err(MessagingError::Transport(format!(
                "cannot promote unknown transport: {id}"
            )));
        }
        *self.primary.lock().expect("primary mutex") = Some(id.to_string());
        Ok(())
    }

    /// The current primary's transport, cloned out of the lock (so callers may
    /// `.await` on it without holding the guard). `None` if there is no primary.
    fn primary_transport(&self) -> Option<Arc<dyn MessageTransport>> {
        let id = self.primary.lock().expect("primary mutex").clone()?;
        self.transports
            .lock()
            .expect("transports mutex")
            .get(&id)
            .map(|slot| slot.transport.clone())
    }

    /// A source transport by id, cloned out of the lock, or `None` if it was
    /// removed since the inbound item was forwarded.
    fn transport_by_id(&self, id: &str) -> Option<Arc<dyn MessageTransport>> {
        self.transports
            .lock()
            .expect("transports mutex")
            .get(id)
            .map(|slot| slot.transport.clone())
    }

    /// Every transport's id and live connection state.
    fn transport_states(&self) -> Vec<(TransportId, ConnState)> {
        self.transports
            .lock()
            .expect("transports mutex")
            .iter()
            .map(|(id, slot)| (id.clone(), *slot.transport.connection_state().borrow()))
            .collect()
    }

    /// One transport's live connection state, or `None` if not installed.
    fn transport_state(&self, id: &str) -> Option<ConnState> {
        self.transports
            .lock()
            .expect("transports mutex")
            .get(id)
            .map(|slot| *slot.transport.connection_state().borrow())
    }

    /// Aggregate connectivity across all transports (see [`MessagingStatus`]).
    fn status(&self) -> MessagingStatus {
        let Some(primary_id) = self.primary.lock().expect("primary mutex").clone() else {
            return MessagingStatus::Disconnected;
        };
        let transports = self.transports.lock().expect("transports mutex");
        let Some(primary) = transports.get(&primary_id) else {
            return MessagingStatus::Disconnected;
        };
        if !matches!(
            *primary.transport.connection_state().borrow(),
            ConnState::Connected
        ) {
            return MessagingStatus::Disconnected;
        }
        // Primary is connected: full strength only if every transport is.
        let all_connected = transports.values().all(|slot| {
            matches!(
                *slot.transport.connection_state().borrow(),
                ConnState::Connected
            )
        });
        if all_connected {
            MessagingStatus::Connected
        } else {
            MessagingStatus::Degraded
        }
    }
}

/// The delivery-layer front-end over **N transports** + one outbox.
///
/// Outbound (`send`/`request`, and the outbox drain via [`primary_handle`]) goes
/// through the current **primary** transport. Inbound from **every** installed
/// transport is merged into a **single dispatcher**: it routes replies (matched
/// by thread id) to `request` waiters and everything else to `subscribe`, and
/// acks each message **once, after handoff, over the transport it arrived on**.
///
/// [`primary_handle`]: MessagingService::primary_handle
pub struct MessagingService {
    inner: Arc<ServiceInner>,
    _dispatcher: JoinHandle<()>,
    /// Retries acks the dispatcher could not deliver. Aborted with the service,
    /// like the dispatcher — a parked ack outliving its service would be acking
    /// for a transport set that no longer exists.
    _ack_retry: JoinHandle<()>,
    /// Applies the inbox retention every [`INBOX_REAP_INTERVAL`].
    _inbox_reap: JoinHandle<()>,
}

impl MessagingService {
    /// Build the service over `transport` + `outbox` and start the inbound
    /// dispatcher. Must be called inside a Tokio runtime. Installs `transport`
    /// as the `"default"` primary.
    ///
    /// The receipt **consume** half is always active — an inbound receipt from
    /// an entry's recipient confirms it `Sent → Delivered`. To also **emit**
    /// receipts for messages that ask for one, build with
    /// [`with_receipts`](Self::with_receipts).
    pub fn new(transport: Arc<dyn MessageTransport>, outbox: Arc<dyn OutboxStore>) -> Self {
        let svc = Self::build_empty(outbox, None);
        svc.inner
            .add_transport_inner("default".to_string(), transport, true);
        svc
    }

    /// Build the service and, additionally, **emit** a fire-and-forget
    /// `messaging/receipt/0.1` for every message that asks for one
    /// ([`Inbound::delivery_id`]), using `receipt_packer` to build and seal it
    /// to the sender. This is what lets a peer's outbox entry settle
    /// `Delivered` with no application-protocol reply, across mediators.
    /// Installs `transport` as the `"default"` primary.
    ///
    /// A receipt is sent only for a message that asked, only to the sender the
    /// transport authenticated, only to a sender the
    /// [`ReceiptPolicy`] gives standing (and whose bound it charges), only once
    /// the message has been handed off — to a `request` waiter, or into every
    /// subscriber's queue — and over the transport it arrived on
    /// (VTI-TRN-061). A message that did not ask gets nothing; one that nobody
    /// took is left unacked and gets no receipt.
    ///
    /// **Install a policy with [`with_receipt_policy`](Self::with_receipt_policy):
    /// until one is set, no receipt is sent.**
    ///
    /// An unsolicited message is recorded in the [`InboxStore`] before it is
    /// receipted, so with a durable inbox ([`with_inbox`](Self::with_inbox))
    /// a receipt means the message is recorded and survives a restart. With
    /// the default [`InMemoryInboxStore`] it is recorded only for the life of
    /// the process. A reply to a `request` is handed to its waiter and is not
    /// recorded. See [`subscribe`](Self::subscribe).
    pub fn with_receipts(
        transport: Arc<dyn MessageTransport>,
        outbox: Arc<dyn OutboxStore>,
        receipt_packer: Arc<dyn ReceiptPacker>,
    ) -> Self {
        let svc = Self::build_empty(outbox, Some(receipt_packer));
        svc.inner
            .add_transport_inner("default".to_string(), transport, true);
        svc
    }

    /// Build the service with **zero transports** and start the dispatcher. Use
    /// [`add_transport`](Self::add_transport) / [`promote`](Self::promote) to
    /// bring transports online. Until a primary exists, outbound `send`/`request`
    /// return `Err` and `status()` is `Disconnected`.
    pub fn empty(outbox: Arc<dyn OutboxStore>) -> Self {
        Self::build_empty(outbox, None)
    }

    fn build_empty(
        outbox: Arc<dyn OutboxStore>,
        receipt_packer: Option<Arc<dyn ReceiptPacker>>,
    ) -> Self {
        let waiters: WaiterMap = Arc::new(Mutex::new(HashMap::new()));
        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_BUFFER);
        let (fallback_conn, _) = watch::channel(ConnState::Disconnected);

        let inner = Arc::new(ServiceInner {
            transports: Mutex::new(HashMap::new()),
            primary: Mutex::new(None),
            outbox,
            waiters,
            subscribers: Mutex::new(Vec::new()),
            inbox: RwLock::new(Arc::new(InMemoryInboxStore::new())),
            handoffs: Mutex::new(HashMap::new()),
            classifier: RwLock::new(None),
            inbox_retention: RwLock::new(InboxRetention::default()),
            redeliveries: Mutex::new(HashMap::new()),
            refusal_log: Mutex::new(RateLimitedLog::default()),
            dropped_log: Mutex::new(RateLimitedLog::default()),
            receipt_packer,
            receipt_policy: RwLock::new(None),
            reach: Arc::new(ReceiptReach::new()),
            inbound_tx,
            fallback_conn,
            acks: AckQueue::default(),
            ack_slow_until: Mutex::new(None),
        });

        let dispatcher = tokio::spawn(run_dispatcher(inner.clone(), inbound_rx));
        // Parked acks are retried on their own clock, not on inbound traffic:
        // the transport that owes an ack is by definition the one that has
        // gone quiet, so waiting for its next message to drive the retry would
        // wait for the thing that is not happening.
        let ack_retry = tokio::spawn(run_ack_retry(inner.clone()));
        // The inbox is fed by remote senders, so its retention is not left to
        // the host to remember.
        let inbox_reap = tokio::spawn(run_inbox_reap(inner.clone()));

        Self {
            inner,
            _dispatcher: dispatcher,
            _ack_retry: ack_retry,
            _inbox_reap: inbox_reap,
        }
    }

    /// A snapshot of ack health — how many inbound messages were released to
    /// the mediator, how many are waiting on a transport that went away, and
    /// how many were given up on.
    ///
    /// An ack is a delete at the mediator, so an ack that never lands leaves a
    /// message the application has already handled sitting in its **sender's**
    /// queue, counting against that sender's depth limits. A climbing
    /// `abandoned` is that happening. See [`AckStats`].
    pub fn ack_stats(&self) -> AckStats {
        self.inner.acks.stats()
    }

    /// The recipients this service's dispatcher has seen send receipts.
    ///
    /// Pass it to
    /// [`confirmation_loop_with_reach`](crate::confirmation_loop_with_reach) so
    /// an expired relayed delivery to a recipient that sends receipts is
    /// escalated, and one to any other recipient is recorded unconfirmable
    /// (VTI-TRN-042, VTI-TRN-064).
    pub fn receipt_reach(&self) -> Arc<ReceiptReach> {
        self.inner.reach.clone()
    }

    /// Install a secondary `transport` under `id`. It starts **receiving**
    /// immediately (its inbound merges into the dispatcher) but does **not**
    /// become the outbound primary — unless there is currently no primary, in
    /// which case it becomes one. Use [`promote`](Self::promote) to switch the
    /// primary explicitly. Replacing an existing `id` stops the old transport's
    /// forwarder.
    pub fn add_transport(&self, id: TransportId, transport: Arc<dyn MessageTransport>) {
        self.inner.add_transport_inner(id, transport, false);
    }

    /// Remove the transport `id`: stop its inbound forwarder and drop it. If it
    /// was the primary, the service is left with **no** primary until one is
    /// promoted.
    pub fn remove_transport(&self, id: &str) {
        self.inner.remove_transport(id);
    }

    /// Make `id` the outbound primary. `Err` if `id` is not a currently-installed
    /// transport.
    pub fn promote(&self, id: &str) -> Result<(), MessagingError> {
        self.inner.promote(id)
    }

    /// The current primary's transport, or `None` if there is no primary.
    pub fn primary_transport(&self) -> Option<Arc<dyn MessageTransport>> {
        self.inner.primary_transport()
    }

    /// A stable outbound handle that always routes to **whatever the current
    /// primary is** — pass it to [`drain_loop`](crate::drain_loop) so the outbox
    /// drain follows every `promote`/`remove` without being rebuilt.
    pub fn primary_handle(&self) -> Arc<dyn MessageTransport> {
        Arc::new(PrimaryTransport {
            inner: self.inner.clone(),
        })
    }

    /// Send `packed` to `to` with the chosen delivery guarantee.
    ///
    /// - `BestEffort`: one truthful `transport.send()` over the primary;
    ///   `Ok(Accepted)` on hop-accept, `Err` if the frame wasn't transmitted (or
    ///   there is no primary). No outbox row.
    /// - `Guaranteed`: enqueue a durable outbox entry and return
    ///   `Accepted { idempotency_key }`. **Nothing is transmitted here**: the
    ///   host must run [`drain_loop`](crate::drain_loop) over
    ///   [`primary_handle`](Self::primary_handle) (or
    ///   [`drain_loop_via`](crate::drain_loop_via) for `send_via`), and settles
    ///   entries with the confirmation, outbox-drain and reap loops — see the
    ///   crate docs for the wiring. Follow the outcome with
    ///   [`delivery_state`](Self::delivery_state).
    ///
    ///   If the key already has an entry, nothing is enqueued or sent again:
    ///   the existing entry's state is returned (`Accepted` while it is queued
    ///   or awaiting evidence, else `Delivered` / `Unconfirmed` / `Failed`).
    ///   To send a settled `Unconfirmed` or `Failed` entry again, use
    ///   [`retry`](Self::retry).
    pub async fn send(
        &self,
        to: &str,
        packed: Vec<u8>,
        delivery: Delivery,
    ) -> Result<Sent, MessagingError> {
        match delivery {
            Delivery::BestEffort => {
                let transport = self
                    .inner
                    .primary_transport()
                    .ok_or_else(|| MessagingError::Transport("no primary transport".into()))?;
                transport.send(to, packed).await?;
                Ok(Sent::Accepted {
                    idempotency_key: None,
                })
            }
            Delivery::Guaranteed {
                idempotency_key,
                ordering_key,
                deliver_by,
            } => {
                self.enqueue(to, packed, idempotency_key, ordering_key, deliver_by, None)
                    .await
            }
        }
    }

    /// Like [`send`](Self::send), but over a **specific** installed transport
    /// rather than the primary.
    ///
    /// This is the outbound half of multi-identity operation, and the counterpart
    /// of [`request_via`](Self::request_via). Where the service holds one transport
    /// per identity — one per persona, one per agent DID — the wire is not
    /// interchangeable: the transport determines the proven sender, so "send as
    /// this identity" is a different question from "send over whatever is
    /// primary".
    ///
    /// `BestEffort` sends over `transport_id` directly. `Guaranteed` pins the
    /// outbox entry to it ([`OutboxEntry::via`](crate::OutboxEntry::via)), so the
    /// retry lands on the same identity that the first attempt would have — drain
    /// it with [`drain_loop_via`](crate::drain_loop_via) for the same id.
    ///
    /// `Err` if `transport_id` is not currently installed. A `Guaranteed` send
    /// still enqueues in that case only if the id resolves; an unknown id is
    /// rejected up front rather than queueing work nothing will drain.
    pub async fn send_via(
        &self,
        transport_id: &str,
        to: &str,
        packed: Vec<u8>,
        delivery: Delivery,
    ) -> Result<Sent, MessagingError> {
        let transport = self.inner.transport_by_id(transport_id).ok_or_else(|| {
            MessagingError::Transport(format!("cannot send via unknown transport: {transport_id}"))
        })?;
        match delivery {
            Delivery::BestEffort => {
                transport.send(to, packed).await?;
                Ok(Sent::Accepted {
                    idempotency_key: None,
                })
            }
            Delivery::Guaranteed {
                idempotency_key,
                ordering_key,
                deliver_by,
            } => {
                self.enqueue(
                    to,
                    packed,
                    idempotency_key,
                    ordering_key,
                    deliver_by,
                    Some(transport_id),
                )
                .await
            }
        }
    }

    /// The `Guaranteed` half of [`send`](Self::send) and
    /// [`send_via`](Self::send_via): insert the entry unless its key exists,
    /// and report the outcome.
    async fn enqueue(
        &self,
        to: &str,
        packed: Vec<u8>,
        idempotency_key: Option<Key>,
        ordering_key: Option<Key>,
        deliver_by: Duration,
        via: Option<&str>,
    ) -> Result<Sent, MessagingError> {
        let now = now_unix_ms().ok_or_else(|| {
            MessagingError::Transport(
                "system clock is before the unix epoch; refusing to enqueue with a bogus \
                 delivery window"
                    .into(),
            )
        })?;
        let key = idempotency_key.unwrap_or_else(|| default_key(to, now));
        let mut entry = OutboxEntry::new(
            key.clone(),
            to,
            packed,
            now,
            now.saturating_add(deliver_by.as_millis().min(u64::MAX as u128) as u64),
        );
        entry.ordering_key = ordering_key;
        entry.via = via.map(str::to_string);
        let existing = self
            .inner
            .outbox
            .insert_if_absent(entry)
            .await
            .map_err(|e| MessagingError::Transport(format!("outbox enqueue failed: {e}")))?;
        Ok(match existing {
            None => Sent::Accepted {
                idempotency_key: Some(key),
            },
            Some(existing) => {
                tracing::debug!(
                    idempotency_key = %key,
                    state = ?existing.state,
                    "Guaranteed send under an existing idempotency key; not enqueued again"
                );
                Sent::of_entry(key, existing.state)
            }
        })
    }

    /// Send a settled `Unconfirmed` or `Failed` `Guaranteed` entry again, with
    /// a fresh delivery window of `deliver_by` from now: it returns to
    /// `Queued` with its attempts and evidence reset, and the drain sends it
    /// under the same idempotency key.
    ///
    /// `Ok(false)` if there is no such entry or it is in any other state — in
    /// flight, or `Delivered` — which is left untouched. The explicit retry
    /// that [`send`](Self::send) no longer performs by overwriting an entry.
    pub async fn retry(
        &self,
        idempotency_key: &str,
        deliver_by: Duration,
    ) -> Result<bool, MessagingError> {
        let now = now_unix_ms().ok_or_else(|| {
            MessagingError::Transport("system clock is before the unix epoch".into())
        })?;
        let deliver_by_ms = now.saturating_add(deliver_by.as_millis().min(u64::MAX as u128) as u64);
        self.inner
            .outbox
            .transition(
                idempotency_key,
                &[OutboxState::Unconfirmed, OutboxState::Failed],
                Box::new(move |e| {
                    e.state = OutboxState::Queued;
                    e.attempts = 0;
                    e.next_attempt_at_ms = now;
                    e.deliver_by_ms = deliver_by_ms;
                    e.hop_id = None;
                    e.outbox_observed = false;
                    e.unconfirmed_reason = None;
                    e.settled_at_ms = None;
                }),
            )
            .await
            .map_err(|e| MessagingError::Transport(format!("outbox retry failed: {e}")))
    }

    /// Send `packed` over the primary and await a reply correlated by
    /// `correlation_thid` — the thread id the caller minted on the outgoing
    /// message — up to `timeout`.
    ///
    /// Concurrent `request`s are safe: each registers a waiter keyed by its own
    /// thread id, and the dispatcher fans replies to the right one; no shared-
    /// session serialization.
    ///
    /// The reply must come from `to`, as the transport authenticated it. A
    /// message in the same thread from any other sender, or from no
    /// authenticated sender, is not this request's reply: it is routed to
    /// [`subscribe`](Self::subscribe) and the request keeps waiting.
    ///
    /// Keep `correlation_thid` within 1,024 bytes: a message with a longer
    /// thread id is dropped, the reply among them, so the request times out.
    pub async fn request(
        &self,
        to: &str,
        packed: Vec<u8>,
        correlation_thid: &str,
        timeout: Duration,
    ) -> Result<ReceivedMessage, MessagingError> {
        let transport = self
            .inner
            .primary_transport()
            .ok_or_else(|| MessagingError::Transport("no primary transport".into()))?;
        self.request_over(transport, to, packed, correlation_thid, timeout)
            .await
    }

    /// Like [`request`](Self::request), but sends over a **specific** installed
    /// transport (by id) rather than the primary, while still awaiting the reply
    /// on the same merged inbound dispatcher (matched by `correlation_thid`).
    ///
    /// This is what lets a service round-trip-prove a **secondary** transport —
    /// e.g. trust-ping the VTA via a newly-added-but-not-yet-promoted mediator and
    /// await the pong — **before** [`promote`](Self::promote)ing it. The reply
    /// arrives on the same dispatcher as any other transport's inbound and is
    /// demuxed to this waiter by thread id, so no separate correlation channel is
    /// needed. `Err` if `transport_id` is not currently installed.
    pub async fn request_via(
        &self,
        transport_id: &str,
        to: &str,
        packed: Vec<u8>,
        correlation_thid: &str,
        timeout: Duration,
    ) -> Result<ReceivedMessage, MessagingError> {
        let transport = self.inner.transport_by_id(transport_id).ok_or_else(|| {
            MessagingError::Transport(format!(
                "cannot request via unknown transport: {transport_id}"
            ))
        })?;
        self.request_over(transport, to, packed, correlation_thid, timeout)
            .await
    }

    /// Shared core of [`request`](Self::request) and
    /// [`request_via`](Self::request_via): register a waiter keyed by
    /// `correlation_thid` **before** sending (so a fast reply can't race ahead),
    /// send over the already-resolved `transport`, then await the reply the merged
    /// dispatcher fans back to this waiter, up to `timeout`.
    async fn request_over(
        &self,
        transport: Arc<dyn MessageTransport>,
        to: &str,
        packed: Vec<u8>,
        correlation_thid: &str,
        timeout: Duration,
    ) -> Result<ReceivedMessage, MessagingError> {
        let (tx, rx) = oneshot::channel();
        let _waiter = WaiterGuard {
            waiters: self.inner.waiters.clone(),
            thid: correlation_thid.to_string(),
        };

        // Register the waiter BEFORE sending so a fast reply can't race ahead.
        self.inner.waiters.lock().expect("waiters mutex").insert(
            correlation_thid.to_string(),
            Waiter {
                peer: to.to_string(),
                reply: tx,
            },
        );

        if let Err(e) = transport.send(to, packed).await {
            self.remove_waiter(correlation_thid);
            return Err(e);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(message)) => Ok(message),
            Ok(Err(_recv)) => Err(MessagingError::Transport(
                "request waiter dropped before a reply arrived".to_string(),
            )),
            Err(_elapsed) => {
                self.remove_waiter(correlation_thid);
                Err(MessagingError::Transport(format!(
                    "request timed out after {timeout:?} (thid {correlation_thid})"
                )))
            }
        }
    }

    /// Subscribe to inbound messages NOT claimed by a `request` waiter
    /// (unsolicited pushes, server-initiated requests), merged across **all**
    /// installed transports. Each subscriber gets its own stream and its own
    /// bounded queue, and sees every such message.
    ///
    /// An application message from a transport-authenticated sender is first
    /// recorded in the [`InboxStore`] (see [`crate::inbox`]), keyed by the
    /// sender and its idempotency key (the delivery id it stamped) or, without
    /// one, the message id. The dispatcher acks it — deleting it at the
    /// mediator — and sends any receipt it asked for once it is recorded and
    /// every live subscriber's queue has taken it. A subscriber whose queue is
    /// full gets up to [`SUBSCRIBER_SEND_TIMEOUT`] to make room, waited for by
    /// a task of its own — the dispatcher carries on, so request replies,
    /// receipts and other subscribers are not held up. A message a subscriber
    /// could not take in time is left unacked for the mediator to redeliver
    /// rather than lost. Drop the stream to unsubscribe. Must be called inside
    /// a Tokio runtime (it spawns that task).
    ///
    /// A copy of a message already recorded — a sender's re-send, a rebind, a
    /// redelivery — is acked and receipted again but **not** handed to
    /// subscribers when its record is consumed or it is still queued in this
    /// process. A message that reached some subscribers' queues but not all
    /// is left unacked, and the copy is offered only to the subscribers that
    /// missed it (with an [`InboxStore`] that tracks handoff, see
    /// [`InboxStore::mark_handed_off`]). Duplicates still reach a subscriber
    /// for messages the inbox does not cover: those without an authenticated
    /// sender, and relationship-control messages.
    ///
    /// The record is marked consumed once a subscriber it was queued to has
    /// taken it from this stream and every other one has taken it or been
    /// dropped. One still queued when the process stops stays pending; with a
    /// durable inbox, call
    /// [`redeliver_pending`](Self::redeliver_pending) after subscribing at
    /// startup to hand it over again.
    pub fn subscribe(&self) -> BoxStream<'static, Inbound> {
        let (queue, rx) = mpsc::channel(SUBSCRIBE_BUFFER);
        let (intake, intake_rx) = mpsc::channel(SUBSCRIBER_WAIT_BUFFER);
        let waiting = Arc::new(AtomicUsize::new(0));
        let id = next_subscriber_id();
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(run_subscriber_feeder(
                    id.clone(),
                    queue.clone(),
                    intake_rx,
                    waiting.clone(),
                ));
            }
            // With no task to wait for room, a full queue misses the message
            // at once (it is re-offered later); nothing is lost.
            Err(_) => tracing::warn!(
                "subscribe() called outside a Tokio runtime; a full subscriber queue will not \
                 be waited on"
            ),
        }
        self.inner
            .subscribers
            .lock()
            .expect("subscribers mutex")
            .push(SubscriberSlot {
                id,
                queue,
                intake,
                waiting,
            });
        Box::pin(stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|queued: Queued| {
                if let Some(holder) = queued.holder {
                    holder.take();
                }
                (queued.inbound, rx)
            })
        }))
    }

    /// Use `inbox` as this service's [`InboxStore`] in place of the default
    /// [`InMemoryInboxStore`]. Call it right after construction, before the
    /// first [`subscribe`](Self::subscribe): nothing is recorded while there
    /// is no subscriber, so no record is lost by the swap.
    pub fn with_inbox(self, inbox: Arc<dyn InboxStore>) -> Self {
        *self
            .inner
            .inbox
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = inbox;
        self
    }

    /// Classify each new inbound sender with `classifier` for the inbox's
    /// admission policy ([`InboxAdmission`](crate::inbox::InboxAdmission)):
    /// a sender it calls [`Unknown`](SenderClass::Unknown) — no established
    /// relationship, not on an allow-list
    /// ([`AllowList`](crate::inbox::AllowList)) — is held to a lower
    /// per-sender quota and a sub-cap shared by all unknown senders, so cheap
    /// identities cannot fill the inbox and starve known senders. A refused
    /// message stays unacked at the mediator. Without a classifier every
    /// sender is admitted as known.
    ///
    /// The classifier runs on the dispatcher, bounded by
    /// [`CLASSIFY_TIMEOUT`]; one that does not answer in time classifies the
    /// sender as unknown.
    pub fn with_sender_classifier(self, classifier: Arc<dyn SenderClassifier>) -> Self {
        *self
            .inner
            .classifier
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(classifier);
        self
    }

    /// Send receipts only to the senders `policy` gives standing, charging
    /// each receipt to the sender's bound first (VTI-TRN-061, VTI-TRN-029).
    ///
    /// Without a policy a service built
    /// [`with_receipts`](Self::with_receipts) sends **no** receipts: being
    /// authenticated by the transport does not, by itself, entitle a sender
    /// to learn when this node is online. A policy that answers `true` for
    /// every sender restores the behaviour before 0.4.0, which VTI-TRN-061 no
    /// longer allows. [`AllowList`](crate::AllowList) is a fixed-set policy.
    pub fn with_receipt_policy(self, policy: Arc<dyn ReceiptPolicy>) -> Self {
        *self
            .inner
            .receipt_policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(policy);
        self
    }

    /// The [`InboxStore`] this service records inbound messages in.
    pub fn inbox(&self) -> Arc<dyn InboxStore> {
        self.inner.inbox()
    }

    /// Keep inbox records per `retention` in place of the default
    /// [`InboxRetention`]. The service applies it every
    /// [`INBOX_REAP_INTERVAL`].
    pub fn with_inbox_retention(self, retention: InboxRetention) -> Self {
        *self
            .inner
            .inbox_retention
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = retention;
        self
    }

    /// Hand every [`Pending`](InboxState::Pending) inbox record to the current
    /// subscribers: messages recorded (and acked) but not taken by every
    /// subscriber they were queued to — typically by a process that stopped
    /// with them still buffered. Records already queued in this process are
    /// skipped. Returns how many were handed off; with no subscriber, none.
    ///
    /// Call it once after subscribing at startup. A message that reached a
    /// subscriber just before the process stopped, but whose record had not
    /// yet been marked consumed, is delivered again.
    pub async fn redeliver_pending(&self) -> Result<usize, InboxError> {
        let inbox = self.inner.inbox();
        let pending = inbox.pending().await?;
        {
            // Forget counts for records that are no longer pending.
            let keys: HashSet<&InboxKey> = pending.iter().map(|r| &r.key).collect();
            self.inner
                .redeliveries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|k, _| keys.contains(k));
        }
        let mut handed_off = 0;
        for record in pending {
            let live = live_subscribers(&self.inner);
            if live.is_empty() {
                break;
            }
            {
                let mut handoffs = lock_handoffs(&self.inner);
                if handoffs.contains_key(&record.key) {
                    // Being recorded, offered, or still queued in this process.
                    continue;
                }
                handoffs.insert(
                    record.key.clone(),
                    KeyHandoff {
                        busy: true,
                        handed: record.handed_to.iter().cloned().collect(),
                        ..KeyHandoff::default()
                    },
                );
            }
            let attempts = {
                let mut counts = self
                    .inner
                    .redeliveries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let n = counts.entry(record.key.clone()).or_default();
                *n += 1;
                *n
            };
            if attempts > MAX_REDELIVERIES {
                lock_handoffs(&self.inner).remove(&record.key);
                tracing::error!(
                    sender = %record.key.sender,
                    id = %record.key.id,
                    acked = record.acked,
                    attempts = MAX_REDELIVERIES,
                    "a pending inbox record was handed to subscribers {MAX_REDELIVERIES} times in \
                     this process and none took it; no longer re-queued until a restart"
                );
                continue;
            }
            let targets: Vec<SubscriberSlot> = live
                .into_iter()
                .filter(|s| !record.handed_to.contains(&s.id))
                .collect();
            if targets.is_empty() {
                // Every live subscriber took it in this process, and none
                // still holds it unread: it was consumed.
                settle_fully_handed(&self.inner, &record.key).await;
                continue;
            }
            let round = Round::new(&self.inner, Some(record.key.clone()), AfterRound::Redeliver);
            let (taken, missed) = offer_to(
                &self.inner,
                &targets,
                &record.to_inbound(),
                Some(&record.key),
                &round,
            );
            match arm_round(&self.inner, &round, Some(&record.key), taken, missed) {
                Handoff::Leave | Handoff::Defer => {}
                Handoff::Partial {
                    key: Some(key),
                    handed,
                    ..
                } => {
                    persist_handed(&self.inner, &key, &handed).await;
                    handed_off += 1;
                }
                _ => handed_off += 1,
            }
        }
        Ok(handed_off)
    }

    /// The one status a health endpoint reads, aggregated across all transports
    /// off their live connection signals (see [`MessagingStatus`]).
    ///
    /// **This aggregate assumes the transports are alternative wires to the same
    /// peer** — the mediator-lifecycle case it was written for, where
    /// [`Degraded`](MessagingStatus::Degraded) means "outbound is fine, a standby
    /// is down". Where instead each transport *is* an identity, the same value
    /// means "one identity is offline", which is a different fact and a different
    /// operator action. Read [`transport_states`](Self::transport_states) for that
    /// case rather than reinterpreting this one.
    pub fn status(&self) -> MessagingStatus {
        self.inner.status()
    }

    /// Every installed transport's id paired with its live connection state.
    ///
    /// The per-transport view [`status`](Self::status) deliberately does not try to
    /// express. A multi-identity service needs to report *which* identity is
    /// offline — collapsing that into one tri-state loses the only thing the
    /// operator can act on.
    ///
    /// Read off each transport's live `connection_state()`, never a boot-time
    /// latch (R6.2). Order is unspecified.
    pub fn transport_states(&self) -> Vec<(TransportId, ConnState)> {
        self.inner.transport_states()
    }

    /// One installed transport's live connection state, or `None` if `id` is not
    /// installed.
    pub fn transport_state(&self, id: &str) -> Option<ConnState> {
        self.inner.transport_state(id)
    }

    /// Record end-to-end delivery evidence for a `Guaranteed` send:
    /// its outbox entry transitions `Sent → Delivered` (§5a).
    ///
    /// Call this from an evidence source — a layer-receipt recognizer, or a
    /// protocol-reply handler that knows the reply confirms `idempotency_key`.
    /// Idempotent: `Ok(true)` if it transitioned an entry, `Ok(false)` if there
    /// was no matching `Sent` entry (unknown or already terminal).
    pub async fn confirm(&self, idempotency_key: &str) -> Result<bool, MessagingError> {
        crate::confirm::confirm_delivered(self.inner.outbox.as_ref(), idempotency_key)
            .await
            .map_err(|e| MessagingError::Transport(format!("confirm failed: {e}")))
    }

    /// The current outbox state of a `Guaranteed` send (`Queued` / `Sent` /
    /// `Delivered` / `Unconfirmed` / `Failed`), or `None` if the key was never
    /// enqueued. Callers poll this to learn a delivery outcome after `send`
    /// returned `Accepted`. (A `BestEffort` send has no outbox entry.)
    pub async fn delivery_state(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<OutboxState>, MessagingError> {
        Ok(self
            .inner
            .outbox
            .get(idempotency_key)
            .await
            .map_err(|e| MessagingError::Transport(format!("outbox read failed: {e}")))?
            .map(|entry| entry.state))
    }

    /// The outbox entry of a `Guaranteed` send, or `None` if the key was never
    /// enqueued (or has been reaped).
    ///
    /// Its [`hop_id`](OutboxEntry::hop_id), once `Sent`, is the identifier the
    /// recipient's mediator stores the message under — what a
    /// `messaging/wake/request` names (VTI-TRN-070).
    pub async fn outbox_entry(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<OutboxEntry>, MessagingError> {
        self.inner
            .outbox
            .get(idempotency_key)
            .await
            .map_err(|e| MessagingError::Transport(format!("outbox read failed: {e}")))
    }

    fn remove_waiter(&self, thid: &str) {
        self.inner
            .waiters
            .lock()
            .expect("waiters mutex")
            .remove(thid);
    }
}

/// Pump one transport's inbound stream into the dispatcher's queue until the
/// stream ends or the service is gone.
///
/// When the queue is full this waits for room before reading the next message
/// from the transport, so the transport keeps the rest unacknowledged at its
/// source. Nothing read is dropped. The first wait of each stall is logged.
async fn forward_inbound(
    id: TransportId,
    mut stream: BoxStream<'static, Inbound>,
    inbound_tx: mpsc::Sender<(TransportId, Inbound)>,
) {
    let mut stalled = false;
    while let Some(item) = stream.next().await {
        let item = match inbound_tx.try_send((id.clone(), item)) {
            Ok(()) => {
                stalled = false;
                continue;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => break,
            Err(mpsc::error::TrySendError::Full(item)) => item,
        };
        if !stalled {
            stalled = true;
            tracing::warn!(
                transport = %id,
                capacity = inbound_tx.max_capacity(),
                "inbound queue full; waiting for the dispatcher before reading more from this \
                 transport"
            );
        }
        if inbound_tx.send(item).await.is_err() {
            break;
        }
    }
}

/// Removes a `request`'s waiter when the request ends, however it ends. A
/// caller that stops awaiting the request (a `select!`, an outer timeout, an
/// aborted task) drops the future without reaching its own cleanup, and the
/// waiter would otherwise stay registered for the life of the service.
struct WaiterGuard {
    waiters: WaiterMap,
    thid: String,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut waiters) = self.waiters.lock() {
            waiters.remove(&self.thid);
        }
    }
}

/// The outbound handle returned by [`MessagingService::primary_handle`]: a
/// `MessageTransport` that delegates every call to whatever the **current**
/// primary is, resolving it fresh each time. The outbox drain holds one of these
/// so a `promote` transparently redirects the drain.
struct PrimaryTransport {
    inner: Arc<ServiceInner>,
}

#[async_trait::async_trait]
impl MessageTransport for PrimaryTransport {
    fn kind(&self) -> TransportKind {
        // Informational only — the real kind is the resolved primary's.
        TransportKind::Didcomm
    }

    async fn send(&self, dest: &str, packed: Vec<u8>) -> Result<SendReceipt, MessagingError> {
        let transport = self
            .inner
            .primary_transport()
            .ok_or_else(|| MessagingError::Transport("no primary transport".into()))?;
        transport.send(dest, packed).await
    }

    fn connection_state(&self) -> watch::Receiver<ConnState> {
        match self.inner.primary_transport() {
            Some(transport) => transport.connection_state(),
            None => self.inner.fallback_conn.subscribe(),
        }
    }

    fn inbound(&self) -> BoxStream<'static, Inbound> {
        // The drain never reads inbound; the real inbound is merged per-transport.
        Box::pin(stream::empty())
    }

    async fn ack(&self, _ack: InboundAck) -> Result<(), MessagingError> {
        // Unused: this handle is outbound-only.
        Ok(())
    }

    async fn outbox_message_ids(&self) -> Result<Option<Vec<String>>, MessagingError> {
        let transport = self
            .inner
            .primary_transport()
            .ok_or_else(|| MessagingError::Transport("no primary transport".into()))?;
        transport.outbox_message_ids().await
    }

    async fn outbox_status(
        &self,
        hop_ids: &[String],
    ) -> Result<Option<std::collections::HashMap<String, OutboxStatus>>, MessagingError> {
        let transport = self
            .inner
            .primary_transport()
            .ok_or_else(|| MessagingError::Transport("no primary transport".into()))?;
        transport.outbox_status(hop_ids).await
    }

    async fn delivery_scope(&self, dest: &str) -> DeliveryScope {
        match self.inner.primary_transport() {
            Some(transport) => transport.delivery_scope(dest).await,
            None => DeliveryScope::Unknown,
        }
    }
}

/// The single inbound dispatcher, over the **merged** inbound of every installed
/// transport. For each `(source id, message)` it either
/// 1. **consumes** it as a delivery receipt — confirm its outbox entry `Sent →
///    Delivered` and never surface it to the application; or
/// 2. **routes** it to a matching `request` waiter (by thread id) or to
///    `subscribe`, and — when the message asked for a receipt and a packer is
///    configured — emits one after the handoff, over the transport it arrived on;
///
/// then acks it once after handoff **over the transport it arrived on**.
async fn run_dispatcher(inner: Arc<ServiceInner>, mut rx: mpsc::Receiver<(TransportId, Inbound)>) {
    while let Some((src_id, item)) = rx.recv().await {
        let ack = item.ack.clone();
        // Before anything of the message is kept or logged. It would be as long
        // on every redelivery, so it is acked.
        if let Some((name, bytes)) = too_long(&item) {
            inner.log_dropped(&src_id, &ack, name, bytes);
            ack_via_source(&inner, &src_id, ack).await;
            continue;
        }
        // Kept for the no-consumer diagnostic below: `item` is moved into the
        // routing arms, and a warning that cannot name the message is one an
        // operator cannot act on.
        let item_thread_id = item.thread_id.clone();
        // What a receipt needs, read before `item` is moved into routing.
        let receipt_request = requested_receipt(&item);

        // 1. A layer receipt is consumed by the layer, not the application: it
        //    confirms the matching outbox entry Sent → Delivered. A receipt for
        //    an unknown/terminal key is a harmless no-op (spurious/duplicate).
        //
        //    Evidence counts only from the entry's own recipient, as the
        //    transport authenticated it: a receipt from anyone else, or from no
        //    authenticated sender, confirms nothing.
        let sender = proven_sender(&item.message).map(str::to_string);
        if let Some(key) = receipt::receipt_of(&item.message) {
            let confirmed = match sender.as_deref() {
                Some(peer) => confirm_delivered_by(inner.outbox.as_ref(), &key, peer).await,
                None => Ok(false),
            };
            match confirmed {
                Ok(true) => {
                    // The receipt named a delivery addressed to its sender and
                    // settled it (VTI-TRN-062): that recipient sends receipts.
                    if let (Some(peer), Some(now)) = (sender.as_deref(), now_unix_ms()) {
                        inner.reach.record(peer, now);
                    }
                    tracing::debug!(idempotency_key = %key, "receipt confirmed delivery")
                }
                Ok(false) => tracing::debug!(
                    idempotency_key = %key,
                    sender = ?sender,
                    "layer receipt confirmed nothing: no Sent entry for this key addressed to \
                     its sender"
                ),
                Err(e) => tracing::warn!(error = %e, "failed to apply layer receipt"),
            }
            ack_via_source(&inner, &src_id, ack).await;
            continue;
        }

        // 2. Protocol-reply evidence (§5a): a peer replying *in the thread* of one
        //    of our Guaranteed sends proves it received the original — you cannot
        //    reply in-thread to a message you never got. So an inbound whose
        //    thread id matches a `Sent` outbox entry confirms it `Delivered`,
        //    with no application ack of our own. Idempotent: a no-op when no
        //    `Sent` entry matches, and harmless if a layer receipt already
        //    confirmed the same entry. The reply is still ordinary application
        //    traffic — it is also routed below. As with a receipt, only a reply
        //    from the entry's recipient counts.
        if let (Some(thid), Some(peer)) = (item.thread_id.as_deref(), sender.as_deref()) {
            match confirm_delivered_by(inner.outbox.as_ref(), thid, peer).await {
                Ok(true) => {
                    tracing::debug!(idempotency_key = %thid, "protocol reply confirmed delivery")
                }
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "failed to apply protocol-reply evidence"),
            }
        }

        // 3. Route application traffic. A waiter takes only a reply from the
        //    peer its request went to; anything else in the thread is left to
        //    `subscribe` and the waiter stays in place for the real reply.
        let waiter = item
            .thread_id
            .as_deref()
            .and_then(|thid| take_waiter(&inner, thid, sender.as_deref()));
        // What a handoff that finishes off the dispatcher needs to settle it.
        let pending_ctx = DispatchCtx {
            src_id: src_id.clone(),
            ack: ack.clone(),
            receipt: receipt_request.clone(),
            thread_id: item_thread_id.clone(),
        };

        let handed_off = match waiter {
            // A reply for an in-flight request → its waiter.
            //
            // The send is on a clone so a *dead* waiter — the caller timed out
            // and dropped its receiver between our `remove` above and here — does
            // not consume the message. It is still application traffic, and a
            // reply that arrived a moment after its caller gave up is worth
            // delivering to whoever else is listening rather than discarding.
            Some(tx) => match tx.send(item.message.clone()) {
                Ok(()) => Handoff::Ack(None),
                Err(_) => deliver_unsolicited(&inner, item, &pending_ctx).await,
            },
            None => deliver_unsolicited(&inner, item, &pending_ctx).await,
        };

        // Ack once, after handoff — over the transport the message arrived on,
        // never in a per-caller loop and never before handoff. A handoff that
        // waits on a full subscriber queue finishes off the dispatcher and is
        // settled there by the same code.
        let ctx = DispatchCtx {
            src_id,
            ack,
            receipt: receipt_request,
            thread_id: item_thread_id,
        };
        settle_dispatch(&inner, ctx, handed_off).await;
    }
}

/// Ack, receipt, or leave a message according to how its handoff went.
async fn settle_dispatch(inner: &Arc<ServiceInner>, ctx: DispatchCtx, handed_off: Handoff) {
    let DispatchCtx {
        src_id,
        ack,
        receipt: receipt_request,
        thread_id: item_thread_id,
    } = ctx;
    // **Only when the handoff actually happened.** This used to ack
    // unconditionally, which broke the contract `Inbound` states and the
    // transport adapter sets `auto_delete = false` to honour: an ack is a
    // delete at the mediator, so acking a message nobody received destroys
    // it. Handoff fails precisely when there was no consumer — no subscriber
    // installed yet at startup, or the host on its way down — or a subscriber
    // could not take it in time, and those are the moments a client is most
    // likely to be handed a membership credential it will never see again.
    //
    // Leaving it unacked is the whole point of the contract: the mediator
    // keeps its copy and offers it again on the next pickup, where a
    // subscriber that has since appeared (or made room) collects it.
    match handed_off {
        Handoff::Ack(key) => {
            // A receipt only once the message is held and deduplicated
            // (VTI-TRN-061): a message nobody took is not held, and is
            // redelivered and receipted then. Whether its sender gets one at
            // all is the receipt policy's to say, on the receipt's own task.
            if let (Some(request), Some(packer)) = (receipt_request, inner.receipt_packer.clone()) {
                let policy = inner
                    .receipt_policy
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                spawn_receipt(inner, packer, policy, &src_id, request);
            }
            ack_via_source(inner, &src_id, ack).await;
            // The mediator's copy is (being) deleted: the record is now the
            // only one, which the inbox reaper must not drop silently.
            if let Some(key) = key
                && let Err(e) = inner.inbox().mark_acked(&key).await
            {
                tracing::warn!(error = %e, "could not mark an inbox record acked");
            }
        }
        Handoff::Defer => {
            // Not held here, by choice (inbox refused or failed, or a
            // concurrent copy is still being handed off): left unacked,
            // logged where the decision was made.
        }
        Handoff::Leave => {
            // Counted as well as logged. This arm is the contract working, not
            // a failure, which is exactly why it needs a number: a consumer
            // that never subscribes (or never reads) produces a steady climb
            // here and no other symptom until the recipient's queue fills.
            inner.acks.record_no_consumer();
            tracing::warn!(
                transport = %src_id,
                thread_id = ?item_thread_id,
                "inbound message had no consumer that could take it — leaving it unacked so the \
                 mediator redelivers it, rather than acking (deleting) a message nobody received"
            );
        }
        Handoff::Partial {
            key,
            handed,
            taken,
            missed,
        } => {
            if let Some(key) = key.as_ref() {
                persist_handed(inner, key, &handed).await;
            }
            tracing::error!(
                transport = %src_id,
                thread_id = ?item_thread_id,
                taken,
                missed,
                buffer = SUBSCRIBE_BUFFER,
                "a subscriber's queue stayed full for {SUBSCRIBER_SEND_TIMEOUT:?}; leaving the \
                 message unacked for redelivery, which goes only to the subscribers that missed \
                 it — a consumer is not draining its subscribe() stream"
            );
        }
        Handoff::Async => {
            // Still waiting on a subscriber's task, which settles it.
        }
    }
}

/// What the dispatcher does with a message once it has tried to hand it off.
enum Handoff {
    /// Held — by a waiter, by subscribers, or already by the inbox (a copy):
    /// ack it, send any receipt, and note the ack on its inbox record.
    Ack(Option<InboxKey>),
    /// Nobody took it: leave it unacked, counted as no-consumer.
    Leave,
    /// Deliberately not taken now (the inbox refused or failed to record it, or
    /// a concurrent copy has not finished its handoff): leave it unacked.
    Defer,
    /// Some subscribers took it and some missed it: leave it unacked, and
    /// record which took it so the copy goes only to the others.
    Partial {
        key: Option<InboxKey>,
        handed: Vec<String>,
        taken: usize,
        missed: usize,
    },
    /// Waiting on a subscriber's task, which settles the message when its
    /// offer resolves.
    Async,
}

/// Apply the inbox retention every [`INBOX_REAP_INTERVAL`], logging what had
/// to be removed or is overdue.
async fn run_inbox_reap(inner: Arc<ServiceInner>) {
    let mut ticker = tokio::time::interval(INBOX_REAP_INTERVAL);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let Some(now) = crate::clock::now_for_pass("inbox reap") else {
            continue;
        };
        let retention = *inner
            .inbox_retention
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match inner.inbox().reap(now, &retention).await {
            Ok(report) => {
                if report.unacked_pending_removed > 0 {
                    tracing::warn!(
                        removed = report.unacked_pending_removed,
                        "removed pending inbox records past their maximum age that were never \
                         acked; the mediator still holds them and offers them again"
                    );
                }
                if report.acked_pending_overdue > 0 {
                    tracing::error!(
                        overdue = report.acked_pending_overdue,
                        "pending inbox records past their maximum age were acked to the mediator \
                         and never taken by a subscriber; they exist only in the inbox and are \
                         kept until consumed"
                    );
                }
                if report.acked_pending_removed > 0 {
                    tracing::error!(
                        removed = report.acked_pending_removed,
                        "removed acked inbox records no subscriber ever took, past \
                         acked_pending_max_age: these messages are lost"
                    );
                }
                if report.consumed_removed > 0 {
                    tracing::debug!(
                        removed = report.consumed_removed,
                        "reaped consumed inbox records"
                    );
                }
            }
            Err(e) => tracing::warn!(error = %e, "inbox reap failed"),
        }
    }
}

/// The sender of `message` if the transport authenticated it, else `None`.
fn proven_sender(message: &ReceivedMessage) -> Option<&str> {
    if message.verified {
        message.sender.as_deref()
    } else {
        None
    }
}

/// Remove and return the waiter for `thid` if `sender` is the peer its request
/// went to. Any other sender — or none — leaves the waiter registered.
fn take_waiter(
    inner: &ServiceInner,
    thid: &str,
    sender: Option<&str>,
) -> Option<oneshot::Sender<ReceivedMessage>> {
    let sender = sender?;
    let mut waiters = inner.waiters.lock().expect("waiters mutex");
    let from_peer = waiters
        .get(thid)
        .is_some_and(|waiter| affinidi_did_common::scid::same_reference(sender, &waiter.peer));
    if from_peer {
        waiters.remove(thid).map(|waiter| waiter.reply)
    } else {
        None
    }
}

/// The live subscribers, pruning those whose stream was dropped.
fn live_subscribers(inner: &ServiceInner) -> Vec<SubscriberSlot> {
    let mut subscribers = inner.subscribers.lock().expect("subscribers mutex");
    subscribers.retain(|slot| !slot.queue.is_closed());
    subscribers.clone()
}

/// How a message the inbox covers is claimed for handoff in this process.
enum Claim {
    /// No handoff of it is in progress: record it, then offer it.
    Fresh,
    /// Its earlier handoff missed some live subscribers: offer it to these.
    Reoffer(Vec<SubscriberSlot>),
    /// Every live subscriber has it, or it is being marked consumed: a copy.
    Duplicate,
    /// A copy is being recorded or is waiting on a subscriber's task.
    Busy,
}

/// Offer an unsolicited inbound to every `subscribe()` consumer.
///
/// For a message the inbox covers, the dedup decision is atomic for this
/// process: the key is claimed ([`KeyHandoff`]) **before** the inbox is asked,
/// so two copies (or a copy and `redeliver_pending`) cannot both decide to
/// queue it. Then:
///
/// - claimed elsewhere: a copy of a message being handed off (deferred), held
///   by every live subscriber (acked and receipted), or missed by some (offered
///   to those only);
/// - recorded new: offered to every live subscriber; recorded earlier but
///   never consumed: offered to the live subscribers not in its
///   [`handed_to`](InboxRecord::handed_to);
/// - recorded and consumed: a copy, acked and receipted, not queued;
/// - refused or failed: deferred, left unacked (backpressure).
///
/// No subscriber, or none that could take it, fails the handoff
/// ([`Handoff::Leave`]); some but not all is [`Handoff::Partial`]. A
/// subscriber whose queue is full is waited on by its own task, never here
/// ([`Handoff::Async`]).
async fn deliver_unsolicited(
    inner: &Arc<ServiceInner>,
    item: Inbound,
    ctx: &DispatchCtx,
) -> Handoff {
    let live = live_subscribers(inner);
    if live.is_empty() {
        return Handoff::Leave;
    }
    let Some(key) = InboxKey::of(&item) else {
        // Not covered by the inbox: handed off as before, without dedup.
        let round = Round::new(inner, None, AfterRound::Dispatch(ctx.clone()));
        let (taken, missed) = offer_to(inner, &live, &item, None, &round);
        return arm_round(inner, &round, None, taken, missed);
    };

    let claim = {
        let mut handoffs = lock_handoffs(inner);
        match handoffs.get_mut(&key) {
            None => {
                handoffs.insert(
                    key.clone(),
                    KeyHandoff {
                        busy: true,
                        ..KeyHandoff::default()
                    },
                );
                Claim::Fresh
            }
            Some(st) if st.busy || st.unresolved > 0 => Claim::Busy,
            Some(st) if st.consuming => Claim::Duplicate,
            Some(st) => {
                let targets: Vec<SubscriberSlot> = live
                    .iter()
                    .filter(|s| !st.handed.contains(&s.id))
                    .cloned()
                    .collect();
                if targets.is_empty() {
                    Claim::Duplicate
                } else {
                    st.busy = true;
                    for target in &targets {
                        st.missed.remove(&target.id);
                    }
                    Claim::Reoffer(targets)
                }
            }
        }
    };
    let targets = match claim {
        Claim::Busy => {
            tracing::debug!(
                sender = %key.sender,
                id = %key.id,
                "a copy of this message is being handed off; leaving this one unacked"
            );
            return Handoff::Defer;
        }
        Claim::Duplicate => {
            tracing::debug!(
                sender = %key.sender,
                id = %key.id,
                "duplicate of a message every subscriber holds; acked, not re-delivered"
            );
            return Handoff::Ack(Some(key));
        }
        Claim::Reoffer(targets) => targets,
        Claim::Fresh => match record_inbound(inner, &key, &item, live).await {
            Ok(targets) => targets,
            Err(handoff) => return handoff,
        },
    };
    if targets.is_empty() {
        settle_fully_handed(inner, &key).await;
        return Handoff::Ack(Some(key));
    }
    let round = Round::new(inner, Some(key.clone()), AfterRound::Dispatch(ctx.clone()));
    let (taken, missed) = offer_to(inner, &targets, &item, Some(&key), &round);
    arm_round(inner, &round, Some(&key), taken, missed)
}

/// Record a freshly claimed `item` in the inbox and return the subscribers to
/// offer it to, or the handoff that ends it here (with the claim released).
async fn record_inbound(
    inner: &Arc<ServiceInner>,
    key: &InboxKey,
    item: &Inbound,
    live: Vec<SubscriberSlot>,
) -> Result<Vec<SubscriberSlot>, Handoff> {
    let release = |handoff: Handoff| {
        lock_handoffs(inner).remove(key);
        Err(handoff)
    };
    let Some(now) = now_unix_ms() else {
        tracing::warn!(
            "system clock is before the unix epoch; cannot record the inbound message, leaving \
             it unacked"
        );
        return release(Handoff::Defer);
    };
    let class = match inner.classifier() {
        None => SenderClass::Known,
        Some(classifier) => {
            match tokio::time::timeout(CLASSIFY_TIMEOUT, classifier.classify(&key.sender)).await {
                Ok(class) => class,
                Err(_) => {
                    tracing::warn!(
                        sender = %key.sender,
                        "the sender classifier did not answer within {CLASSIFY_TIMEOUT:?}; \
                         admitting the sender as unknown"
                    );
                    SenderClass::Unknown
                }
            }
        }
    };
    let inbox = inner.inbox();
    let record = InboxRecord::from_inbound(key.clone(), item, now).with_sender_class(class);
    match inbox.record(record).await {
        Ok(Recorded::New { id_reused }) => {
            if id_reused {
                tracing::warn!(
                    sender = %key.sender,
                    id = %key.id,
                    "sender reused an id for a message with different content; delivering it as \
                     a distinct message"
                );
            }
            Ok(live)
        }
        // Recorded before but never consumed (a restart, or a handoff that
        // missed some subscribers), and we hold the claim: offer it to the
        // live subscribers that have not taken it.
        Ok(Recorded::Duplicate(InboxState::Pending)) => {
            let handed_to = match inbox.get(key).await {
                Ok(Some(record)) => record.handed_to,
                Ok(None) => Vec::new(),
                Err(e) => {
                    tracing::debug!(error = %e, "could not read a pending inbox record's handoff");
                    Vec::new()
                }
            };
            if let Some(st) = lock_handoffs(inner).get_mut(key) {
                st.handed.extend(handed_to.iter().cloned());
            }
            Ok(live
                .into_iter()
                .filter(|s| !handed_to.contains(&s.id))
                .collect())
        }
        Ok(Recorded::Duplicate(_consumed)) => {
            tracing::debug!(
                sender = %key.sender,
                id = %key.id,
                "duplicate of a message the application already took; acked, not re-delivered"
            );
            release(Handoff::Ack(Some(key.clone())))
        }
        Ok(Recorded::Refused(refusal)) => {
            inner.log_refusal(key, &format!("{refusal:?}"));
            release(Handoff::Defer)
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                "could not record the inbound message in the inbox; leaving it unacked for \
                 redelivery"
            );
            release(Handoff::Defer)
        }
    }
}

/// Every live subscriber took `key`'s pending record in this process and none
/// still holds it unread (its handoff entry had gone): mark it consumed and
/// release the claim.
async fn settle_fully_handed(inner: &Arc<ServiceInner>, key: &InboxKey) {
    let now = now_unix_ms().unwrap_or(u64::MAX);
    if let Err(e) = inner.inbox().mark_consumed(key, now).await {
        tracing::warn!(error = %e, "could not mark an inbox record consumed");
    }
    lock_handoffs(inner).remove(key);
}

/// Offer `item` to each of `targets` in `round`, without waiting: straight
/// into a queue with room (and nothing waiting ahead of it), otherwise to the
/// subscriber's task. Returns the subscribers whose queue took it at once and
/// those that missed it at once (their wait queue was full).
fn offer_to(
    inner: &Arc<ServiceInner>,
    targets: &[SubscriberSlot],
    item: &Inbound,
    key: Option<&InboxKey>,
    round: &Arc<Round>,
) -> (Vec<String>, Vec<String>) {
    if let Some(key) = key
        && let Some(st) = lock_handoffs(inner).get_mut(key)
    {
        // Counted before any can resolve, so the entry cannot settle while
        // offers are still being made.
        st.holders += targets.len();
    }
    let mut taken = Vec::new();
    let mut missed = Vec::new();
    for slot in targets {
        let queued = Queued {
            inbound: item.clone(),
            holder: key.map(|key| Holder {
                inner: Arc::downgrade(inner),
                key: key.clone(),
                taken: false,
            }),
        };
        let queued = if slot.waiting.load(Ordering::Acquire) == 0 {
            match slot.queue.try_send(queued) {
                Ok(()) => {
                    round.count(OfferOutcome::Taken);
                    taken.push(slot.id.clone());
                    continue;
                }
                // Dropped since the snapshot: no longer a subscriber. (Its
                // holder came back in the error and is dropped, resolving it.)
                Err(TrySendError::Closed(_)) => continue,
                Err(TrySendError::Full(queued)) => queued,
            }
        } else {
            queued
        };
        slot.waiting.fetch_add(1, Ordering::AcqRel);
        round.remaining.fetch_add(1, Ordering::AcqRel);
        if let Some(key) = key
            && let Some(st) = lock_handoffs(inner).get_mut(key)
        {
            st.unresolved += 1;
        }
        let offer = Offer {
            queued,
            deadline: tokio::time::Instant::now() + SUBSCRIBER_SEND_TIMEOUT,
            round: round.clone(),
        };
        if let Err(refused) = slot.intake.try_send(offer) {
            slot.waiting.fetch_sub(1, Ordering::AcqRel);
            // The offering side still holds its own count, so this is never
            // the last.
            round.remaining.fetch_sub(1, Ordering::AcqRel);
            if let Some(key) = key
                && let Some(st) = lock_handoffs(inner).get_mut(key)
            {
                st.unresolved = st.unresolved.saturating_sub(1);
            }
            // Dropped outside every lock: it resolves its holder.
            drop(refused);
            if !slot.queue.is_closed() {
                round.count(OfferOutcome::Missed);
                missed.push(slot.id.clone());
            }
        }
    }
    (taken, missed)
}

/// The offering side of `round` is done: record what it saw and, if no offer
/// is still waiting on a subscriber's task, say how the handoff went.
fn arm_round(
    inner: &Arc<ServiceInner>,
    round: &Arc<Round>,
    key: Option<&InboxKey>,
    taken: Vec<String>,
    missed: Vec<String>,
) -> Handoff {
    let mut handed = Vec::new();
    let last = match key {
        Some(key) => {
            let mut handoffs = lock_handoffs(inner);
            let last = round.remaining.fetch_sub(1, Ordering::AcqRel) == 1;
            if let Some(st) = handoffs.get_mut(key) {
                st.handed.extend(taken);
                st.missed.extend(missed);
                st.busy = false;
                if last {
                    handed = st.handed.iter().cloned().collect();
                }
            }
            last
        }
        None => round.remaining.fetch_sub(1, Ordering::AcqRel) == 1,
    };
    if let Some(key) = key {
        maybe_settle(inner, key);
    }
    if !last {
        return Handoff::Async;
    }
    // Settled here; nothing is left for a subscriber's task to do.
    round
        .then
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    round.handoff(handed)
}

/// The receipt `item` asks for, if it asks for one and can have one.
///
/// Only a message that carries a delivery id asked (VTI-TRN-061: "only for a
/// message that requests one"), and only its transport-authenticated sender
/// may be sent a receipt: a sender a message merely names is not someone this
/// service should seal for and send to. Thread ids play no part — a message
/// that asked for nothing gets nothing, in either receipt form.
fn requested_receipt(item: &Inbound) -> Option<ReceiptRequest> {
    let confirms = item.delivery_id.clone()?;
    let to = proven_sender(&item.message)?.to_string();
    Some(ReceiptRequest::new(
        to,
        item.message.recipient.clone(),
        confirms,
        item.message.protocol,
    ))
}

/// Ack `ack` over the transport it arrived on (`src_id`). If that transport was
/// removed since the message was forwarded, skip the ack (the message will be
/// redelivered by whatever succeeds it, or is simply gone with the transport).
async fn ack_via_source(inner: &ServiceInner, src_id: &str, ack: InboundAck) {
    // Clone the Arc out of the lock BEFORE awaiting — never hold the std Mutex
    // across `.ack().await`.
    //
    // Neither failure arm below drops the ack any more. An ack is a delete at
    // the mediator: dropping one leaves a message the application has already
    // handled queued against its **sender**, counting toward that sender's
    // depth limits until the mediator expires it. A sender refused over work
    // its recipient finished days ago is what that looks like from outside.
    //
    // Bounding each ack (ACK_TIMEOUT) stops one hung delete from stalling
    // dispatch, but acks that each take *nearly* the bound would still cap this
    // single dispatcher at about one message per ACK_TIMEOUT. So once an ack has
    // run the full bound, acks are parked without being awaited for
    // ACK_SLOW_COOLDOWN: dispatch carries on at full speed, and the retry pass
    // — off the dispatcher — settles them when the deletion path recovers.
    let now = tokio::time::Instant::now();
    let slow = inner
        .ack_slow_until
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some_and(|until| now < until);
    if slow {
        tracing::debug!(
            transport = %src_id,
            "acks are slow; parked for the retry pass without waiting"
        );
        inner.acks.park(src_id, ack);
        return;
    }
    match inner.transport_by_id(src_id) {
        Some(transport) => match bounded_ack(transport.as_ref(), ack.clone()).await {
            Ok(()) => inner.acks.record_acked(),
            Err(e) => {
                if now.elapsed() >= ACK_TIMEOUT {
                    *inner
                        .ack_slow_until
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(tokio::time::Instant::now() + ACK_SLOW_COOLDOWN);
                }
                tracing::warn!(
                    error = %e,
                    transport = %src_id,
                    "failed to ack inbound message after handoff; parked for retry"
                );
                inner.acks.park(src_id, ack);
            }
        },
        // Removed between forwarding the inbound and acking it — a reconnect
        // reinstalls the same id, and the parked ack settles then.
        None => {
            tracing::debug!(
                transport = %src_id,
                "source transport gone before ack; parked for retry"
            );
            inner.acks.park(src_id, ack);
        }
    }
}

/// How long one ack may take before it is parked for the retry pass.
///
/// This runs on the **single** inbound dispatcher. An ack is a delete at the
/// mediator, queued behind whatever the transport's deletion path is doing —
/// retrying a rate-limited batch, say — and an unbounded await here stopped all
/// inbound dispatch behind one slow delete. The socket stayed healthy and kept
/// receiving, but nothing more was handed off or deleted, so from the mediator's
/// side this DID had stopped collecting: its inbox filled, and every peer
/// writing to it was refused once its per-recipient quota ran out. A parked ack
/// loses nothing — [`run_ack_retry`] settles it.
pub(crate) const ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// After an ack runs the full [`ACK_TIMEOUT`], how long the dispatcher parks
/// acks without awaiting them, leaving them to the retry pass.
pub(crate) const ACK_SLOW_COOLDOWN: Duration = Duration::from_secs(30);

/// [`MessageTransport::ack`], bounded by [`ACK_TIMEOUT`]. A timeout is an
/// error, so the caller parks the ack.
async fn bounded_ack(
    transport: &dyn MessageTransport,
    ack: InboundAck,
) -> Result<(), MessagingError> {
    match tokio::time::timeout(ACK_TIMEOUT, transport.ack(ack)).await {
        Ok(result) => result,
        Err(_) => Err(MessagingError::Transport(format!(
            "ack did not complete within {ACK_TIMEOUT:?}"
        ))),
    }
}

/// Retry parked acks on a fixed interval until they settle or age out.
async fn run_ack_retry(inner: Arc<ServiceInner>) {
    let mut ticker = tokio::time::interval(crate::ack::RETRY_INTERVAL);
    // The first tick fires immediately; skip it so startup does not do a pass
    // over an empty queue.
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let now = tokio::time::Instant::now();
        crate::ack::retry_pass(&inner.acks, now, |id, ack| {
            inner
                .transport_by_id(id)
                .map(|transport| async move { bounded_ack(transport.as_ref(), ack).await })
        })
        .await;
    }
}

/// Build and send a fire-and-forget receipt on a detached task, so a slow
/// policy, pack or send never stalls the dispatcher.
///
/// The receipt is sent only if `policy` gives the sender standing and accepts
/// the charge for it (VTI-TRN-061, VTI-TRN-029), asked before anything is
/// packed. With no policy nothing is sent.
///
/// It goes back over the transport the receipted message arrived on (the
/// binding it came by, `messaging/receipt` producer rule 4), or the current
/// primary if that transport has since been removed. A failure is only logged.
/// A lost receipt is not recovered by this layer: the sender's entry settles by
/// its window (`Unconfirmed`, or whatever its [`ExpiryEscalator`] decides), and
/// only an escalator that re-sends produces a duplicate that is receipted
/// again.
///
/// [`ExpiryEscalator`]: crate::ExpiryEscalator
fn spawn_receipt(
    inner: &Arc<ServiceInner>,
    packer: Arc<dyn ReceiptPacker>,
    policy: Option<Arc<dyn ReceiptPolicy>>,
    src_id: &str,
    request: ReceiptRequest,
) {
    let Some(transport) = inner
        .transport_by_id(src_id)
        .or_else(|| inner.primary_transport())
    else {
        tracing::debug!(to = %request.to, "no transport to send a receipt over; skipping it");
        return;
    };
    tokio::spawn(async move {
        if !receipt::receipt_allowed(policy.as_deref(), &request.to).await {
            return;
        }
        match packer.pack_receipt(&request).await {
            Ok(PackedReceipt::Packed(packed)) => {
                if let Err(e) = transport.send(&request.to, packed).await {
                    tracing::debug!(error = %e, to = %request.to, "receipt send failed; the sender's re-send is receipted again");
                }
            }
            Ok(PackedReceipt::Sent) => {}
            Err(e) => tracing::warn!(error = %e, to = %request.to, "failed to pack a receipt"),
        }
    });
}

/// A unique default idempotency key for a `Guaranteed` send with none supplied.
fn default_key(to: &str, now_ms: u64) -> Key {
    let seq = KEY_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{to}:{now_ms}:{seq}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::{InMemoryOutboxStore, OutboxState};
    use affinidi_messaging_core::{
        InboundAck, Protocol, ReceivedMessage, SendReceipt, TransportKind,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio::sync::mpsc;

    /// Gives every sender standing and charges nothing: the receipt policy for
    /// tests about everything else that decides a receipt.
    struct AllowAll;

    #[async_trait::async_trait]
    impl ReceiptPolicy for AllowAll {
        async fn has_standing(&self, _sender: &str) -> bool {
            true
        }
    }

    /// [`MessagingService::with_receipts`] with a policy that gives every
    /// sender standing.
    fn receipting(
        transport: Arc<dyn MessageTransport>,
        outbox: Arc<dyn OutboxStore>,
        packer: Arc<dyn ReceiptPacker>,
    ) -> MessagingService {
        MessagingService::with_receipts(transport, outbox, packer)
            .with_receipt_policy(Arc::new(AllowAll))
    }

    /// A controllable transport: records sends + acks, feeds `inbound()` from an
    /// mpsc the test pushes into, and exposes a settable connection state.
    struct MockTransport {
        inbound_rx: Mutex<Option<mpsc::UnboundedReceiver<Inbound>>>,
        sent: Mutex<Vec<(String, Vec<u8>)>>,
        acked: Mutex<Vec<String>>,
        conn_rx: watch::Receiver<ConnState>,
        fail_send: AtomicBool,
        /// Makes `ack` fail, so a test can reach the parked-ack path without
        /// racing a transport removal.
        fail_ack: AtomicBool,
        /// Makes `ack` never complete — a deletion path stuck behind a
        /// rate-limited mediator.
        hang_ack: AtomicBool,
    }

    struct MockHandles {
        transport: Arc<MockTransport>,
        inbound_tx: mpsc::UnboundedSender<Inbound>,
        conn_tx: watch::Sender<ConnState>,
    }

    fn mock() -> MockHandles {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (conn_tx, conn_rx) = watch::channel(ConnState::Connected);
        let transport = Arc::new(MockTransport {
            inbound_rx: Mutex::new(Some(inbound_rx)),
            sent: Mutex::new(Vec::new()),
            acked: Mutex::new(Vec::new()),
            conn_rx,
            fail_send: AtomicBool::new(false),
            fail_ack: AtomicBool::new(false),
            hang_ack: AtomicBool::new(false),
        });
        MockHandles {
            transport,
            inbound_tx,
            conn_tx,
        }
    }

    #[async_trait::async_trait]
    impl MessageTransport for MockTransport {
        fn kind(&self) -> TransportKind {
            TransportKind::Didcomm
        }
        async fn send(&self, dest: &str, packed: Vec<u8>) -> Result<SendReceipt, MessagingError> {
            if self.fail_send.load(Ordering::SeqCst) {
                return Err(MessagingError::Transport("mock send failed".into()));
            }
            self.sent.lock().unwrap().push((dest.to_string(), packed));
            Ok(SendReceipt {
                via: TransportKind::Didcomm,
                hop_id: None,
            })
        }
        fn connection_state(&self) -> watch::Receiver<ConnState> {
            self.conn_rx.clone()
        }
        fn inbound(&self) -> BoxStream<'static, Inbound> {
            match self.inbound_rx.lock().unwrap().take() {
                Some(rx) => Box::pin(stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|item| (item, rx))
                })),
                None => Box::pin(stream::empty()),
            }
        }
        async fn ack(&self, ack: InboundAck) -> Result<(), MessagingError> {
            if self.hang_ack.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.fail_ack.load(Ordering::SeqCst) {
                return Err(MessagingError::Transport("mock ack failed".into()));
            }
            self.acked.lock().unwrap().push(ack.0);
            Ok(())
        }
    }

    /// The VTI-31 shape, end to end through the real dispatcher: a message is
    /// handed to a consumer, its ack cannot be delivered, and the ack is
    /// **parked rather than dropped** — then settles once the transport can
    /// take it.
    ///
    /// Before this, the ack was logged and discarded. The message stayed
    /// queued at the mediator *against its sender*, counting toward that
    /// sender's depth limits, until expiry — so a sender could be refused over
    /// work its recipient had already finished.
    #[tokio::test]
    async fn an_ack_that_cannot_be_delivered_is_parked_and_later_settles() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut sub = svc.subscribe();

        h.transport.fail_ack.store(true, Ordering::SeqCst);
        h.inbound_tx
            .send(inbound("push-park", None, "q-park"))
            .unwrap();

        // The consumer receives it, so the handoff is real: this is not the
        // no-consumer case, it is a handled message whose ack failed.
        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the push")
            .expect("stream item");
        assert_eq!(got.message.id, "push-park");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let stats = svc.ack_stats();
        assert_eq!(stats.deferred, 1, "a failed ack must be parked");
        assert_eq!(stats.pending, 1);
        assert_eq!(stats.acked, 0);
        assert!(
            h.transport.acked.lock().unwrap().is_empty(),
            "the ack did not land, which is the premise of this test"
        );

        // The transport recovers. Drive one retry pass directly rather than
        // waiting out RETRY_INTERVAL.
        h.transport.fail_ack.store(false, Ordering::SeqCst);
        let inner = svc.inner.clone();
        crate::ack::retry_pass(&inner.acks, tokio::time::Instant::now(), |id, ack| {
            inner
                .transport_by_id(id)
                .map(|transport| async move { transport.ack(ack).await })
        })
        .await;

        let stats = svc.ack_stats();
        assert_eq!(stats.settled, 1, "the parked ack must eventually land");
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.abandoned, 0);
        assert_eq!(
            h.transport.acked.lock().unwrap().as_slice(),
            &["q-park"],
            "the message must actually be released at the mediator"
        );
    }

    /// An ack that never completes must not stall the dispatcher.
    ///
    /// The dispatcher is the only thing that hands inbound messages on, and it
    /// awaited each ack without a limit. With the deletion path stuck — a
    /// mediator rate-limiting deletes, the deletion queue full — the socket
    /// stayed up and kept reading, but nothing after the first message was
    /// handed off or deleted. From the mediator's side the DID had stopped
    /// collecting; its senders were refused `limits.queue.peer`.
    #[tokio::test(start_paused = true)]
    async fn a_hanging_ack_is_parked_and_does_not_stall_dispatch() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut sub = svc.subscribe();
        h.transport.hang_ack.store(true, Ordering::SeqCst);

        for n in 0..3 {
            h.inbound_tx
                .send(inbound(&format!("push-{n}"), None, &format!("q-{n}")))
                .unwrap();
        }
        for n in 0..3 {
            let got = tokio::time::timeout(ACK_TIMEOUT * 2, sub.next())
                .await
                .unwrap_or_else(|_| panic!("message {n} must be dispatched despite hung acks"))
                .expect("stream item");
            assert_eq!(got.message.id, format!("push-{n}"));
        }
        tokio::time::sleep(ACK_TIMEOUT * 2).await;

        let stats = svc.ack_stats();
        assert_eq!(stats.deferred, 3, "every hung ack is parked for retry");
        assert_eq!(stats.acked, 0);
    }

    /// Once one ack has run the full bound, the next acks are parked without
    /// waiting, so acks that keep taking nearly the bound cannot throttle
    /// dispatch to one message per `ACK_TIMEOUT`.
    #[tokio::test(start_paused = true)]
    async fn after_a_slow_ack_dispatch_does_not_wait_on_acks() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut sub = svc.subscribe();
        h.transport.hang_ack.store(true, Ordering::SeqCst);
        h.inbound_tx
            .send(inbound("first", None, "q-first"))
            .unwrap();
        sub.next().await.expect("first dispatched");
        // Let the first ack run out its bound.
        tokio::time::sleep(ACK_TIMEOUT + Duration::from_millis(10)).await;

        let started = tokio::time::Instant::now();
        for n in 0..5 {
            h.inbound_tx
                .send(inbound(&format!("next-{n}"), None, &format!("q-next-{n}")))
                .unwrap();
        }
        for n in 0..5 {
            let got = sub.next().await.expect("stream item");
            assert_eq!(got.message.id, format!("next-{n}"));
        }
        assert!(
            started.elapsed() < ACK_TIMEOUT,
            "five messages must not wait out an ack bound each"
        );
    }

    /// A successful ack is counted, so `acked` climbing is the healthy baseline
    /// the other counters are read against.
    #[tokio::test]
    async fn a_delivered_ack_is_counted() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut sub = svc.subscribe();

        h.inbound_tx.send(inbound("push-ok", None, "q-ok")).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the push");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let stats = svc.ack_stats();
        assert_eq!(stats.acked, 1);
        assert_eq!(stats.deferred, 0);
        assert_eq!(stats.no_consumer, 0);
    }

    /// The deliberate no-ack arm is counted separately from every failure, so
    /// a consumer that never subscribes is visible as a number rather than
    /// only as a warning nobody is reading.
    #[tokio::test]
    async fn a_message_with_no_consumer_is_counted_but_not_parked() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));

        h.inbound_tx
            .send(inbound("orphan-2", None, "q-orphan-2"))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let stats = svc.ack_stats();
        assert_eq!(stats.no_consumer, 1);
        assert_eq!(
            stats.deferred, 0,
            "not acking on purpose is not a deferred ack — parking it would \
             delete a message nobody received"
        );
        assert_eq!(stats.pending, 0);
        assert!(h.transport.acked.lock().unwrap().is_empty());
    }

    /// The peer every test inbound comes from, authenticated.
    const ALICE: &str = "did:example:alice";

    fn inbound(id: &str, thid: Option<&str>, ack: &str) -> Inbound {
        Inbound::new(
            ReceivedMessage {
                id: id.to_string(),
                sender: Some(ALICE.to_string()),
                recipient: "did:example:bob".to_string(),
                payload: b"{}".to_vec(),
                protocol: Protocol::DIDComm,
                verified: true,
                encrypted: true,
            },
            thid.map(str::to_string),
            InboundAck(ack.to_string()),
        )
    }

    /// A message whose id, thread id, sender or recipient is too long is acked
    /// and dropped: not delivered, not recorded, no receipt. At the limit it is
    /// a message like any other.
    #[tokio::test]
    async fn a_message_with_a_name_that_is_too_long_is_acked_and_dropped() {
        let long = |bytes: usize| "a".repeat(bytes);
        for (which, max) in [
            ("id", MAX_ID_BYTES),
            ("thread", MAX_ID_BYTES),
            ("sender", MAX_PARTY_BYTES),
            ("recipient", MAX_PARTY_BYTES),
        ] {
            for bytes in [max, max + 1] {
                let h = mock();
                let inbox = Arc::new(InMemoryInboxStore::new());
                let svc = receipting(
                    h.transport.clone(),
                    Arc::new(InMemoryOutboxStore::new()),
                    MockPacker::new(),
                )
                .with_inbox(inbox.clone());
                let mut stream = svc.subscribe();

                let mut item = inbound("m1", None, "long").with_delivery_id("d1");
                match which {
                    "id" => item.message.id = long(bytes),
                    "thread" => item.thread_id = Some(long(bytes)),
                    "sender" => item.message.sender = Some(long(bytes)),
                    _ => item.message.recipient = long(bytes),
                }
                h.inbound_tx.send(item).unwrap();
                h.inbound_tx.send(inbound("m2", None, "next")).unwrap();

                let taken = bytes == max;
                if taken {
                    stream.next().await.unwrap();
                }
                assert_eq!(stream.next().await.unwrap().message.id, "m2", "{which}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(
                    h.transport.acked.lock().unwrap().as_slice(),
                    &["long", "next"],
                    "{which} of {bytes} bytes"
                );
                assert_eq!(inbox.len(), 1 + usize::from(taken), "{which}");
                assert_eq!(
                    h.transport.sent.lock().unwrap().len(),
                    usize::from(taken),
                    "receipts for a {which} of {bytes} bytes"
                );
            }
        }
    }

    #[tokio::test]
    async fn best_effort_send_transmits_once() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));

        let sent = svc
            .send("did:example:bob", b"packed".to_vec(), Delivery::BestEffort)
            .await
            .unwrap();
        assert_eq!(
            sent,
            Sent::Accepted {
                idempotency_key: None
            }
        );
        assert_eq!(h.transport.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn guaranteed_send_enqueues_to_the_outbox() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());

        let sent = svc
            .send(
                "did:example:bob",
                b"packed".to_vec(),
                Delivery::Guaranteed {
                    idempotency_key: Some("k-1".to_string()),
                    ordering_key: None,
                    deliver_by: Duration::from_secs(60),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            sent,
            Sent::Accepted {
                idempotency_key: Some("k-1".to_string())
            }
        );
        // Enqueued, not sent directly (the drain owns sending).
        assert!(h.transport.sent.lock().unwrap().is_empty());
        let entry = outbox.get("k-1").await.unwrap().unwrap();
        assert_eq!(entry.state, OutboxState::Queued);
        assert_eq!(entry.dest_did, "did:example:bob");
    }

    /// A request whose caller stops waiting (here an outer timeout drops the
    /// future mid-wait) leaves no waiter behind.
    #[tokio::test]
    async fn an_abandoned_request_leaves_no_waiter() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let abandoned = tokio::time::timeout(
            Duration::from_millis(50),
            svc.request(
                "did:x",
                b"q".to_vec(),
                "thid-abandoned",
                Duration::from_secs(60),
            ),
        )
        .await;
        assert!(abandoned.is_err(), "the outer timeout fired first");
        assert!(
            svc.inner.waiters.lock().unwrap().is_empty(),
            "the dropped request's waiter was removed"
        );
    }

    /// With the dispatcher's queue full, the forwarder stops reading from the
    /// transport instead of queueing without limit, and nothing it read is
    /// lost: once there is room every message arrives, in order.
    #[tokio::test]
    async fn a_full_inbound_queue_holds_the_transport_back_and_drops_nothing() {
        const CAPACITY: usize = 4;
        const TOTAL: usize = 10;
        let pulled = Arc::new(AtomicUsize::new(0));
        let counter = pulled.clone();
        let source = stream::iter(0..TOTAL).map(move |n| {
            counter.fetch_add(1, Ordering::SeqCst);
            inbound(&format!("m-{n}"), None, &format!("q-{n}"))
        });
        let (tx, mut rx) = mpsc::channel(CAPACITY);
        let forwarder = tokio::spawn(forward_inbound("t".to_string(), Box::pin(source), tx));

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            pulled.load(Ordering::SeqCst),
            CAPACITY + 1,
            "the queue's worth, plus the one waiting for room"
        );

        let mut ids = Vec::new();
        while let Some((source_id, item)) = rx.recv().await {
            assert_eq!(source_id, "t");
            ids.push(item.message.id);
        }
        forwarder.await.unwrap();
        let expected: Vec<String> = (0..TOTAL).map(|n| format!("m-{n}")).collect();
        assert_eq!(ids, expected);
    }

    #[tokio::test]
    async fn request_receives_its_reply_by_thread_id_and_acks() {
        let h = mock();
        let svc = Arc::new(MessagingService::new(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
        ));

        let svc2 = svc.clone();
        let req = tokio::spawn(async move {
            svc2.request(
                "did:example:alice",
                b"req".to_vec(),
                "thread-1",
                Duration::from_secs(5),
            )
            .await
        });

        // Let the request register its waiter + send, then deliver the reply.
        tokio::time::sleep(Duration::from_millis(50)).await;
        h.inbound_tx
            .send(inbound("reply-msg", Some("thread-1"), "queue-1"))
            .unwrap();

        let reply = req.await.unwrap().unwrap();
        assert_eq!(reply.id, "reply-msg");
        // The dispatcher acked the reply after handoff.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(h.transport.acked.lock().unwrap().as_slice(), &["queue-1"]);
    }

    #[tokio::test]
    async fn concurrent_requests_dont_steal_each_others_replies() {
        let h = mock();
        let svc = Arc::new(MessagingService::new(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
        ));

        let (s1, s2) = (svc.clone(), svc.clone());
        let r1 = tokio::spawn(async move {
            s1.request(ALICE, b"a".to_vec(), "t1", Duration::from_secs(5))
                .await
        });
        let r2 = tokio::spawn(async move {
            s2.request(ALICE, b"b".to_vec(), "t2", Duration::from_secs(5))
                .await
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        // Deliver replies out of order.
        h.inbound_tx
            .send(inbound("for-t2", Some("t2"), "q2"))
            .unwrap();
        h.inbound_tx
            .send(inbound("for-t1", Some("t1"), "q1"))
            .unwrap();

        assert_eq!(r1.await.unwrap().unwrap().id, "for-t1");
        assert_eq!(r2.await.unwrap().unwrap().id, "for-t2");
    }

    #[tokio::test]
    async fn unsolicited_message_goes_to_subscribe_and_is_acked() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut sub = svc.subscribe();

        // No matching waiter → routed to subscribers.
        h.inbound_tx
            .send(inbound("push-1", None, "q-push"))
            .unwrap();

        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the push")
            .expect("stream item");
        assert_eq!(got.message.id, "push-1");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(h.transport.acked.lock().unwrap().as_slice(), &["q-push"]);
    }

    /// The bug this pair of tests exists for: an ack is a delete at the
    /// mediator, so acking a message no consumer received destroys it. The
    /// transport sets `auto_delete = false` and `Inbound` documents
    /// "never ack-before-handoff" precisely so the layer can decline to ack —
    /// and the layer was acking unconditionally.
    ///
    /// With no subscriber installed, the message must be left **unacked** so the
    /// mediator keeps it and offers it again.
    #[tokio::test]
    async fn a_message_with_no_consumer_is_not_acked() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));

        // Deliberately no `subscribe()` — the startup window, and the shape of
        // every "the client never got its credential" report.
        h.inbound_tx
            .send(inbound("orphan-1", None, "q-orphan"))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(
            h.transport.acked.lock().unwrap().is_empty(),
            "acking here deletes a message nobody received; it must stay at the \
             mediator for redelivery"
        );
        // Keep the service alive to the end of the test so the assertion is
        // about routing, not about a dropped dispatcher.
        drop(svc);
    }

    /// The complement: once a consumer exists the message is delivered *and*
    /// acked, so declining to ack above cannot become a mediator that never
    /// drains.
    #[tokio::test]
    async fn a_message_with_a_consumer_is_still_acked() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut sub = svc.subscribe();

        h.inbound_tx
            .send(inbound("push-2", None, "q-push-2"))
            .unwrap();

        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the push")
            .expect("stream item");
        assert_eq!(got.message.id, "push-2");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            h.transport.acked.lock().unwrap().as_slice(),
            &["q-push-2"],
            "a delivered message must still be acked, or the mailbox never drains"
        );
    }

    /// A reply whose caller timed out used to be swallowed by the dead oneshot
    /// and acked anyway — deleted, unseen, with the caller's own timeout as the
    /// only clue. It is still application traffic: offer it to subscribers.
    #[tokio::test]
    async fn a_reply_whose_waiter_died_falls_through_to_subscribers() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut sub = svc.subscribe();

        // Register a waiter for the thread, then drop its receiver — exactly what
        // a timed-out `request` leaves behind.
        let (tx, rx) = oneshot::channel();
        svc.inner.waiters.lock().expect("waiters mutex").insert(
            "thread-late".to_string(),
            Waiter {
                peer: ALICE.to_string(),
                reply: tx,
            },
        );
        drop(rx);

        h.inbound_tx
            .send(inbound("late-reply", Some("thread-late"), "q-late"))
            .unwrap();

        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("a late reply must reach subscribers, not vanish")
            .expect("stream item");
        assert_eq!(got.message.id, "late-reply");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            h.transport.acked.lock().unwrap().as_slice(),
            &["q-late"],
            "it was delivered, so it is acked"
        );
    }

    #[tokio::test]
    async fn status_tracks_the_transport_connection_state() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        assert_eq!(svc.status(), MessagingStatus::Connected);

        h.conn_tx.send(ConnState::Disconnected).unwrap();
        assert_eq!(svc.status(), MessagingStatus::Disconnected);

        h.conn_tx.send(ConnState::Connected).unwrap();
        assert_eq!(svc.status(), MessagingStatus::Connected);
    }

    // ── Delivery receipts (VTI-TRN-060 – VTI-TRN-063) ────────────────────

    /// A trivial packer: records what it was asked for and "packs" a bare
    /// `messaging/receipt/0.1` document, so the test can read it back.
    struct MockPacker {
        packed_for: Mutex<Vec<String>>,
        requests: Mutex<Vec<ReceiptRequest>>,
    }
    impl MockPacker {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                packed_for: Mutex::new(Vec::new()),
                requests: Mutex::new(Vec::new()),
            })
        }
    }
    #[async_trait::async_trait]
    impl ReceiptPacker for MockPacker {
        async fn pack_receipt(
            &self,
            request: &ReceiptRequest,
        ) -> Result<PackedReceipt, MessagingError> {
            self.packed_for.lock().unwrap().push(request.to.clone());
            self.requests.lock().unwrap().push(request.clone());
            Ok(PackedReceipt::Packed(task_receipt(&request.confirms)))
        }
    }

    /// A bare `messaging/receipt/0.1` document confirming `confirms`.
    fn task_receipt(confirms: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "id": "urn:uuid:receipt",
            "type": receipt::RECEIPT_TASK_TYPE,
            "issuedAt": "2026-11-14T09:30:02Z",
            "payload": { "confirms": confirms },
        }))
        .unwrap()
    }

    /// An inbound whose payload is a receipt in the earlier form, which a
    /// sender still accepts (VTI-TRN-063).
    fn inbound_receipt(confirms: &str, ack: &str) -> Inbound {
        let mut item = inbound("receipt-msg", None, ack);
        item.message.payload = crate::receipt::Receipt::new(confirms).encode();
        item
    }

    /// An inbound whose payload is a `messaging/receipt/0.1` Trust Task.
    fn inbound_task_receipt(confirms: &str, ack: &str) -> Inbound {
        let mut item = inbound("receipt-msg", None, ack);
        item.message.payload = task_receipt(confirms);
        item
    }

    async fn sent_entry(outbox: &InMemoryOutboxStore, key: &str) {
        let mut e = OutboxEntry::new(key, ALICE, vec![1], 1_000, 61_000);
        e.state = OutboxState::Sent;
        outbox.put(e).await.unwrap();
    }

    #[tokio::test]
    async fn a_layer_receipt_confirms_its_outbox_entry_and_is_not_routed() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        sent_entry(&outbox, "k").await; // a Guaranteed send awaiting evidence
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let mut sub = svc.subscribe();

        // A receipt for "k" arrives.
        h.inbound_tx
            .send(inbound_receipt("k", "q-receipt"))
            .unwrap();

        // The outbox entry settles Delivered (consumed by the layer)…
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            outbox.get("k").await.unwrap().unwrap().state,
            OutboxState::Delivered
        );
        // …the receipt is acked…
        assert_eq!(h.transport.acked.lock().unwrap().as_slice(), &["q-receipt"]);
        // …and never surfaced to the application.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sub.next())
                .await
                .is_err(),
            "a layer receipt must not reach subscribers"
        );
    }

    /// The Trust Task form settles a delivery exactly as the earlier one does,
    /// and teaches the service that this recipient sends receipts.
    #[tokio::test]
    async fn a_task_receipt_from_the_recipient_settles_and_is_remembered() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        sent_entry(&outbox, "k").await;
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let _sub = svc.subscribe();
        assert!(
            !svc.receipt_reach()
                .sends_receipts(ALICE, now_unix_ms().unwrap())
        );

        h.inbound_tx
            .send(inbound_task_receipt("k", "q-receipt"))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(
            outbox.get("k").await.unwrap().unwrap().state,
            OutboxState::Delivered
        );
        assert!(
            svc.receipt_reach()
                .sends_receipts(ALICE, now_unix_ms().unwrap())
        );
        assert!(
            h.transport.sent.lock().unwrap().is_empty(),
            "a receipt is never answered"
        );
    }

    /// A receipt that settles nothing teaches nothing (VTI-TRN-062).
    #[tokio::test]
    async fn a_receipt_that_settles_nothing_is_not_remembered() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let _sub = svc.subscribe();

        h.inbound_tx
            .send(inbound_task_receipt("never-sent", "q"))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !svc.receipt_reach()
                .sends_receipts(ALICE, now_unix_ms().unwrap())
        );
    }

    #[tokio::test]
    async fn a_receipt_for_an_unknown_key_is_a_harmless_noop() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let _sub = svc.subscribe();

        h.inbound_tx
            .send(inbound_receipt("never-sent", "q"))
            .unwrap();

        // Nothing to confirm, but it's still consumed + acked, not an error.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(outbox.get("never-sent").await.unwrap().is_none());
        assert_eq!(h.transport.acked.lock().unwrap().as_slice(), &["q"]);
    }

    #[tokio::test]
    async fn a_message_that_asks_for_a_receipt_gets_one_from_the_addressee() {
        let h = mock();
        let packer = MockPacker::new();
        let svc = receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        );
        let mut sub = svc.subscribe();

        // Asks for a receipt with a delivery id; its thread id plays no part.
        h.inbound_tx
            .send(inbound("push-1", Some("a-thread"), "q-push").with_delivery_id("corr-key"))
            .unwrap();

        // Still delivered to the app…
        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the push")
            .expect("stream item");
        assert_eq!(got.message.id, "push-1");

        // …and a receipt was packed for the sender and sent back to it,
        // echoing the delivery id, from the identity the message was for, over
        // the binding it came by.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            packer.packed_for.lock().unwrap().as_slice(),
            &["did:example:alice"]
        );
        let request = packer.requests.lock().unwrap()[0].clone();
        assert_eq!(request.confirms, "corr-key");
        assert_eq!(request.from, "did:example:bob");
        assert_eq!(request.protocol, Protocol::DIDComm);
        let sent = h.transport.sent.lock().unwrap();
        let (dest, body) = sent.last().expect("a receipt was sent");
        assert_eq!(dest, "did:example:alice");
        assert_eq!(receipt::receipt_key(body).as_deref(), Some("corr-key"));
    }

    /// A receipt policy that records what it was asked, answering `standing`
    /// and `charge` (after `delay`).
    struct ScriptedPolicy {
        standing: bool,
        charge: bool,
        delay: Duration,
        asked: Mutex<Vec<&'static str>>,
        senders: Mutex<Vec<String>>,
    }

    impl ScriptedPolicy {
        fn new(standing: bool, charge: bool) -> Arc<Self> {
            Self::slow(standing, charge, Duration::ZERO)
        }
        fn slow(standing: bool, charge: bool, delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                standing,
                charge,
                delay,
                asked: Mutex::new(Vec::new()),
                senders: Mutex::new(Vec::new()),
            })
        }
    }

    #[async_trait::async_trait]
    impl ReceiptPolicy for ScriptedPolicy {
        async fn has_standing(&self, sender: &str) -> bool {
            self.asked.lock().unwrap().push("standing");
            self.senders.lock().unwrap().push(sender.to_string());
            tokio::time::sleep(self.delay).await;
            self.standing
        }
        async fn charge(&self, sender: &str) -> bool {
            self.asked.lock().unwrap().push("charge");
            self.senders.lock().unwrap().push(sender.to_string());
            self.charge
        }
    }

    /// Deliver one message asking for a receipt to `svc` and return once the
    /// subscriber has it, the dispatcher has acked it, and the receipt task
    /// has had time to run.
    async fn deliver_one_asking_for_a_receipt(h: &MockHandles, svc: &MessagingService) {
        let mut sub = svc.subscribe();
        h.inbound_tx
            .send(inbound("push-1", None, "q-push").with_delivery_id("corr-key"))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the push")
            .expect("stream item");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            h.transport
                .acked
                .lock()
                .unwrap()
                .contains(&"q-push".to_string()),
            "the message is held and acked whatever the receipt decision"
        );
    }

    /// Default-deny: a service with a packer but no receipt policy sends no
    /// receipt, even to a transport-authenticated sender that asks
    /// (VTI-TRN-061).
    #[tokio::test]
    async fn without_a_receipt_policy_no_receipt_is_sent() {
        let h = mock();
        let packer = MockPacker::new();
        let svc = MessagingService::with_receipts(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        );
        deliver_one_asking_for_a_receipt(&h, &svc).await;
        assert!(packer.packed_for.lock().unwrap().is_empty());
        assert!(h.transport.sent.lock().unwrap().is_empty());
    }

    /// A sender without standing gets nothing, nothing is packed for it, and
    /// no charge is made.
    #[tokio::test]
    async fn a_sender_without_standing_gets_no_receipt_and_is_not_charged() {
        let h = mock();
        let packer = MockPacker::new();
        let policy = ScriptedPolicy::new(false, true);
        let svc = MessagingService::with_receipts(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        )
        .with_receipt_policy(policy.clone());
        deliver_one_asking_for_a_receipt(&h, &svc).await;
        assert_eq!(policy.asked.lock().unwrap().as_slice(), ["standing"]);
        assert_eq!(
            policy.senders.lock().unwrap().as_slice(),
            ["did:example:alice"],
            "asked about the transport-authenticated sender"
        );
        assert!(packer.packed_for.lock().unwrap().is_empty());
        assert!(h.transport.sent.lock().unwrap().is_empty());
    }

    /// A sender with standing is charged before the receipt is packed, and a
    /// refused charge declines the receipt (VTI-TRN-029, VTI-TRN-061).
    #[tokio::test]
    async fn a_refused_charge_declines_the_receipt() {
        let h = mock();
        let packer = MockPacker::new();
        let policy = ScriptedPolicy::new(true, false);
        let svc = MessagingService::with_receipts(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        )
        .with_receipt_policy(policy.clone());
        deliver_one_asking_for_a_receipt(&h, &svc).await;
        assert_eq!(
            policy.asked.lock().unwrap().as_slice(),
            ["standing", "charge"]
        );
        assert!(packer.packed_for.lock().unwrap().is_empty());
        assert!(h.transport.sent.lock().unwrap().is_empty());
    }

    /// Standing and an accepted charge: the receipt goes to the sender.
    #[tokio::test]
    async fn a_sender_with_standing_is_charged_then_receipted() {
        let h = mock();
        let packer = MockPacker::new();
        let policy = ScriptedPolicy::new(true, true);
        let svc = MessagingService::with_receipts(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        )
        .with_receipt_policy(policy.clone());
        deliver_one_asking_for_a_receipt(&h, &svc).await;
        assert_eq!(
            policy.asked.lock().unwrap().as_slice(),
            ["standing", "charge"]
        );
        assert_eq!(
            packer.packed_for.lock().unwrap().as_slice(),
            ["did:example:alice"]
        );
        assert_eq!(h.transport.sent.lock().unwrap().len(), 1);
    }

    /// A policy that does not answer in time is a refusal, and does not hold
    /// up the message's delivery or ack.
    #[tokio::test]
    async fn a_policy_that_does_not_answer_in_time_declines_the_receipt() {
        let h = mock();
        let packer = MockPacker::new();
        let policy = ScriptedPolicy::slow(
            true,
            true,
            receipt::RECEIPT_POLICY_TIMEOUT + Duration::from_millis(200),
        );
        let svc = MessagingService::with_receipts(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        )
        .with_receipt_policy(policy.clone());
        deliver_one_asking_for_a_receipt(&h, &svc).await;
        tokio::time::sleep(receipt::RECEIPT_POLICY_TIMEOUT + Duration::from_millis(400)).await;
        assert_eq!(policy.asked.lock().unwrap().as_slice(), ["standing"]);
        assert!(packer.packed_for.lock().unwrap().is_empty());
        assert!(h.transport.sent.lock().unwrap().is_empty());
    }

    /// An [`AllowList`](crate::AllowList) is a receipt policy: the senders on
    /// it have standing, and no one else does.
    #[tokio::test]
    async fn an_allow_list_gives_standing_to_its_senders_only() {
        for (list, receipted) in [
            (vec!["did:example:alice"], true),
            (vec!["did:example:carol"], false),
        ] {
            let h = mock();
            let packer = MockPacker::new();
            let svc = MessagingService::with_receipts(
                h.transport.clone(),
                Arc::new(InMemoryOutboxStore::new()),
                packer.clone(),
            )
            .with_receipt_policy(Arc::new(crate::AllowList::new(list)));
            deliver_one_asking_for_a_receipt(&h, &svc).await;
            assert_eq!(!packer.packed_for.lock().unwrap().is_empty(), receipted);
        }
    }

    /// Requested, never automatic: a thread id is not a request, so a message
    /// that asked for nothing gets nothing (VTI-TRN-061).
    #[tokio::test]
    async fn a_message_that_does_not_ask_gets_no_receipt() {
        let h = mock();
        let packer = MockPacker::new();
        let svc = receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        );
        let mut sub = svc.subscribe();

        h.inbound_tx
            .send(inbound("push-1", Some("corr-key"), "q-push"))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the push")
            .expect("stream item");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(packer.packed_for.lock().unwrap().is_empty());
        assert!(h.transport.sent.lock().unwrap().is_empty());
    }

    /// A message nobody took is not held, so it is not receipted; its
    /// redelivery is.
    #[tokio::test]
    async fn a_message_with_no_consumer_is_not_receipted() {
        let h = mock();
        let packer = MockPacker::new();
        let _svc = receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        );

        h.inbound_tx
            .send(inbound("push-1", None, "q-push").with_delivery_id("k"))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(packer.packed_for.lock().unwrap().is_empty());
        assert!(h.transport.acked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_reply_to_a_request_is_not_receipted() {
        let h = mock();
        let packer = MockPacker::new();
        let svc = Arc::new(receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        ));

        let svc2 = svc.clone();
        let req = tokio::spawn(async move {
            svc2.request(ALICE, b"req".to_vec(), "thread-1", Duration::from_secs(5))
                .await
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        // The reply matches the in-flight request's waiter.
        h.inbound_tx
            .send(inbound("reply", Some("thread-1"), "q-reply"))
            .unwrap();
        assert_eq!(req.await.unwrap().unwrap().id, "reply");

        // A reply is its own (protocol-reply) evidence — no layer receipt emitted.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            packer.packed_for.lock().unwrap().is_empty(),
            "a request reply must not trigger a layer receipt"
        );
    }

    #[tokio::test]
    async fn no_receipt_is_emitted_without_a_packer() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let _sub = svc.subscribe();

        h.inbound_tx
            .send(inbound("push-1", Some("corr"), "q-push"))
            .unwrap();

        // Consume-only service: the push is delivered + acked, but nothing is
        // sent back (no emit half).
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(h.transport.sent.lock().unwrap().is_empty());
    }

    // ── Protocol-reply evidence (§5a) ────────────────────────────────────

    #[tokio::test]
    async fn a_reply_in_thread_confirms_a_guaranteed_send_and_still_delivers() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        sent_entry(&outbox, "thid-x").await; // a Guaranteed send awaiting evidence
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let mut sub = svc.subscribe();

        // A peer replies in the thread of our send (thid == the idempotency key).
        h.inbound_tx
            .send(inbound("the-reply", Some("thid-x"), "q-reply"))
            .unwrap();

        // The reply is evidence → the outbox entry settles Delivered…
        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the reply")
            .expect("stream item");
        // …and is STILL delivered to the application (it is a real message).
        assert_eq!(got.message.id, "the-reply");
        assert_eq!(
            outbox.get("thid-x").await.unwrap().unwrap().state,
            OutboxState::Delivered
        );
    }

    #[tokio::test]
    async fn a_reply_confirming_our_send_is_not_receipted() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        sent_entry(&outbox, "thid-x").await;
        let packer = MockPacker::new();
        let svc = receipting(h.transport.clone(), outbox.clone(), packer.clone());
        let _sub = svc.subscribe();

        h.inbound_tx
            .send(inbound("the-reply", Some("thid-x"), "q-reply"))
            .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        // Confirmed our send (protocol reply)…
        assert_eq!(
            outbox.get("thid-x").await.unwrap().unwrap().state,
            OutboxState::Delivered
        );
        // …and, being a reply to our own send, is NOT itself receipted.
        assert!(
            packer.packed_for.lock().unwrap().is_empty(),
            "a reply confirming our send must not trigger a receipt"
        );
    }

    #[tokio::test]
    async fn confirm_upgrades_a_sent_guaranteed_send_to_delivered() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());

        // Guaranteed send → Queued.
        svc.send(
            "did:x",
            b"m".to_vec(),
            Delivery::Guaranteed {
                idempotency_key: Some("k".to_string()),
                ordering_key: None,
                deliver_by: Duration::from_secs(60),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            svc.delivery_state("k").await.unwrap(),
            Some(OutboxState::Queued)
        );

        // Simulate the drain hop-accepting it (Queued → Sent).
        let mut e = outbox.get("k").await.unwrap().unwrap();
        e.state = OutboxState::Sent;
        outbox.put(e).await.unwrap();
        assert_eq!(
            svc.delivery_state("k").await.unwrap(),
            Some(OutboxState::Sent)
        );

        // Evidence arrives → Delivered (idempotent).
        assert!(svc.confirm("k").await.unwrap());
        assert!(!svc.confirm("k").await.unwrap());
        assert_eq!(
            svc.delivery_state("k").await.unwrap(),
            Some(OutboxState::Delivered)
        );

        // An unknown key has no delivery state.
        assert_eq!(svc.delivery_state("unknown").await.unwrap(), None);
    }

    // ── Evidence and replies come from the addressed peer ────────────────

    const CAROL: &str = "did:example:carol";

    async fn settles_delivered(outbox: &InMemoryOutboxStore, key: &str) -> bool {
        outbox.get(key).await.unwrap().unwrap().state == OutboxState::Delivered
    }

    #[tokio::test]
    async fn a_receipt_from_a_sender_other_than_the_recipient_confirms_nothing() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        sent_entry(&outbox, "k").await;
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let _sub = svc.subscribe();

        let mut receipt = inbound_receipt("k", "q-receipt");
        receipt.message.sender = Some(CAROL.to_string());
        h.inbound_tx.send(receipt).unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!settles_delivered(&outbox, "k").await);
        assert_eq!(h.transport.acked.lock().unwrap().as_slice(), &["q-receipt"]);
    }

    #[tokio::test]
    async fn a_receipt_without_an_authenticated_sender_confirms_nothing() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        sent_entry(&outbox, "k").await;
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let _sub = svc.subscribe();

        let mut receipt = inbound_receipt("k", "q-receipt");
        receipt.message.verified = false;
        h.inbound_tx.send(receipt).unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!settles_delivered(&outbox, "k").await);
    }

    #[tokio::test]
    async fn a_reply_in_thread_from_a_sender_other_than_the_recipient_confirms_nothing() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        sent_entry(&outbox, "thid-x").await;
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let mut sub = svc.subscribe();

        let mut reply = inbound("other-reply", Some("thid-x"), "q-other");
        reply.message.sender = Some(CAROL.to_string());
        h.inbound_tx.send(reply).unwrap();

        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("the message still reaches subscribers")
            .expect("stream item");
        assert_eq!(got.message.id, "other-reply");
        assert!(!settles_delivered(&outbox, "thid-x").await);
    }

    #[tokio::test]
    async fn a_reply_in_thread_without_an_authenticated_sender_confirms_nothing() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        sent_entry(&outbox, "thid-x").await;
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let mut sub = svc.subscribe();

        let mut reply = inbound("unauthenticated-reply", Some("thid-x"), "q-anon");
        reply.message.verified = false;
        h.inbound_tx.send(reply).unwrap();

        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("the message still reaches subscribers")
            .expect("stream item");
        assert_eq!(got.message.id, "unauthenticated-reply");
        assert!(!settles_delivered(&outbox, "thid-x").await);
    }

    #[tokio::test]
    async fn a_request_takes_only_the_reply_from_the_peer_it_addressed() {
        let h = mock();
        let svc = Arc::new(MessagingService::new(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
        ));
        let mut sub = svc.subscribe();

        let svc2 = svc.clone();
        let req = tokio::spawn(async move {
            svc2.request(ALICE, b"req".to_vec(), "thread-1", Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut from_carol = inbound("from-carol", Some("thread-1"), "q-carol");
        from_carol.message.sender = Some(CAROL.to_string());
        h.inbound_tx.send(from_carol).unwrap();
        let mut unauthenticated = inbound("unauthenticated", Some("thread-1"), "q-anon");
        unauthenticated.message.verified = false;
        h.inbound_tx.send(unauthenticated).unwrap();

        for expected in ["from-carol", "unauthenticated"] {
            let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
                .await
                .expect("a message in the thread from another sender goes to subscribers")
                .expect("stream item");
            assert_eq!(got.message.id, expected);
        }

        h.inbound_tx
            .send(inbound("from-alice", Some("thread-1"), "q-alice"))
            .unwrap();
        assert_eq!(req.await.unwrap().unwrap().id, "from-alice");
    }

    #[tokio::test]
    async fn no_receipt_is_emitted_to_an_unauthenticated_sender() {
        let h = mock();
        let packer = MockPacker::new();
        let svc = receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        );
        let mut sub = svc.subscribe();

        let mut push = inbound("push-1", None, "q-push").with_delivery_id("corr-key");
        push.message.verified = false;
        h.inbound_tx.send(push).unwrap();

        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the push")
            .expect("stream item");
        assert_eq!(got.message.id, "push-1");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(packer.packed_for.lock().unwrap().is_empty());
        assert!(h.transport.sent.lock().unwrap().is_empty());
    }

    // ── Multi-transport (mediator lifecycle) ─────────────────────────────

    #[tokio::test]
    async fn empty_service_has_no_primary() {
        let svc = MessagingService::empty(Arc::new(InMemoryOutboxStore::new()));
        assert!(svc.primary_transport().is_none());
        assert_eq!(svc.status(), MessagingStatus::Disconnected);
        // Outbound with no primary is a truthful error, not a silent drop.
        assert!(
            svc.send("did:x", b"a".to_vec(), Delivery::BestEffort)
                .await
                .is_err()
        );
        // The primary handle also errors until a primary exists.
        assert!(
            svc.primary_handle()
                .send("did:x", b"a".to_vec())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn add_transport_merges_a_second_transports_inbound_into_subscribe() {
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let h2 = mock();
        svc.add_transport("second".into(), h2.transport.clone());
        let mut sub = svc.subscribe();

        // A push on the SECOND transport reaches the single merged dispatcher.
        h2.inbound_tx
            .send(inbound("from-second", None, "q2"))
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("subscribe yields the second transport's push")
            .expect("stream item");
        assert_eq!(got.message.id, "from-second");

        // Acked over the SOURCE transport (the second), not the primary.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(h2.transport.acked.lock().unwrap().as_slice(), &["q2"]);
        assert!(h1.transport.acked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn remove_transport_stops_its_inbound() {
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let h2 = mock();
        svc.add_transport("second".into(), h2.transport.clone());
        let mut sub = svc.subscribe();

        svc.remove_transport("second");
        // Let the forwarder abort land.
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Aborting the forwarder drops the mock's inbound receiver, so this send
        // may error (SendError) — either way the message never reaches the
        // dispatcher.
        let _ = h2.inbound_tx.send(inbound("after-remove", None, "q"));
        assert!(
            tokio::time::timeout(Duration::from_millis(150), sub.next())
                .await
                .is_err(),
            "a removed transport must not deliver to subscribers"
        );
    }

    #[tokio::test]
    async fn promote_switches_which_transport_send_uses() {
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let h2 = mock();
        svc.add_transport("second".into(), h2.transport.clone());

        // "default" is the primary: send goes to h1.
        svc.send("did:x", b"a".to_vec(), Delivery::BestEffort)
            .await
            .unwrap();
        assert_eq!(h1.transport.sent.lock().unwrap().len(), 1);
        assert!(h2.transport.sent.lock().unwrap().is_empty());

        // Promote the second: send now goes to h2, h1 unchanged.
        svc.promote("second").unwrap();
        svc.send("did:x", b"b".to_vec(), Delivery::BestEffort)
            .await
            .unwrap();
        assert_eq!(h2.transport.sent.lock().unwrap().len(), 1);
        assert_eq!(h1.transport.sent.lock().unwrap().len(), 1);

        // Promoting an unknown transport is a truthful error.
        assert!(svc.promote("nope").is_err());
    }

    #[tokio::test]
    async fn request_via_proves_a_secondary_before_promotion() {
        let h1 = mock();
        let svc = Arc::new(MessagingService::new(
            h1.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
        ));
        // A newly-added secondary (NOT the primary yet) — the mediator being proven.
        let h2 = mock();
        svc.add_transport("candidate".into(), h2.transport.clone());

        // Trust-ping the peer over the CANDIDATE transport and await the pong.
        let svc2 = svc.clone();
        let req = tokio::spawn(async move {
            svc2.request_via(
                "candidate",
                ALICE,
                b"ping".to_vec(),
                "ping-thread",
                Duration::from_secs(5),
            )
            .await
        });

        // Let the request register its waiter + send, then the pong arrives on the
        // candidate transport (its forwarder feeds the same merged dispatcher).
        tokio::time::sleep(Duration::from_millis(50)).await;
        // The ping went out over the candidate, NOT the primary.
        assert_eq!(h2.transport.sent.lock().unwrap().len(), 1);
        assert!(h1.transport.sent.lock().unwrap().is_empty());

        h2.inbound_tx
            .send(inbound("pong", Some("ping-thread"), "q-pong"))
            .unwrap();

        let pong = req.await.unwrap().unwrap();
        assert_eq!(pong.id, "pong");
        // The candidate is still a secondary — proving it did NOT promote it.
        assert_eq!(
            svc.primary_transport().map(|t| t.kind()),
            Some(TransportKind::Didcomm)
        );

        // Requesting via an unknown transport is a truthful error, no waiter leak.
        assert!(
            svc.request_via(
                "nope",
                "did:x",
                b"x".to_vec(),
                "t",
                Duration::from_millis(100)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn status_is_degraded_when_a_secondary_is_down() {
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let h2 = mock();
        svc.add_transport("second".into(), h2.transport.clone());

        // Both up → Connected.
        assert_eq!(svc.status(), MessagingStatus::Connected);

        // Primary up, secondary down → Degraded.
        h2.conn_tx.send(ConnState::Disconnected).unwrap();
        assert_eq!(svc.status(), MessagingStatus::Degraded);

        // Primary down → Disconnected regardless of the secondary.
        h1.conn_tx.send(ConnState::Disconnected).unwrap();
        assert_eq!(svc.status(), MessagingStatus::Disconnected);

        // Both back up → Connected.
        h1.conn_tx.send(ConnState::Connected).unwrap();
        h2.conn_tx.send(ConnState::Connected).unwrap();
        assert_eq!(svc.status(), MessagingStatus::Connected);
    }

    #[tokio::test]
    async fn primary_handle_routes_to_current_primary_and_follows_promote() {
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let h2 = mock();
        svc.add_transport("second".into(), h2.transport.clone());

        // The stable handle the outbox drain holds.
        let handle = svc.primary_handle();

        handle.send("did:x", b"a".to_vec()).await.unwrap();
        assert_eq!(h1.transport.sent.lock().unwrap().len(), 1);
        assert!(h2.transport.sent.lock().unwrap().is_empty());

        // After a promote, the SAME handle now routes to the new primary.
        svc.promote("second").unwrap();
        handle.send("did:x", b"b".to_vec()).await.unwrap();
        assert_eq!(h2.transport.sent.lock().unwrap().len(), 1);
        assert_eq!(h1.transport.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn send_via_uses_the_named_transport_not_the_primary() {
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let h2 = mock();
        svc.add_transport("persona-a".into(), h2.transport.clone());

        svc.send_via("persona-a", "did:x", b"a".to_vec(), Delivery::BestEffort)
            .await
            .unwrap();

        assert_eq!(h2.transport.sent.lock().unwrap().len(), 1);
        assert!(
            h1.transport.sent.lock().unwrap().is_empty(),
            "the primary must not carry an identity-bound send"
        );
    }

    /// A promote must not silently move an identity-bound send onto another
    /// identity's wire — the pin outranks the primary.
    #[tokio::test]
    async fn send_via_ignores_the_primary_after_a_promote() {
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let h2 = mock();
        svc.add_transport("persona-a".into(), h2.transport.clone());
        svc.promote("persona-a").unwrap();

        svc.send_via("default", "did:x", b"a".to_vec(), Delivery::BestEffort)
            .await
            .unwrap();

        assert_eq!(h1.transport.sent.lock().unwrap().len(), 1);
        assert!(h2.transport.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn send_via_pins_a_guaranteed_entry_to_that_transport() {
        let outbox = Arc::new(InMemoryOutboxStore::new());
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), outbox.clone());
        svc.add_transport("persona-a".into(), mock().transport);

        svc.send_via(
            "persona-a",
            "did:x",
            b"a".to_vec(),
            Delivery::Guaranteed {
                idempotency_key: Some("k1".into()),
                ordering_key: None,
                deliver_by: Duration::from_secs(60),
            },
        )
        .await
        .unwrap();

        let entry = outbox.get("k1").await.unwrap().expect("entry was enqueued");
        assert_eq!(entry.via.as_deref(), Some("persona-a"));
        assert!(
            h1.transport.sent.lock().unwrap().is_empty(),
            "a Guaranteed send queues rather than sending inline"
        );
    }

    /// Rejected up front rather than queueing work no drain would ever claim.
    #[tokio::test]
    async fn send_via_an_unknown_transport_errors_without_enqueueing() {
        let outbox = Arc::new(InMemoryOutboxStore::new());
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), outbox.clone());

        assert!(
            svc.send_via(
                "nope",
                "did:x",
                b"a".to_vec(),
                Delivery::Guaranteed {
                    idempotency_key: Some("k1".into()),
                    ordering_key: None,
                    deliver_by: Duration::from_secs(60),
                },
            )
            .await
            .is_err()
        );
        assert!(outbox.get("k1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn transport_states_reports_each_transport_separately() {
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let h2 = mock();
        svc.add_transport("persona-a".into(), h2.transport.clone());

        let mut states = svc.transport_states();
        states.sort_by(|(a, _), (b, _)| a.cmp(b));
        let ids: Vec<_> = states.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["default", "persona-a"]);
        assert!(
            states
                .iter()
                .all(|(_, state)| *state == ConnState::Connected)
        );

        assert_eq!(svc.transport_state("persona-a"), Some(ConnState::Connected));
        assert_eq!(svc.transport_state("nope"), None);
    }

    /// The per-identity view has to distinguish *which* identity is down — the
    /// thing the aggregate `status()` deliberately collapses.
    #[tokio::test]
    async fn transport_state_names_the_disconnected_identity() {
        let h1 = mock();
        let svc = MessagingService::new(h1.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let h2 = mock();
        svc.add_transport("persona-a".into(), h2.transport.clone());

        h2.conn_tx.send(ConnState::Disconnected).unwrap();

        assert_eq!(svc.transport_state("default"), Some(ConnState::Connected));
        assert_eq!(
            svc.transport_state("persona-a"),
            Some(ConnState::Disconnected)
        );
        assert_eq!(
            svc.status(),
            MessagingStatus::Degraded,
            "the aggregate says only that something is down"
        );
    }

    /// #1020: a subscriber that exists but is not reading no longer makes
    /// every message "handed off". Once its queue is full the next message is
    /// neither acked (deleted at the mediator) nor receipted; it is left for
    /// redelivery instead of being overwritten after the ack.
    #[tokio::test(start_paused = true)]
    async fn a_subscriber_that_stops_reading_gets_backpressure_not_loss() {
        let h = mock();
        let packer = MockPacker::new();
        let svc = receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        );
        let _stalled = svc.subscribe();

        for i in 0..SUBSCRIBE_BUFFER {
            h.inbound_tx
                .send(inbound(&format!("m-{i}"), None, &format!("q-{i}")))
                .unwrap();
        }
        h.inbound_tx
            .send(inbound("overflow", None, "q-overflow").with_delivery_id("k-overflow"))
            .unwrap();

        // Long enough for the dispatcher to give up on the full queue.
        tokio::time::sleep(SUBSCRIBER_SEND_TIMEOUT * 2).await;

        let acked = h.transport.acked.lock().unwrap().clone();
        assert_eq!(acked.len(), SUBSCRIBE_BUFFER);
        assert!(
            !acked.iter().any(|a| a == "q-overflow"),
            "a message no subscriber could take must not be acked"
        );
        assert!(
            packer.packed_for.lock().unwrap().is_empty(),
            "nor receipted"
        );
        assert_eq!(svc.ack_stats().no_consumer, 1);
    }

    // ── Per-subscriber handoff off the dispatcher (#1168) ───────────────────

    /// Fill `sub`'s queue: send `SUBSCRIBE_BUFFER` fillers that every other
    /// subscriber in `readers` reads.
    async fn fill_queue_of_a_stalled_subscriber(
        h: &MockHandles,
        readers: &mut [&mut BoxStream<'static, Inbound>],
    ) {
        for i in 0..SUBSCRIBE_BUFFER {
            h.inbound_tx
                .send(inbound(&format!("fill-{i}"), None, &format!("qf-{i}")))
                .unwrap();
        }
        for reader in readers.iter_mut() {
            for _ in 0..SUBSCRIBE_BUFFER {
                next_within(reader, 2_000).await.expect("a filler");
            }
        }
    }

    /// A subscriber whose queue is full no longer holds the dispatcher: a
    /// request's reply that arrives behind a message the stalled subscriber
    /// cannot take is delivered at once, not after `SUBSCRIBER_SEND_TIMEOUT`.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_subscriber_does_not_hold_up_a_request_reply() {
        let h = mock();
        let svc = Arc::new(MessagingService::new(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
        ));
        let _stalled = svc.subscribe();
        fill_queue_of_a_stalled_subscriber(&h, &mut []).await;
        tokio::time::sleep(Duration::from_millis(10)).await;

        // Waits in the stalled subscriber's task.
        h.inbound_tx
            .send(inbound("blocked", None, "q-blocked"))
            .unwrap();
        let svc2 = svc.clone();
        let start = tokio::time::Instant::now();
        let req = tokio::spawn(async move {
            svc2.request(
                "did:example:alice",
                b"req".to_vec(),
                "thread-1",
                SUBSCRIBER_SEND_TIMEOUT * 3,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        h.inbound_tx
            .send(inbound("reply", Some("thread-1"), "q-reply"))
            .unwrap();
        let reply = req.await.unwrap().unwrap();
        assert_eq!(reply.id, "reply");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "the reply was held for {:?} behind a stalled subscriber",
            start.elapsed()
        );
        assert!(
            h.transport
                .acked
                .lock()
                .unwrap()
                .iter()
                .any(|a| a == "q-reply")
        );

        // The blocked message is still left for redelivery once the wait
        // runs out — backpressure, not loss.
        tokio::time::sleep(SUBSCRIBER_SEND_TIMEOUT * 2).await;
        assert!(
            !h.transport
                .acked
                .lock()
                .unwrap()
                .iter()
                .any(|a| a == "q-blocked")
        );
    }

    /// Nor does a stalled subscriber delay the others.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_subscriber_does_not_delay_the_others() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut reader = svc.subscribe();
        let _stalled = svc.subscribe();
        fill_queue_of_a_stalled_subscriber(&h, &mut [&mut reader]).await;

        let start = tokio::time::Instant::now();
        h.inbound_tx.send(inbound("next", None, "q-next")).unwrap();
        h.inbound_tx
            .send(inbound("after", None, "q-after"))
            .unwrap();
        assert_eq!(
            next_within(&mut reader, 5_000).await.unwrap().message.id,
            "next"
        );
        assert_eq!(
            next_within(&mut reader, 5_000).await.unwrap().message.id,
            "after"
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    /// A message one subscriber took and another missed is left unacked; the
    /// mediator's copy goes only to the one that missed it, and is then
    /// acked.
    #[tokio::test(start_paused = true)]
    async fn a_partial_handoff_is_re_offered_only_to_the_subscriber_that_missed_it() {
        let h = mock();
        let inbox = Arc::new(InMemoryInboxStore::new());
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()))
            .with_inbox(inbox.clone());
        let mut reader = svc.subscribe();
        let mut slow = svc.subscribe();
        fill_queue_of_a_stalled_subscriber(&h, &mut [&mut reader]).await;

        h.inbound_tx
            .send(inbound("x", None, "q-x1").with_delivery_id("idem-x"))
            .unwrap();
        assert_eq!(
            next_within(&mut reader, 2_000).await.unwrap().message.id,
            "x"
        );
        // The slow subscriber's wait runs out.
        tokio::time::sleep(SUBSCRIBER_SEND_TIMEOUT * 2).await;
        assert!(
            !h.transport
                .acked
                .lock()
                .unwrap()
                .iter()
                .any(|a| a == "q-x1"),
            "a message a live subscriber missed is not acked"
        );
        let key = InboxKey::of(&inbound("x", None, "q-x1").with_delivery_id("idem-x")).unwrap();
        let record = inbox.get(&key).await.unwrap().unwrap();
        assert_eq!(record.state, InboxState::Pending);
        assert_eq!(record.handed_to.len(), 1, "the subscriber that took it");

        // The slow subscriber catches up; the mediator offers the message
        // again.
        for _ in 0..SUBSCRIBE_BUFFER {
            next_within(&mut slow, 2_000).await.expect("a filler");
        }
        h.inbound_tx
            .send(inbound("x", None, "q-x2").with_delivery_id("idem-x"))
            .unwrap();
        assert_eq!(next_within(&mut slow, 2_000).await.unwrap().message.id, "x");
        assert!(
            next_within(&mut reader, 500).await.is_none(),
            "the subscriber that already took it does not get it twice"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            h.transport
                .acked
                .lock()
                .unwrap()
                .iter()
                .any(|a| a == "q-x2")
        );
        assert_eq!(
            inbox.get(&key).await.unwrap().unwrap().state,
            InboxState::Consumed,
            "every subscriber has taken it"
        );
    }

    /// `redeliver_pending` offers a partially handed-off record only to the
    /// subscribers that missed it.
    #[tokio::test(start_paused = true)]
    async fn redeliver_pending_skips_the_subscribers_that_took_it() {
        let h = mock();
        let inbox = Arc::new(InMemoryInboxStore::new());
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()))
            .with_inbox(inbox.clone());
        let mut reader = svc.subscribe();
        let mut slow = svc.subscribe();
        fill_queue_of_a_stalled_subscriber(&h, &mut [&mut reader]).await;
        h.inbound_tx
            .send(inbound("y", None, "q-y").with_delivery_id("idem-y"))
            .unwrap();
        assert_eq!(
            next_within(&mut reader, 2_000).await.unwrap().message.id,
            "y"
        );
        tokio::time::sleep(SUBSCRIBER_SEND_TIMEOUT * 2).await;
        for _ in 0..SUBSCRIBE_BUFFER {
            next_within(&mut slow, 2_000).await.expect("a filler");
        }

        assert_eq!(svc.redeliver_pending().await.unwrap(), 1);
        assert_eq!(next_within(&mut slow, 2_000).await.unwrap().message.id, "y");
        assert!(next_within(&mut reader, 500).await.is_none());
    }

    /// With a classifier, an unknown sender is admitted under the stricter
    /// quota and the shared sub-cap; a known one is not affected.
    #[tokio::test]
    async fn a_classifier_holds_unknown_senders_to_their_sub_cap() {
        let h = mock();
        let admission = crate::inbox::InboxAdmission {
            unknown_max_pending: 1,
            ..crate::inbox::InboxAdmission::default()
        };
        let inbox = Arc::new(InMemoryInboxStore::new().with_admission(admission));
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()))
            .with_inbox(inbox.clone())
            .with_sender_classifier(Arc::new(crate::inbox::AllowList::new([ALICE])));
        // A subscriber that never reads keeps records pending.
        let _sub = svc.subscribe();

        let from = |sender: &str, id: &str, ack: &str| {
            let mut m = inbound(id, None, ack).with_delivery_id(id);
            m.message.sender = Some(sender.to_string());
            m
        };
        h.inbound_tx.send(from("did:key:z1", "u1", "q-u1")).unwrap();
        h.inbound_tx.send(from("did:key:z2", "u2", "q-u2")).unwrap();
        h.inbound_tx.send(from(ALICE, "k1", "q-k1")).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let acked = h.transport.acked.lock().unwrap().clone();
        assert!(acked.contains(&"q-u1".to_string()));
        assert!(
            !acked.contains(&"q-u2".to_string()),
            "the second unknown sender is over the sub-cap and left at the mediator"
        );
        assert!(
            acked.contains(&"q-k1".to_string()),
            "a known sender gets in"
        );
        let key = InboxKey::of(&from("did:key:z1", "u1", "q-u1")).unwrap();
        assert_eq!(
            inbox.get(&key).await.unwrap().unwrap().sender_class,
            SenderClass::Unknown
        );
    }

    /// A dropped `subscribe()` stream is not a consumer.
    #[tokio::test]
    async fn a_dropped_subscriber_is_not_a_consumer() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        drop(svc.subscribe());

        h.inbound_tx
            .send(inbound("orphan", None, "q-orphan"))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(h.transport.acked.lock().unwrap().is_empty());
        assert_eq!(svc.ack_stats().no_consumer, 1);
    }

    /// Every live subscriber sees every unsolicited message.
    #[tokio::test]
    async fn each_subscriber_gets_every_message() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut a = svc.subscribe();
        let mut b = svc.subscribe();
        h.inbound_tx.send(inbound("both", None, "q-both")).unwrap();
        for sub in [&mut a, &mut b] {
            let got = tokio::time::timeout(Duration::from_secs(2), sub.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got.message.id, "both");
        }
    }

    /// #1021: a `Guaranteed` send with no key returns the generated key, and
    /// that key reads the delivery state.
    #[tokio::test]
    async fn a_generated_idempotency_key_is_returned() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let sent = svc
            .send(
                "did:example:bob",
                b"m".to_vec(),
                Delivery::Guaranteed {
                    idempotency_key: None,
                    ordering_key: None,
                    deliver_by: Duration::from_secs(60),
                },
            )
            .await
            .unwrap();
        let key = sent
            .idempotency_key()
            .expect("a Guaranteed send names its key");
        assert_eq!(
            svc.delivery_state(key).await.unwrap(),
            Some(OutboxState::Queued)
        );
    }

    /// #1021: re-sending under a settled key reports the outcome and changes
    /// nothing; `retry` is the explicit way to send it again.
    #[tokio::test]
    async fn a_send_under_a_settled_key_reports_it_and_retry_requeues() {
        let h = mock();
        let outbox = Arc::new(InMemoryOutboxStore::new());
        let svc = MessagingService::new(h.transport.clone(), outbox.clone());
        let guaranteed = || Delivery::Guaranteed {
            idempotency_key: Some("k".to_string()),
            ordering_key: None,
            deliver_by: Duration::from_secs(60),
        };
        svc.send("did:example:bob", b"m".to_vec(), guaranteed())
            .await
            .unwrap();
        // Delivered: a re-send reports it and enqueues nothing.
        assert!(svc.confirm("k").await.unwrap());
        assert_eq!(
            svc.send("did:example:bob", b"m".to_vec(), guaranteed())
                .await
                .unwrap(),
            Sent::Delivered {
                idempotency_key: "k".to_string()
            }
        );
        assert_eq!(
            svc.delivery_state("k").await.unwrap(),
            Some(OutboxState::Delivered)
        );
        // `retry` refuses a Delivered entry...
        assert!(!svc.retry("k", Duration::from_secs(60)).await.unwrap());

        // ...and re-queues a Failed one, cleanly.
        let mut e = outbox.get("k").await.unwrap().unwrap();
        e.state = OutboxState::Failed;
        e.attempts = 4;
        outbox.put(e).await.unwrap();
        assert_eq!(
            svc.send("did:example:bob", b"m".to_vec(), guaranteed())
                .await
                .unwrap(),
            Sent::Failed {
                idempotency_key: "k".to_string()
            }
        );
        assert!(svc.retry("k", Duration::from_secs(60)).await.unwrap());
        let e = outbox.get("k").await.unwrap().unwrap();
        assert_eq!(e.state, OutboxState::Queued);
        assert_eq!(e.attempts, 0);
        assert_eq!(e.settled_at_ms, None);
    }

    // ── Inbox: durable handoff and receiver-side dedup (#1140) ──────────────

    async fn next_within(sub: &mut BoxStream<'static, Inbound>, ms: u64) -> Option<Inbound> {
        tokio::time::timeout(Duration::from_millis(ms), sub.next())
            .await
            .ok()
            .flatten()
    }

    /// A sender's re-send under the same idempotency key is acked and
    /// receipted again — the sender evidently missed the first receipt — but
    /// the application sees the message once.
    #[tokio::test]
    async fn a_resent_message_is_acked_and_receipted_but_not_redelivered() {
        let h = mock();
        let packer = MockPacker::new();
        let svc = receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        );
        let mut sub = svc.subscribe();

        h.inbound_tx
            .send(inbound("m-1", None, "q-1").with_delivery_id("idem-1"))
            .unwrap();
        let first = next_within(&mut sub, 2000).await.expect("first copy");
        assert_eq!(first.message.id, "m-1");
        tokio::time::sleep(Duration::from_millis(20)).await;

        // The re-send: a new transmission (new message id, new ack handle),
        // same idempotency key.
        h.inbound_tx
            .send(inbound("m-1-retry", None, "q-2").with_delivery_id("idem-1"))
            .unwrap();
        assert!(
            next_within(&mut sub, 200).await.is_none(),
            "a re-send of a message already taken must not reach the application again"
        );
        assert_eq!(
            h.transport.acked.lock().unwrap().as_slice(),
            &["q-1", "q-2"],
            "both copies are acked, so the mediator does not keep offering the re-send"
        );
        assert_eq!(
            packer.requests.lock().unwrap().len(),
            2,
            "the re-send is receipted again"
        );

        // The same key from another sender is a different message.
        let mut other = inbound("m-2", None, "q-3").with_delivery_id("idem-1");
        other.message.sender = Some("did:example:carol".into());
        h.inbound_tx.send(other).unwrap();
        assert_eq!(
            next_within(&mut sub, 2000)
                .await
                .expect("another sender's message")
                .message
                .id,
            "m-2"
        );
    }

    /// A copy that arrives while the first is still in a subscriber's queue is
    /// not queued a second time.
    #[tokio::test]
    async fn a_copy_of_a_message_still_queued_is_not_queued_again() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut sub = svc.subscribe();

        // Without a delivery id the message id is the dedup key.
        h.inbound_tx.send(inbound("same", None, "q-1")).unwrap();
        h.inbound_tx.send(inbound("same", None, "q-2")).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(next_within(&mut sub, 2000).await.is_some());
        assert!(next_within(&mut sub, 200).await.is_none(), "queued once");
        assert_eq!(h.transport.acked.lock().unwrap().len(), 2);
    }

    /// An inbox that refuses every record.
    struct FailingInbox;

    #[async_trait::async_trait]
    impl InboxStore for FailingInbox {
        async fn record(&self, _record: InboxRecord) -> Result<Recorded, InboxError> {
            Err(InboxError::Backend("disk full".into()))
        }
        async fn get(&self, _key: &InboxKey) -> Result<Option<InboxRecord>, InboxError> {
            Ok(None)
        }
        async fn mark_acked(&self, _key: &InboxKey) -> Result<bool, InboxError> {
            Ok(false)
        }
        async fn mark_consumed(&self, _key: &InboxKey, _now: u64) -> Result<bool, InboxError> {
            Ok(false)
        }
        async fn pending(&self) -> Result<Vec<InboxRecord>, InboxError> {
            Ok(Vec::new())
        }
        async fn reap(
            &self,
            _now_ms: u64,
            _retention: &InboxRetention,
        ) -> Result<crate::inbox::InboxReapReport, InboxError> {
            Ok(Default::default())
        }
    }

    /// A message the inbox could not record is neither acked, receipted, nor
    /// handed to the application: the mediator keeps it and offers it again.
    #[tokio::test]
    async fn a_message_the_inbox_cannot_record_is_not_acked_or_receipted() {
        let h = mock();
        let packer = MockPacker::new();
        let svc = receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        )
        .with_inbox(Arc::new(FailingInbox));
        let mut sub = svc.subscribe();

        h.inbound_tx
            .send(inbound("m-1", None, "q-1").with_delivery_id("idem-1"))
            .unwrap();
        assert!(next_within(&mut sub, 200).await.is_none());
        assert!(h.transport.acked.lock().unwrap().is_empty());
        assert!(packer.requests.lock().unwrap().is_empty());
    }

    /// A packer that checks, as it is asked for a receipt, that the message
    /// it confirms is already in the inbox.
    struct InboxCheckingPacker {
        inbox: Arc<InMemoryInboxStore>,
        recorded_first: Mutex<Vec<bool>>,
    }

    #[async_trait::async_trait]
    impl ReceiptPacker for InboxCheckingPacker {
        async fn pack_receipt(
            &self,
            request: &ReceiptRequest,
        ) -> Result<PackedReceipt, MessagingError> {
            let key = InboxKey::new(
                request.to.clone(),
                request.confirms.clone(),
                crate::inbox::payload_digest(b"{}"),
            );
            let recorded = self.inbox.get(&key).await.unwrap().is_some();
            self.recorded_first.lock().unwrap().push(recorded);
            Ok(PackedReceipt::Sent)
        }
    }

    /// Receipt ⇒ recorded: by the time a receipt is built, the message it
    /// confirms is in the inbox.
    #[tokio::test]
    async fn a_receipt_is_sent_only_after_the_inbox_records_the_message() {
        let h = mock();
        let inbox = Arc::new(InMemoryInboxStore::new());
        let packer = Arc::new(InboxCheckingPacker {
            inbox: inbox.clone(),
            recorded_first: Mutex::new(Vec::new()),
        });
        let svc = receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        )
        .with_inbox(inbox.clone());
        let mut sub = svc.subscribe();

        h.inbound_tx
            .send(inbound("m-1", None, "q-1").with_delivery_id("idem-1"))
            .unwrap();
        assert!(next_within(&mut sub, 2000).await.is_some());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(packer.recorded_first.lock().unwrap().as_slice(), &[true]);
        assert_eq!(
            inbox
                .get(&InboxKey::new(
                    ALICE,
                    "idem-1",
                    crate::inbox::payload_digest(b"{}"),
                ))
                .await
                .unwrap()
                .map(|r| r.state),
            Some(InboxState::Consumed),
            "taken from the stream, so consumed"
        );
    }

    /// A restart over a persisted inbox (the same store, reused): a message
    /// the previous process handed to the application is deduplicated, and one
    /// it acked but left in a subscriber's queue is handed over again.
    #[tokio::test]
    async fn a_restart_over_a_persisted_inbox_dedups_and_redelivers_pending() {
        let inbox = Arc::new(InMemoryInboxStore::new());

        // Process 1: takes "seen", and acks "buffered" without the subscriber
        // ever reading it.
        {
            let h = mock();
            let svc =
                MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()))
                    .with_inbox(inbox.clone());
            let mut sub = svc.subscribe();
            h.inbound_tx
                .send(inbound("m-seen", None, "q-1").with_delivery_id("seen"))
                .unwrap();
            assert!(next_within(&mut sub, 2000).await.is_some());
            h.inbound_tx
                .send(inbound("m-buffered", None, "q-2").with_delivery_id("buffered"))
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(
                h.transport.acked.lock().unwrap().as_slice(),
                &["q-1", "q-2"]
            );
            // The process stops with "buffered" still queued.
            drop(sub);
            drop(svc);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Process 2, over the same inbox.
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()))
            .with_inbox(inbox.clone());
        let mut sub = svc.subscribe();

        assert_eq!(svc.redeliver_pending().await.unwrap(), 1);
        let replayed = next_within(&mut sub, 2000)
            .await
            .expect("the buffered message");
        assert_eq!(replayed.message.id, "m-buffered");
        assert_eq!(replayed.delivery_id.as_deref(), Some("buffered"));
        tokio::time::sleep(Duration::from_millis(20)).await;

        // The mediator offers both again (say the acks were lost): neither
        // reaches the application, and both are acked.
        h.inbound_tx
            .send(inbound("m-seen", None, "q-3").with_delivery_id("seen"))
            .unwrap();
        h.inbound_tx
            .send(inbound("m-buffered", None, "q-4").with_delivery_id("buffered"))
            .unwrap();
        assert!(next_within(&mut sub, 200).await.is_none());
        assert_eq!(
            h.transport.acked.lock().unwrap().as_slice(),
            &["q-3", "q-4"]
        );
        assert!(inbox.pending().await.unwrap().is_empty());
    }

    /// An inbox whose `record` takes a while, so two copies interleave.
    struct SlowInbox(InMemoryInboxStore);

    #[async_trait::async_trait]
    impl InboxStore for SlowInbox {
        async fn record(&self, record: InboxRecord) -> Result<Recorded, InboxError> {
            tokio::time::sleep(Duration::from_millis(50)).await;
            self.0.record(record).await
        }
        async fn get(&self, key: &InboxKey) -> Result<Option<InboxRecord>, InboxError> {
            self.0.get(key).await
        }
        async fn mark_acked(&self, key: &InboxKey) -> Result<bool, InboxError> {
            self.0.mark_acked(key).await
        }
        async fn mark_consumed(&self, key: &InboxKey, now: u64) -> Result<bool, InboxError> {
            self.0.mark_consumed(key, now).await
        }
        async fn pending(&self) -> Result<Vec<InboxRecord>, InboxError> {
            self.0.pending().await
        }
        async fn reap(
            &self,
            now_ms: u64,
            retention: &InboxRetention,
        ) -> Result<crate::inbox::InboxReapReport, InboxError> {
            self.0.reap(now_ms, retention).await
        }
    }

    /// A dispatch context for driving `deliver_unsolicited` directly.
    fn test_ctx() -> DispatchCtx {
        DispatchCtx {
            src_id: "default".into(),
            ack: InboundAck("q".into()),
            receipt: None,
            thread_id: None,
        }
    }

    /// Two copies handled at the same moment (the dedup decision racing
    /// itself) reach the application exactly once.
    #[tokio::test]
    async fn two_concurrent_copies_are_delivered_exactly_once() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()))
            .with_inbox(Arc::new(SlowInbox(InMemoryInboxStore::new())));
        let mut sub = svc.subscribe();
        let copy = || inbound("m-1", None, "q").with_delivery_id("idem-1");

        let ctx = test_ctx();
        let (a, b) = tokio::join!(
            deliver_unsolicited(&svc.inner, copy(), &ctx),
            deliver_unsolicited(&svc.inner, copy(), &ctx),
        );
        assert!(next_within(&mut sub, 2000).await.is_some(), "one delivery");
        assert!(next_within(&mut sub, 200).await.is_none(), "and only one");
        // One copy was held; the other was left for the mediator to offer
        // again (it was still being recorded), never acked unrecorded.
        let held = [&a, &b]
            .iter()
            .filter(|h| matches!(h, Handoff::Ack(_)))
            .count();
        assert_eq!(held, 1);

        // Offered again once the first is recorded and taken: acked, not
        // delivered.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(matches!(
            deliver_unsolicited(&svc.inner, copy(), &test_ctx()).await,
            Handoff::Ack(Some(_))
        ));
        assert!(next_within(&mut sub, 200).await.is_none());
    }

    /// A sender that reuses an id for different content gets both messages
    /// delivered, each recorded on its own; an identical re-send is still a
    /// copy.
    #[tokio::test]
    async fn an_id_reused_for_different_content_is_delivered_as_its_own_message() {
        let h = mock();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()));
        let mut sub = svc.subscribe();

        let mut first = inbound("m-1", None, "q-1").with_delivery_id("idem-1");
        first.message.payload = b"one".to_vec();
        let mut second = inbound("m-2", None, "q-2").with_delivery_id("idem-1");
        second.message.payload = b"two".to_vec();
        h.inbound_tx.send(first.clone()).unwrap();
        h.inbound_tx.send(second).unwrap();

        let a = next_within(&mut sub, 2000).await.expect("first");
        let b = next_within(&mut sub, 2000)
            .await
            .expect("second, distinct content");
        assert_eq!(a.message.payload, b"one");
        assert_eq!(b.message.payload, b"two");
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut again = first;
        again.ack = InboundAck("q-3".into());
        h.inbound_tx.send(again).unwrap();
        assert!(
            next_within(&mut sub, 200).await.is_none(),
            "same content is a copy"
        );
        assert_eq!(h.transport.acked.lock().unwrap().len(), 3);
    }

    /// A sender over its inbox quota is left unacked and unreceipted
    /// (backpressure), and does not starve another sender.
    #[tokio::test]
    async fn a_sender_over_its_quota_is_left_unacked_and_others_still_get_through() {
        let h = mock();
        let packer = MockPacker::new();
        let limits = crate::inbox::InboxLimits {
            max_pending_per_sender: 1,
            ..Default::default()
        };
        let svc = receipting(
            h.transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            packer.clone(),
        )
        .with_inbox(Arc::new(InMemoryInboxStore::with_limits(limits)));
        // Never read, so Alice's first message stays pending.
        let _sub = svc.subscribe();

        h.inbound_tx
            .send(inbound("m-1", None, "q-1").with_delivery_id("a1"))
            .unwrap();
        h.inbound_tx
            .send(inbound("m-2", None, "q-2").with_delivery_id("a2"))
            .unwrap();
        let mut carol = inbound("m-3", None, "q-3").with_delivery_id("c1");
        carol.message.sender = Some("did:example:carol".into());
        h.inbound_tx.send(carol).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert_eq!(
            h.transport.acked.lock().unwrap().as_slice(),
            &["q-1", "q-3"],
            "the refused message is left at the mediator"
        );
        let confirmed: Vec<String> = packer
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.confirms.clone())
            .collect();
        assert_eq!(confirmed, ["a1", "c1"], "and is not receipted");
    }

    /// A subscriber that goes away does not pin the record: once the one that
    /// stayed takes the message, it is consumed.
    #[tokio::test]
    async fn a_dropped_subscriber_does_not_keep_a_record_pending() {
        let h = mock();
        let inbox = Arc::new(InMemoryInboxStore::new());
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()))
            .with_inbox(inbox.clone());
        let mut stays = svc.subscribe();
        let leaves = svc.subscribe();

        h.inbound_tx
            .send(inbound("m-1", None, "q-1").with_delivery_id("idem-1"))
            .unwrap();
        assert!(next_within(&mut stays, 2000).await.is_some());
        tokio::time::sleep(Duration::from_millis(20)).await;
        let key = InboxKey::new(ALICE, "idem-1", crate::inbox::payload_digest(b"{}"));
        assert_eq!(
            inbox.get(&key).await.unwrap().unwrap().state,
            InboxState::Pending,
            "still waiting on the second subscriber"
        );

        drop(leaves);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let record = inbox.get(&key).await.unwrap().unwrap();
        assert_eq!(record.state, InboxState::Consumed);
        assert!(record.acked);
        assert!(
            record.payload.is_empty(),
            "a consumed record holds no payload"
        );
    }

    /// `redeliver_pending` hands a record over a bounded number of times in a
    /// process when no subscriber ever takes it.
    #[tokio::test]
    async fn redeliver_pending_does_not_loop_on_a_record_nobody_takes() {
        let h = mock();
        let inbox = Arc::new(InMemoryInboxStore::new());
        let item = inbound("m-1", None, "q-1").with_delivery_id("idem-1");
        let key = InboxKey::of(&item).unwrap();
        inbox
            .record(InboxRecord::from_inbound(key, &item, 1))
            .await
            .unwrap();
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()))
            .with_inbox(inbox.clone());

        for round in 1..=MAX_REDELIVERIES {
            let sub = svc.subscribe();
            assert_eq!(svc.redeliver_pending().await.unwrap(), 1, "round {round}");
            // The subscriber goes away without reading it.
            drop(sub);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _sub = svc.subscribe();
        assert_eq!(
            svc.redeliver_pending().await.unwrap(),
            0,
            "no longer re-queued"
        );
        assert_eq!(inbox.pending().await.unwrap().len(), 1, "but kept");
    }

    /// The service applies the inbox retention on its own: no host loop.
    #[tokio::test(start_paused = true)]
    async fn the_service_reaps_the_inbox_on_its_own() {
        let h = mock();
        let inbox = Arc::new(InMemoryInboxStore::new());
        let svc = MessagingService::new(h.transport.clone(), Arc::new(InMemoryOutboxStore::new()))
            .with_inbox(inbox.clone())
            .with_inbox_retention(InboxRetention {
                consumed_ttl: Duration::ZERO,
                ..InboxRetention::default()
            });
        let mut sub = svc.subscribe();
        h.inbound_tx
            .send(inbound("m-1", None, "q-1").with_delivery_id("idem-1"))
            .unwrap();
        assert!(next_within(&mut sub, 2000).await.is_some());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(inbox.len(), 1, "the consumed anchor");

        // Wall-clock milliseconds must pass for a zero TTL to expire.
        std::thread::sleep(Duration::from_millis(5));
        tokio::time::sleep(crate::inbox::INBOX_REAP_INTERVAL * 2).await;
        assert!(inbox.is_empty(), "reaped by the service's own pass");
    }
}
