/*!
 * Message Pickup Protocol 3.0
 *
 * NOTE: All Message ID's are SHA256 hashes of the message
 *
 * Do not pass message ID's to the mediator, it cannot see inside messages that it is handling.
 *
 */
use crate::messages::compat::UnpackMetadata;
use affinidi_messaging_didcomm::message::{Attachment, Message};
use base64::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};
use tracing::{Instrument, Level, debug, span, warn};
use uuid::Uuid;

use crate::{
    ATM,
    errors::ATMError,
    messages::{
        FetchDeletePolicy, GenericDataStruct, MessageList, fetch::FetchOptions, kept::Verdict,
    },
    profiles::ATMProfile,
    transports::{
        SendMessageResponse,
        websockets::{WebSocketResponses, websocket::WebSocketCommands},
    },
};

#[derive(Default)]
pub struct MessagePickup {}

/// An inbound message the drain could not process, surfaced before it is
/// deleted or dropped. Broadcast on the optional unprocessable-message channel
/// (enable it with
/// [`crate::config::ATMConfigBuilder::with_unprocessable_message_channel`],
/// subscribe with [`crate::ATM::get_unprocessable_message_channel`]) so a
/// consumer can observe or quarantine it instead of losing it to a log line.
#[derive(Clone, Debug)]
pub struct UnprocessableMessage {
    /// The delivery attachment id (== the mediator message id), if present.
    pub attachment_id: Option<String>,
    /// The raw attachment payload as received. Empty when the attachment had no
    /// base64 body.
    pub raw: String,
    /// Human-readable reason the message could not be processed.
    pub reason: String,
}

/// Broadcast an [`UnprocessableMessage`] on the configured channel, if any.
/// A full or closed channel must never block or fail the caller.
pub(crate) fn emit_unprocessable(
    atm: &ATM,
    attachment_id: Option<String>,
    raw: String,
    reason: String,
) {
    if let Some(ch) = &atm.inner.config.unprocessable_message_channel {
        let _ = ch.send(UnprocessableMessage {
            attachment_id,
            raw,
            reason,
        });
    }
}

/// Queue the auto-delete of a message the caller has already been handed.
///
/// Never fails the receive. By the time this runs the frame has left the
/// transport's cache and is in the caller's hands; failing here (as the `?` on
/// these sites once did) turned a delivered message into an error carrying no
/// message and no id. The enqueue is bounded by
/// [`DELETE_ENQUEUE_TIMEOUT`](crate::messages::delete::DELETE_ENQUEUE_TIMEOUT);
/// if the deletion queue is still full after that, the message stays at the
/// mediator and is redelivered on the next reconnect or delivery request, which
/// the caller must already tolerate (at-least-once).
pub(crate) async fn auto_delete_message(atm: &ATM, profile: &Arc<ATMProfile>, message_id: &str) {
    if let Err(e) = atm.delete_message_background(profile, message_id).await {
        warn!(
            "Received message ({message_id}) could not be queued for deletion ({e}); \
             returning it anyway. The mediator still holds it and will redeliver it"
        );
    }
}

/// Why a delivery attachment could not be handed to a consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RejectKind {
    /// Can never become processable: malformed base64/utf8, an unsupported
    /// attachment type, or a cryptographically invalid signature.
    Undeliverable,
    /// Refused by the configured unpack policy (`UnexpectedEnvelope`,
    /// `AddressingMismatch`).
    PolicyRejected,
    /// Not readable now, but maybe later (e.g. an unresolvable signer, or one
    /// of our keys that is not loaded). Left at the mediator, within the
    /// bounds of [`crate::messages::kept`].
    Kept,
    /// Not read yet: a DID document it needs is being looked up.
    Waits,
}

/// A rejected delivery attachment: what went wrong, the raw payload as
/// received, and a human-readable reason.
struct Rejected {
    kind: RejectKind,
    raw: String,
    reason: String,
}

/// What the pickup drain made of one delivery attachment.
enum Classified {
    /// An unpacked DIDComm message. The metadata's `sha256_hash` is the
    /// mediator's id for it (the attachment id when present).
    DidComm(Box<Message>, Box<UnpackMetadata>),
    /// A still-packed TSP frame (the decoded stored form, `base64url(qb2)`).
    Tsp(String),
    /// Not deliverable; the caller decides whether to report, ack or retain.
    Rejected(Rejected),
}

/// Classify one delivery attachment: decode it, sniff TSP, and DIDComm-unpack
/// anything else under the configured unpack policy.
///
/// The single classifier behind every pickup drain
/// ([`MessagePickup::_handle_delivery`] and, with the `tsp` feature,
/// `MessagePickup::_handle_delivery_frames`), so they agree on what each
/// attachment is (#1148). It reports and deletes nothing: each drain applies
/// its own disposition to the result.
async fn classify_attachment(
    atm: &ATM,
    profile: &ATMProfile,
    attachment: &Attachment,
) -> Classified {
    let reject = |kind, raw, reason| Classified::Rejected(Rejected { kind, raw, reason });

    let Some(b64) = &attachment.data.base64 else {
        return reject(
            RejectKind::Undeliverable,
            String::new(),
            format!("unsupported attachment type: {:?}", attachment.data),
        );
    };
    let decoded = match BASE64_URL_SAFE_NO_PAD.decode(b64.as_bytes()) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => {
                return reject(
                    RejectKind::Undeliverable,
                    b64.clone(),
                    format!("attachment payload is not valid UTF-8: {e}"),
                );
            }
        },
        Err(e) => {
            return reject(
                RejectKind::Undeliverable,
                b64.clone(),
                format!("attachment is not valid base64: {e}"),
            );
        }
    };

    classify_packed(atm, profile, attachment.id.as_deref(), decoded).await
}

/// [`classify_attachment`] on the frame itself, `id` being the mediator's id
/// for it.
async fn classify_packed(
    atm: &ATM,
    profile: &ATMProfile,
    id: Option<&str>,
    decoded: String,
) -> Classified {
    let reject = |kind, raw, reason| Classified::Rejected(Rejected { kind, raw, reason });

    // Sniffed before the DIDComm unpacker sees it; the same classifier
    // `TspOps::is_tsp` delegates to, available in every build.
    if crate::tsp_wire::looks_like_tsp(&decoded) {
        return Classified::Tsp(decoded);
    }

    // It may have been kept before; now it is settled either way.
    let forget = || {
        if let Some(id) = id {
            atm.inner.kept.forget(&profile.inner.did, id);
        }
    };

    // DIDComm frames pulled via pickup are unpacked under the same configured
    // secure `unpack_policy` as a direct `atm.unpack`, so an envelope the
    // policy rejects (e.g. an unauthenticated wrapping, or a forged `from`) is
    // not surfaced.
    match atm
        .inner
        .unpack_queued(&decoded, Some(&profile.inner.did))
        .await
    {
        // The message keeps the id its sender gave it, so a reply threads to
        // the sender's id (VTI-49). The mediator's id, the one to ack or delete
        // with, is `u.sha256_hash`: sha256 of these bytes, which is how the
        // mediator ids a stored message, so it equals the attachment id. Should
        // a mediator name it differently, its id is the one an ack must carry.
        Ok((m, mut u)) => {
            forget();
            if let Some(attachment_id) = id
                && attachment_id != u.sha256_hash
            {
                debug!(
                    "delivery attachment id ({attachment_id}) differs from the message hash \
                     ({}); acking by the attachment id",
                    u.sha256_hash
                );
                u.sha256_hash = attachment_id.to_string();
            }
            Classified::DidComm(Box::new(m), Box::new(u))
        }
        // A cryptographically invalid signature is deterministic garbage — it
        // will never verify on any redelivery.
        Err(e @ ATMError::VerificationFailed(_)) => {
            forget();
            reject(RejectKind::Undeliverable, decoded, e.to_string())
        }
        Err(e @ (ATMError::UnexpectedEnvelope(_) | ATMError::AddressingMismatch(_))) => {
            forget();
            reject(RejectKind::PolicyRejected, decoded, e.to_string())
        }
        // What it needs is being looked up.
        Err(e) if matches!(e, ATMError::NotYet(_)) => {
            let hash = sha256::digest(decoded.as_str());
            let id = id.unwrap_or(&hash);
            let kept = &atm.inner.kept;
            kept.unreadable(&atm.inner.config, &profile.inner.did, id, None, &e);
            reject(RejectKind::Waits, decoded, e.to_string())
        }
        // As on the live stream: kept for a while when it may still become
        // readable, given up otherwise.
        Err(e) => {
            let hash = sha256::digest(decoded.as_str());
            let id = id.unwrap_or(&hash);
            let kept = &atm.inner.kept;
            let did = &profile.inner.did;
            match kept.unreadable(&atm.inner.config, did, id, None, &e) {
                Verdict::Keep { .. } => reject(RejectKind::Kept, decoded, e.to_string()),
                Verdict::Drop => {
                    kept.dropped(did, id);
                    reject(RejectKind::Undeliverable, decoded, e.to_string())
                }
            }
        }
    }
}

/// Best-effort delete of an unprocessable message by its id (== the delivery
/// attachment id, the mediator's sha256-of-body message id), so it is not
/// redelivered every pickup.
async fn delete_if_present(atm: &ATM, profile: &Arc<ATMProfile>, id: &Option<String>) {
    if let Some(id) = id
        && let Err(e) = atm.delete_message_background(profile, id).await
    {
        warn!("Couldn't delete unprocessable message id({id}): {e:?}");
    }
}

/// How many messages a delivery request asks for when the caller does not say,
/// and the most a mediator returns for one.
const DEFAULT_DELIVERY: usize = 10;
const MAX_DELIVERY: usize = 100;

/// How long one drain waits for the DID documents of senders, all told. What
/// is not read by then is left for the next.
/// Longer than one look-up may take, as that may have to wait for a place.
const DOCUMENTS_WAIT: Duration = Duration::from_secs(25);

/// Bounds on one drain's requests while all it finds are messages to keep.
const MAX_DELIVERY_ROUNDS: usize = 10;
const MAX_REST_PAGES: usize = 20;

/// What the mediator offers of one profile's queue.
trait Queue: Sync {
    /// Up to `limit` messages from its head, `None` when their delivery is not
    /// waited for.
    fn head(
        &self,
        limit: usize,
    ) -> impl Future<Output = Result<Option<Vec<Attachment>>, ATMError>> + Send;

    /// Up to [`MAX_DELIVERY`] messages behind the stream id `after`, or from
    /// the head.
    fn after(
        &self,
        after: Option<String>,
    ) -> impl Future<Output = Result<MessageList, ATMError>> + Send;
}

/// The queue at the profile's mediator.
struct MediatorQueue<'a> {
    atm: &'a ATM,
    profile: &'a Arc<ATMProfile>,
    wait_for_response: bool,
}

impl Queue for MediatorQueue<'_> {
    async fn head(&self, limit: usize) -> Result<Option<Vec<Attachment>>, ATMError> {
        let delivery = MessagePickup::default()
            ._request_delivery(self.atm, self.profile, Some(limit), self.wait_for_response)
            .await?;
        Ok(delivery.map(|message| message.attachments.unwrap_or_default()))
    }

    async fn after(&self, after: Option<String>) -> Result<MessageList, ATMError> {
        let options = FetchOptions {
            limit: MAX_DELIVERY,
            start_id: after,
            delete_policy: FetchDeletePolicy::DoNotDelete,
        };
        Ok(self
            .atm
            .fetch_messages(self.profile, &options)
            .await?
            .success)
    }
}

/// Which of the drains is reading. They differ only in what they do with a
/// message no handler can take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// [`MessagePickup::send_delivery_request`]: DIDComm only, and it deletes
    /// what it cannot take itself.
    Messages,
    /// `send_delivery_request_frames`: the caller acks what it cannot take.
    #[cfg(feature = "tsp")]
    Frames,
    /// `send_delivery_request_classified`: the same, but told apart from what
    /// may be readable later.
    #[cfg(feature = "tsp")]
    Classified,
}

/// What became of one queued message, with the mediator's id for it, which only
/// the drains of the `tsp` feature return.
#[cfg_attr(not(feature = "tsp"), allow(dead_code))]
enum Settled {
    /// For the caller to handle.
    Frame(InboundFrame, Option<String>),
    /// The same, but the caller had it before and could not read it: on top of
    /// the number asked for, so that such messages do not take the place of
    /// others.
    #[cfg(feature = "tsp")]
    Again(InboundFrame, Option<String>),
    /// Of no use to anybody, and reported on the unprocessable channel.
    Rejected(Option<String>),
    /// Left at the mediator.
    Left(Option<String>),
}

impl Settled {
    /// Whether it counts against the number of messages asked for.
    fn is_taken(&self) -> bool {
        matches!(self, Self::Frame(..) | Self::Rejected(_))
    }

    fn id(&self) -> Option<&str> {
        match self {
            #[cfg(feature = "tsp")]
            Self::Again(_, id) => id.as_deref(),
            Self::Frame(_, id) | Self::Rejected(id) | Self::Left(id) => id.as_deref(),
        }
    }
}

impl Reader {
    /// Decide what becomes of one queued message.
    ///
    /// An attachment is handled by *recoverability*:
    /// - **Non-recoverable** — malformed base64/utf8, an unsupported attachment
    ///   type, an undecryptable message, a cryptographically invalid signature,
    ///   or a TSP frame on the DIDComm-only drain — can never become
    ///   processable here, so it is rejected: **always deleted from the
    ///   mediator** (best-effort, by its message id) by this drain or by its
    ///   caller, to stop it being redelivered every pickup (which would stall
    ///   the queue and, under backpressure, the mediator connection).
    /// - **Policy-rejected** — a disallowed wrapping (`UnexpectedEnvelope`) or an
    ///   addressing mismatch (`AddressingMismatch`) — is **rejected by default**,
    ///   because the mediator's per-recipient queue is bounded (a fixed message
    ///   limit) and a retained reject is redelivered every pickup, so it would
    ///   accumulate and fill the queue, blocking new inbound messages. Opt in to
    ///   *retain* these (e.g. for a bounded window during an `unpack_policy`
    ///   upgrade) via
    ///   [`ATMConfigBuilder::with_purge_policy_rejected_messages(false)`](crate::config::ATMConfigBuilder::with_purge_policy_rejected_messages).
    /// - **Not readable yet** — an unresolvable signer DID, a key of ours that
    ///   is not loaded — is left queued, within the bounds of
    ///   [`crate::messages::kept`].
    ///
    /// Every rejected attachment is reported on the optional
    /// unprocessable-message channel *before* any deletion, so a consumer can
    /// observe or quarantine it.
    async fn settle(
        self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        id: Option<String>,
        classified: Classified,
    ) -> Settled {
        let rejected = match classified {
            Classified::DidComm(m, u) => {
                return Settled::Frame(InboundFrame::DidComm(m, u), id);
            }
            // Name a TSP frame instead of letting it reach the DIDComm
            // unpacker. On the DIDComm-only pickup path a TSP frame cannot be
            // delivered either way — but "this is TSP and this stream doesn't
            // carry TSP" is a diagnosis, where the unpack failure is `Cannot
            // parse message as JSON ... invalid number at line 1 column 2`
            // (CESR qb64 opens with `-`), which names nothing an operator can
            // act on. Purged like any other undeliverable attachment so the
            // mediator stops redelivering it every pickup cycle.
            Classified::Tsp(frame) if self == Reader::Messages => {
                warn!(
                    "Undeliverable attachment: a TSP frame arrived on a DIDComm-only \
                     pickup stream; purging. id({id:?}). The frame is not corrupt — either \
                     this build lacks the `tsp` feature, or this consumer is using the \
                     DIDComm-only pickup path (use `live_stream_next_frame` to \
                     multiplex TSP + DIDComm)."
                );
                Rejected {
                    kind: RejectKind::Undeliverable,
                    raw: frame,
                    reason: "TSP frame received on a DIDComm-only pickup stream".to_string(),
                }
            }
            // One the caller could not read is offered again when it is due,
            // not in each drain.
            #[cfg(feature = "tsp")]
            Classified::Tsp(frame) => {
                let frame = InboundFrame::Tsp(Box::new(frame));
                let kept = &atm.inner.kept;
                let did = &profile.inner.did;
                return match &id {
                    Some(waiting) if kept.is_kept(did, waiting) => {
                        if kept.is_due(did, waiting) {
                            kept.hand_over(did, waiting);
                            Settled::Again(frame, id)
                        } else {
                            Settled::Left(id)
                        }
                    }
                    _ => Settled::Frame(frame, id),
                };
            }
            #[cfg(not(feature = "tsp"))]
            Classified::Tsp(frame) => {
                return Settled::Frame(InboundFrame::Tsp(Box::new(frame)), id);
            }
            Classified::Rejected(rejected) => rejected,
        };

        // `send_delivery_request_frames` has no way to say "leave it", so what
        // policy rejects is always the caller's to ack.
        #[cfg(feature = "tsp")]
        let caller_acks = self == Reader::Frames;
        #[cfg(not(feature = "tsp"))]
        let caller_acks = false;
        let left = match rejected.kind {
            RejectKind::Kept | RejectKind::Waits => return Settled::Left(id),
            RejectKind::Undeliverable => false,
            RejectKind::PolicyRejected => {
                !caller_acks && !atm.inner.config.purge_policy_rejected_messages()
            }
        };
        warn!(
            "{} ({}); {}. id({id:?})",
            if rejected.kind == RejectKind::PolicyRejected {
                "Policy-rejected message"
            } else {
                "Undeliverable attachment"
            },
            rejected.reason,
            if left { "retained" } else { "rejected" },
        );
        emit_unprocessable(atm, id.clone(), rejected.raw, rejected.reason);
        if left {
            return Settled::Left(id);
        }
        if self == Reader::Messages {
            delete_if_present(atm, profile, &id).await;
        }
        Settled::Rejected(id)
    }
}

/// Settle the messages `waiting` for DID documents, each a place in `settled`
/// and the message, once those are there. The ones that still wait at
/// `wait_until`, or when no look-up is under way, stay left. Returns how many the caller can take.
async fn settle_waiting(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    reader: Reader,
    mut waiting: Vec<(usize, String)>,
    wait_until: Instant,
    settled: &mut [Settled],
) -> usize {
    let documents = &atm.inner.kept.documents;
    let mut changed = documents.subscribe();
    let mut taken = 0;
    loop {
        let mut still = Vec::new();
        for (place, raw) in waiting {
            let id = settled[place].id().map(str::to_string);
            let hash = || sha256::digest(raw.as_str());
            if !documents.due(&id.clone().unwrap_or_else(hash)) {
                still.push((place, raw));
                continue;
            }
            match classify_packed(atm, profile, id.as_deref(), raw).await {
                Classified::Rejected(Rejected {
                    kind: RejectKind::Waits,
                    raw,
                    ..
                }) => still.push((place, raw)),
                classified => {
                    let one = reader.settle(atm, profile, id, classified).await;
                    taken += usize::from(one.is_taken());
                    settled[place] = one;
                }
            }
        }
        waiting = still;
        let is_coming = |(place, raw): &(usize, String)| match settled[*place].id() {
            Some(id) => documents.is_coming(id),
            None => documents.is_coming(&sha256::digest(raw.as_str())),
        };
        if !waiting.iter().any(is_coming) {
            return taken;
        }
        let more = tokio::time::timeout_at(wait_until, changed.changed()).await;
        if !matches!(more, Ok(Ok(()))) {
            return taken;
        }
    }
}

/// Whether the message `id` is among `settled`.
fn is_settled(settled: &[Settled], id: Option<&str>) -> bool {
    id.is_some() && settled.iter().any(|one| one.id() == id)
}

/// The DIDComm messages among `settled`.
fn messages_of(settled: Vec<Settled>) -> Vec<(Message, UnpackMetadata)> {
    settled
        .into_iter()
        .filter_map(|one| match one {
            Settled::Frame(InboundFrame::DidComm(m, u), _) => Some((*m, *u)),
            _ => None,
        })
        .collect()
}

/// `settled` as [`MessagePickup::send_delivery_request_frames`] returns it.
#[cfg(feature = "tsp")]
fn frames_of(settled: Vec<Settled>) -> Vec<(Option<InboundFrame>, String)> {
    settled
        .into_iter()
        .filter_map(|one| match one {
            Settled::Frame(frame, Some(id)) | Settled::Again(frame, Some(id)) => {
                Some((Some(frame), id))
            }
            Settled::Rejected(Some(id)) => Some((None, id)),
            _ => None,
        })
        .collect()
}

/// `settled` as [`MessagePickup::send_delivery_request_classified`] returns it.
#[cfg(feature = "tsp")]
fn classified_of(settled: Vec<Settled>) -> Vec<(DeliveryOutcome, String)> {
    settled
        .into_iter()
        .filter_map(|one| match one {
            Settled::Frame(frame, id) | Settled::Again(frame, id) => {
                Some((DeliveryOutcome::Frame(frame), id?))
            }
            Settled::Rejected(id) => Some((DeliveryOutcome::Reject, id?)),
            Settled::Left(id) => Some((DeliveryOutcome::Retry, id?)),
        })
        .collect()
}

/// How long a request/response exchange waits for its reply over the
/// websocket when the caller does not say: [`ATM::send_message`] and the
/// Message Pickup requests given `wait: None`.
pub const DEFAULT_RESPONSE_WAIT: Duration = Duration::from_secs(10);

/// A single inbound frame off the live-delivery stream, tagged by transport.
///
/// `live_stream_next` yields only DIDComm: a TSP frame on it is logged, deleted
/// (when `auto_delete`) and skipped with `Ok(None)`. `live_stream_next_packed`
/// yields only packed frames and errors on an unpacked DIDComm one. A
/// node that speaks **both** protocols over one websocket can't know which will
/// arrive next, so neither single-protocol method fits. `live_stream_next_frame`
/// returns whichever arrives, tagged here, so a multiplexing consumer (e.g.
/// `AffinidiMessageService`) can route by transport off a single stream.
#[derive(Debug)]
#[non_exhaustive]
pub enum InboundFrame {
    /// An unpacked DIDComm message and its unpack metadata.
    DidComm(Box<Message>, Box<UnpackMetadata>),
    /// A still-packed TSP frame (CESR/qb64), to be handed to
    /// `atm.tsp().unpack_bytes`. Carried opaquely — the SDK does not unpack it.
    Tsp(Box<String>),
}

impl InboundFrame {
    /// The mediator's id for this frame: the id to ack (delete) it by, and the
    /// key a consumer uses to recognise the same queued message arriving by
    /// another path (the live stream and a delivery-request drain).
    ///
    /// - DIDComm: [`UnpackMetadata::sha256_hash`].
    /// - TSP: sha256 (hex) of the stored frame. The mediator ids a stored
    ///   message as `digest(body)` and streams the exact bytes it stored, so
    ///   this equals the delivery attachment id the same frame carries when it
    ///   is fetched with a delivery request.
    ///
    /// A frame taken from `send_delivery_request_frames` (`tsp` feature) comes
    /// paired with its attachment id; that id is authoritative there.
    pub fn ack_id(&self) -> String {
        match self {
            InboundFrame::DidComm(_, meta) => meta.sha256_hash.clone(),
            InboundFrame::Tsp(frame) => sha256::digest(frame.as_str()),
        }
    }
}

/// What a delivery-request drain made of one queued message, as returned (with
/// the message's mediator id) by
/// `send_delivery_request_classified` (`tsp` feature).
///
/// Unlike the `(Option<InboundFrame>, String)` pairs of
/// `send_delivery_request_frames`, where `None` means "ack it" for every
/// failure, this tells a message that can never be processed apart from one
/// that may be processed on a later pickup, so a consumer acks only the first.
#[derive(Debug)]
#[non_exhaustive]
pub enum DeliveryOutcome {
    /// A frame for a handler. Ack it once it has been handled.
    Frame(InboundFrame),
    /// Can never be processed: malformed base64/utf8, an unsupported
    /// attachment type, an invalid signature, or (by default) a message the
    /// unpack policy rejects. Reported on the unprocessable-message channel.
    /// Ack it, so the mediator stops redelivering it.
    Reject,
    /// Not processed now, but may be later: a transient unpack failure (e.g.
    /// a signer DID that cannot be resolved right now), or a policy reject
    /// retained by
    /// [`with_purge_policy_rejected_messages(false)`](crate::config::ATMConfigBuilder::with_purge_policy_rejected_messages).
    /// Do not ack it; it stays queued and comes back on a later pickup.
    Retry,
}

// Reads the body of an incoming Message Pickup 3.0 Status Request Message
#[derive(Default, Deserialize)]
pub struct MessagePickupStatusRequest {
    pub recipient_did: Option<String>,
}

// Reads the body of an incoming Message Pickup 3.0 Live Delivery Message
#[derive(Default, Deserialize)]
pub struct MessagePickupLiveDelivery {
    pub live_delivery: bool,
}

// Body of a StatusRequest reply
#[derive(Default, Debug, Serialize, Deserialize)]
pub struct MessagePickupStatusReply {
    pub recipient_did: String,
    pub message_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub longest_waited_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub newest_received_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oldest_received_time: Option<u64>,
    pub total_bytes: u64,
    pub live_delivery: bool,
}
impl GenericDataStruct for MessagePickupStatusReply {}

// Reads the body of an incoming Message Pickup 3.0 Delivery Request Message
#[derive(Default, Deserialize, Serialize)]
pub struct MessagePickupDeliveryRequest {
    pub recipient_did: String,
    pub limit: usize,
}

// Reads the body of an incoming Message Pickup 3.0 Messages Received Message
#[derive(Default, Deserialize, Serialize)]
pub struct MessagePickupMessagesReceived {
    pub message_id_list: Vec<String>,
}

impl MessagePickup {
    /// Sends a Message Pickup 3.0 `Status Request` message for this profile's
    /// DID to its mediator.
    /// wait_for_response : If true, waits for the mediator's status reply. If
    ///                     false, returns `Ok(None)` once the request is sent
    ///                     (the reply then arrives on the live stream, if any).
    /// wait          : How long to wait for the reply over the websocket.
    ///                 `None` uses [`DEFAULT_RESPONSE_WAIT`] (10 seconds). Over
    ///                 REST the configured request timeout applies instead.
    ///
    /// Returns the StatusReply when `wait_for_response` is true.
    pub async fn send_status_request(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        wait_for_response: bool,
        wait: Option<Duration>,
    ) -> Result<Option<MessagePickupStatusReply>, ATMError> {
        let _span = span!(Level::DEBUG, "send_status_request",);

        async move {
            debug!(
                "Profile ({}): Status Request wait: {:?}",
                profile.inner.alias, wait
            );

            let (profile_did, mediator_did) = profile.dids()?;

            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs();

            let mut msg = Message::build(
                Uuid::new_v4().to_string(),
                "https://didcomm.org/messagepickup/3.0/status-request".to_owned(),
                json!({"recipient_did": profile_did}),
            )
            .to(mediator_did.to_string())
            .from(profile_did.to_string())
            .created_time(now)
            .expires_time(now + 300)
            .finalize();
            msg.extra
                .insert("return_route".to_string(), Value::String("all".into()));

            let msg_id = msg.id.clone();

            debug!("Status-Request message: {:?}", msg);

            // Pack the message
            let (msg, _) = atm
                .inner
                .pack_encrypted(&msg, mediator_did, Some(profile_did))
                .await
                .map_err(|e| ATMError::MsgSendError(format!("Error packing message: {e}")))?;

            let response = atm
                .send_message_with_timeout(
                    profile,
                    &msg,
                    &msg_id,
                    wait_for_response,
                    false,
                    wait.unwrap_or(DEFAULT_RESPONSE_WAIT),
                )
                .await?;
            match (wait_for_response, response) {
                (true, SendMessageResponse::Message(message)) => {
                    self._parse_status_response(&message).await
                }
                // Sent, and the caller did not ask for the reply: the websocket
                // answers `EmptyResponse`, REST the POST's own body.
                (false, SendMessageResponse::EmptyResponse | SendMessageResponse::RestAPI(_)) => {
                    Ok(None)
                }
                (_, other) => Err(ATMError::MsgReceiveError(format!(
                    "Invalid response from API: {other:?}"
                ))),
            }
        }
        .instrument(_span)
        .await
    }

    pub(crate) async fn _parse_status_response(
        &self,
        message: &Message,
    ) -> Result<Option<MessagePickupStatusReply>, ATMError> {
        let status: MessagePickupStatusReply = serde_json::from_value(message.body.clone())
            .map_err(|err| {
                ATMError::MsgReceiveError(format!("Error reading status response: {err}"))
            })?;
        Ok(Some(status))
    }

    /// Sends a Message Pickup 3.0 `Live Delivery` message
    /// Returns the msg_id of the message sent, helpful to get the status response
    pub async fn toggle_live_delivery(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        live_delivery: bool,
    ) -> Result<String, ATMError> {
        let _span = span!(Level::DEBUG, "toggle_live_delivery",);
        async move {
            debug!("Setting live_delivery to ({})", live_delivery);
            let (packed, msg_id) =
                Self::packed_live_delivery_change(atm, profile, live_delivery).await?;

            // The websocket asks for live delivery until the mediator confirms
            // it. From here on the caller has decided otherwise.
            if !live_delivery {
                profile.live_delivery_off().await;
            }

            atm.send_message(profile, &packed, &msg_id, false, false)
                .await?;
            Ok(msg_id)
        }
        .instrument(_span)
        .await
    }

    /// Build and pack a Message Pickup 3.0 `live-delivery-change` message
    /// without sending it. Returns `(packed_message, msg_id)`.
    ///
    /// Exists so the websocket transport's connection setup can write the
    /// frame **directly** to the socket it is holding: that code runs *on*
    /// the transport task, and routing it through [`ATM::send_message`] would
    /// enqueue a `SendMessage` command into the transport's own channel and
    /// then await a reply that only the (currently busy) transport task could
    /// produce — a deadlock that made every connect attempt time out (#611).
    /// All other callers should use
    /// [`toggle_live_delivery`](Self::toggle_live_delivery), which sends
    /// through the normal transport path.
    pub(crate) async fn packed_live_delivery_change(
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        live_delivery: bool,
    ) -> Result<(String, String), ATMError> {
        let (profile_did, mediator_did) = profile.dids()?;

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut msg = Message::build(
            Uuid::new_v4().to_string(),
            "https://didcomm.org/messagepickup/3.0/live-delivery-change".to_owned(),
            json!({"live_delivery": live_delivery}),
        )
        .created_time(now)
        .expires_time(now + 300)
        .from(profile_did.into())
        .to(mediator_did.into())
        .finalize();
        msg.extra
            .insert("return_route".to_string(), Value::String("all".into()));
        let msg_id = msg.id.clone();

        let (packed, _) = atm
            .inner
            .pack_encrypted(&msg, mediator_did, Some(profile_did))
            .await
            .map_err(|e| ATMError::MsgSendError(format!("Error packing message: {e}")))?;

        Ok((packed, msg_id))
    }

    /// Waits for the next message to be received via websocket live delivery
    /// atm         : The ATM SDK to use
    /// profile     : The profile to use
    /// wait        : How long to wait for a message before returning None.
    ///                 If None, will block forever until a message is received
    /// auto_delete : If true, queues the message's deletion at the mediator
    ///               after receiving it. A deletion that cannot be queued is
    ///               logged and the message is still returned (it stays at the
    ///               mediator and may be redelivered).
    /// Returns a tuple of the message and metadata, or None if no message was received.
    /// A packed (TSP) frame is not DIDComm: it is logged, deleted when
    /// `auto_delete`, and skipped with `Ok(None)`. Use
    /// [`live_stream_next_frame`](Self::live_stream_next_frame) to receive both.
    pub async fn live_stream_next(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        wait: Option<Duration>,
        auto_delete: bool,
    ) -> Result<Option<(Message, Box<UnpackMetadata>)>, ATMError> {
        let _span = span!(Level::DEBUG, "live_stream_next");

        async move {
            let Some(mediator) = &*profile.inner.mediator else {
                warn!("Mediator not set for profile {}", profile.inner.alias);
                return Err(ATMError::ProfileError("No Mediator set for profile".into()));
            };

            let (tx, rx) = tokio::sync::oneshot::channel();
            // Send the next request to the profile websocket
            // Clone the sender, then drop the read guard *before* the wait
            // below. `stop_websocket` takes the WRITE lock on this same
            // `ws_channel_tx`, so a guard held across the wait blocks every
            // shutdown until the poll window elapses — and with `wait: None`
            // that window is `Duration::MAX`, i.e. forever. The sender is an
            // `mpsc::Sender`, so a clone is cheap and carries no borrow.
            let ws_channel = {
                let guard = mediator.ws_channel_tx.read().await;
                let Some(ws_channel) = guard.as_ref() else {
                    warn!(
                        "WebSocket channel not set for profile {}",
                        profile.inner.alias
                    );
                    return Err(ATMError::ProfileError(
                        "No WebSocket channel set for profile".into(),
                    ));
                };
                ws_channel.clone()
            };

            let tx_uuid = mediator.get_tx_uuid();
            ws_channel
                .send(WebSocketCommands::Next(tx_uuid, tx))
                .await
                .map_err(|err| {
                    ATMError::TransportError(format!(
                        "Could not send Next command to websocket: {err:?}"
                    ))
                })?;
            debug!("sent next request to websocket");

            let Some(value) = await_next(
                &ws_channel,
                rx,
                wait,
                WebSocketCommands::CancelNext(tx_uuid),
            )
            .await?
            else {
                return Ok(None);
            };
            match value {
                Ok(WebSocketResponses::MessageReceived(msg, meta)) => {
                    if auto_delete {
                        auto_delete_message(atm, profile, &meta.sha256_hash).await;
                    }
                    Ok(Some((*msg, meta)))
                }
                Ok(WebSocketResponses::Disconnected) => {
                    // Connection dropped while waiting. Treat as "no
                    // message right now" so streaming callers quietly
                    // retry on the reconnected socket instead of logging
                    // a spurious receive error.
                    debug!("WebSocket disconnected while awaiting next message");
                    Ok(None)
                }
                Ok(WebSocketResponses::PackedMessageReceived(packed_msg)) => {
                    // A DIDComm-only stream can't handle a packed (e.g.
                    // TSP/CESR) frame. Erroring here without removing it
                    // left the message in the mediator queue, so the
                    // pickup redelivered it every cycle — a poison loop.
                    // Delete it (when auto_delete) and skip; a consumer
                    // that wants packed frames uses `live_stream_next_frame`
                    // / `live_stream_next_packed`.
                    warn!(
                        "Dropping unexpected packed message on a DIDComm-only stream \
                         (use live_stream_next_frame for multiplexed TSP + DIDComm)"
                    );
                    if auto_delete {
                        let sha256_hash = sha256::digest(packed_msg.as_str());
                        auto_delete_message(atm, profile, &sha256_hash).await;
                    }
                    Ok(None)
                }
                Err(e) => {
                    warn!("Error receiving message: {:?}", e);
                    Err(ATMError::MsgReceiveError(format!(
                        "Error receiving message: {e:?}"
                    )))
                }
            }
        }
        .instrument(_span)
        .await
    }

    /// Waits for the next inbound frame — **DIDComm or TSP** — via websocket
    /// live delivery, returning it tagged as an [`InboundFrame`].
    ///
    /// Unlike [`live_stream_next`](Self::live_stream_next) (DIDComm-only, skips
    /// a TSP frame) and [`live_stream_next_packed`](Self::live_stream_next_packed)
    /// (packed-only, errors on an unpacked DIDComm frame), this accepts **both** off the one
    /// stream so a multiplexing consumer can route by transport. `auto_delete`
    /// deletes the received message in the background (by unpack `sha256_hash`
    /// for DIDComm, by hash of the packed frame for TSP), matching the two
    /// single-protocol methods.
    ///
    /// A consumer that acks only after handling the frame passes
    /// `auto_delete = false` and later deletes it by
    /// [`InboundFrame::ack_id`], which is also the id the same message carries
    /// when fetched by a delivery request.
    pub async fn live_stream_next_frame(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        wait: Option<Duration>,
        auto_delete: bool,
    ) -> Result<Option<InboundFrame>, ATMError> {
        let _span = span!(Level::DEBUG, "live_stream_next_frame");

        async move {
            let Some(mediator) = &*profile.inner.mediator else {
                warn!("Mediator not set for profile {}", profile.inner.alias);
                return Err(ATMError::ProfileError("No Mediator set for profile".into()));
            };

            let (tx, rx) = tokio::sync::oneshot::channel();
            // Clone the sender, then drop the read guard *before* the wait
            // below. `stop_websocket` takes the WRITE lock on this same
            // `ws_channel_tx`, so a guard held across the wait blocks every
            // shutdown until the poll window elapses — and with `wait: None`
            // that window is `Duration::MAX`, i.e. forever. The sender is an
            // `mpsc::Sender`, so a clone is cheap and carries no borrow.
            let ws_channel = {
                let guard = mediator.ws_channel_tx.read().await;
                let Some(ws_channel) = guard.as_ref() else {
                    warn!(
                        "WebSocket channel not set for profile {}",
                        profile.inner.alias
                    );
                    return Err(ATMError::ProfileError(
                        "No WebSocket channel set for profile".into(),
                    ));
                };
                ws_channel.clone()
            };

            let tx_uuid = mediator.get_tx_uuid();
            ws_channel
                .send(WebSocketCommands::Next(tx_uuid, tx))
                .await
                .map_err(|err| {
                    ATMError::TransportError(format!(
                        "Could not send Next command to websocket: {err:?}"
                    ))
                })?;
            debug!("sent next request to websocket for inbound frame");

            let Some(value) = await_next(
                &ws_channel,
                rx,
                wait,
                WebSocketCommands::CancelNext(tx_uuid),
            )
            .await?
            else {
                return Ok(None);
            };
            match value {
                Ok(WebSocketResponses::MessageReceived(msg, meta)) => {
                    if auto_delete {
                        auto_delete_message(atm, profile, &meta.sha256_hash).await;
                    }
                    Ok(Some(InboundFrame::DidComm(msg, meta)))
                }
                Ok(WebSocketResponses::PackedMessageReceived(packed_msg)) => {
                    let frame = InboundFrame::Tsp(packed_msg);
                    if auto_delete {
                        // The live path carries no attachment id, so the
                        // message id is reconstructed as sha256 of the
                        // received frame (`InboundFrame::ack_id`). This
                        // matches the mediator's id derivation
                        // (`msg_id = digest(body)`), since it streams the
                        // exact bytes it stored — locked by the mediator's
                        // `message_id_is_sha256_of_body`.
                        auto_delete_message(atm, profile, &frame.ack_id()).await;
                    }
                    Ok(Some(frame))
                }
                Ok(WebSocketResponses::Disconnected) => {
                    // Connection dropped while waiting — treat as "no
                    // message right now" so the consumer's loop quietly
                    // retries on the reconnected socket.
                    debug!("WebSocket disconnected while awaiting next frame");
                    Ok(None)
                }
                Err(e) => {
                    warn!("Error receiving frame: {:?}", e);
                    Err(ATMError::MsgReceiveError(format!(
                        "Error receiving frame: {e:?}"
                    )))
                }
            }
        }
        .instrument(_span)
        .await
    }

    /// Attempts to retrieve a specific message from the server via websocket live delivery
    /// atm                 : The ATM SDK to use
    /// profile             : The profile to use
    /// msg_id              : The ID of the message to retrieve (matches on `id`, `thid` or `pthid`)
    /// wait                : How long to wait for the message before returning None.
    ///                       If None, will block forever until it is received
    /// auto_delete         : If true, queues the message's deletion at the
    ///                       mediator after receiving it (a deletion that cannot
    ///                       be queued is logged; the message is still returned)
    /// Returns a tuple of the message and metadata, or None if no message was received
    pub async fn live_stream_get(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        msg_id: &str,
        wait: Option<Duration>,
        auto_delete: bool,
    ) -> Result<Option<(Message, Box<UnpackMetadata>)>, ATMError> {
        let (ws_channel, rx) = self.live_stream_register(profile, msg_id).await?;
        self.live_stream_await(atm, profile, msg_id, ws_channel, rx, wait, auto_delete)
            .await
    }

    /// Register interest in the message `msg_id` — matched by id, `thid` or
    /// `pthid` — without waiting for it. Pair with [`Self::live_stream_await`].
    ///
    /// Registering **before** the request that provokes the reply is sent is
    /// what makes a request/response exchange safe alongside another reader of
    /// the same live stream: the websocket task offers each inbound message to
    /// a registered reply first and to a pending `live_stream_next` only after.
    /// Registering after sending leaves a window in which a fast reply is
    /// handed to that `next` reader instead, and the exchange times out.
    pub(crate) async fn live_stream_register(
        &self,
        profile: &Arc<ATMProfile>,
        msg_id: &str,
    ) -> Result<
        (
            tokio::sync::mpsc::Sender<WebSocketCommands>,
            tokio::sync::oneshot::Receiver<WebSocketResponses>,
        ),
        ATMError,
    > {
        let Some(mediator) = &*profile.inner.mediator else {
            warn!("Mediator not set for profile {}", profile.inner.alias);
            return Err(ATMError::ProfileError("No Mediator set for profile".into()));
        };

        let (tx, rx) = tokio::sync::oneshot::channel();
        // Clone the sender and drop the read guard at once: `stop_websocket`
        // takes the WRITE lock on this same `ws_channel_tx`, so a guard held
        // across the caller's wait would block every shutdown until it
        // elapsed. The sender is an `mpsc::Sender`, so a clone is cheap.
        let ws_channel = {
            let guard = mediator.ws_channel_tx.read().await;
            let Some(ws_channel) = guard.as_ref() else {
                warn!(
                    "WebSocket channel not set for profile {}",
                    profile.inner.alias
                );
                return Err(ATMError::ProfileError(
                    "No WebSocket channel set for profile".into(),
                ));
            };
            ws_channel.clone()
        };

        // Send the get request to the ws_handler
        ws_channel
            .send(WebSocketCommands::GetMessage(msg_id.to_string(), tx))
            .await
            .map_err(|err| {
                ATMError::TransportError(format!(
                    "Could not send GetMessage({msg_id}) Command to websocket: {err:?}"
                ))
            })?;
        debug!("registered interest in {msg_id} with ws_handler");
        Ok((ws_channel, rx))
    }

    /// Wait for a message registered with [`Self::live_stream_register`]. On
    /// timeout the registration is cancelled. `wait: None` waits forever.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn live_stream_await(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        msg_id: &str,
        ws_channel: tokio::sync::mpsc::Sender<WebSocketCommands>,
        rx: tokio::sync::oneshot::Receiver<WebSocketResponses>,
        wait: Option<Duration>,
        auto_delete: bool,
    ) -> Result<Option<(Message, Box<UnpackMetadata>)>, ATMError> {
        let _span = span!(Level::DEBUG, "live_stream_get");

        async move {
            let cancel = WebSocketCommands::CancelGetMessage(msg_id.to_string());
            let Some(value) = await_next(&ws_channel, rx, wait, cancel).await? else {
                return Ok(None);
            };
            match value {
                Ok(WebSocketResponses::MessageReceived(msg, meta)) => {
                    if auto_delete {
                        auto_delete_message(atm, profile, &meta.sha256_hash).await;
                    }
                    Ok(Some((*msg, meta)))
                }
                Ok(WebSocketResponses::Disconnected) => {
                    // Connection dropped while waiting for this specific
                    // response. The request was lost with the socket, so
                    // fail fast with a typed error — this lets callers
                    // tell a reconnect race apart from a genuine
                    // no-response and avoid a misleading send-failure log.
                    debug!("WebSocket disconnected while awaiting message {msg_id}");
                    Err(ATMError::Disconnected(format!(
                        "Connection reset while awaiting response for {msg_id}"
                    )))
                }
                Ok(WebSocketResponses::PackedMessageReceived(packed_msg)) => {
                    // A DIDComm-only stream can't handle a packed (e.g.
                    // TSP/CESR) frame. Erroring here without removing it
                    // left the message in the mediator queue, so the
                    // pickup redelivered it every cycle — a poison loop.
                    // Delete it (when auto_delete) and skip; a consumer
                    // that wants packed frames uses `live_stream_next_frame`
                    // / `live_stream_next_packed`.
                    warn!(
                        "Dropping unexpected packed message on a DIDComm-only stream \
                         (use live_stream_next_frame for multiplexed TSP + DIDComm)"
                    );
                    if auto_delete {
                        let sha256_hash = sha256::digest(packed_msg.as_str());
                        auto_delete_message(atm, profile, &sha256_hash).await;
                    }
                    Ok(None)
                }
                Err(e) => {
                    warn!("Error receiving message: {:?}", e);
                    Err(ATMError::MsgReceiveError(format!(
                        "Error receiving message: {e:?}"
                    )))
                }
            }
        }
        .instrument(_span)
        .await
    }

    /// Sends a Message Pickup 3.0 `Delivery Request` message
    /// atm           : The ATM SDK to use
    /// limit         : # of messages to retrieve, defaults to 10 if None
    /// wait_for_response : If true, waits for the mediator's `delivery` reply
    ///                 and returns its messages. If false, returns an empty
    ///                 `Vec` once the request is sent (the `delivery` then
    ///                 arrives on the live stream, if any).
    ///
    /// Each message keeps the `id` its sender gave it. To acknowledge or delete
    /// one, use its [`UnpackMetadata::sha256_hash`]: that is the mediator's id
    /// for it (the delivery attachment id). This used to return the message
    /// with `id` overwritten by the attachment id, which made a reply threaded
    /// on it point at the mediator's id instead of the sender's.
    ///
    /// A message that cannot be read yet stays at the mediator (see
    /// [`ATM::give_up_on_frame`] for how long) and is read past: the request
    /// asks for that many more, so such messages neither appear here nor hide
    /// the ones behind them. Past the 100 a mediator returns at a time, the
    /// queue is read on over the mediator's REST API; when that is not
    /// available, a warning says that messages may be waiting.
    pub async fn send_delivery_request(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        limit: Option<usize>,
        wait_for_response: bool,
    ) -> Result<Vec<(Message, UnpackMetadata)>, ATMError> {
        let settled = self
            .drain(
                atm,
                profile,
                limit,
                &MediatorQueue {
                    atm,
                    profile,
                    wait_for_response,
                },
                Reader::Messages,
            )
            .await?;
        Ok(messages_of(settled))
    }

    /// TSP-aware sibling of [`send_delivery_request`]: returns each queued
    /// message as an [`InboundFrame`] (DIDComm or TSP) paired with the
    /// attachment id needed to acknowledge/delete it — so an offline-sync
    /// consumer can route TSP frames to a TSP handler instead of DIDComm-
    /// unpacking (and looping on) them. Undeliverable attachments yield
    /// `(None, id)` so the caller still acks them. One that may become readable
    /// is not returned at all: it stays queued, as described on
    /// [`send_delivery_request`](Self::send_delivery_request). Requires the
    /// `tsp` feature.
    ///
    /// A TSP frame the caller could not read and reported to
    /// [`ATM::give_up_on_frame`], which said to leave it, is returned again
    /// when a key was loaded, and after a minute, in addition to the `limit`
    /// others.
    #[cfg(feature = "tsp")]
    pub async fn send_delivery_request_frames(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        limit: Option<usize>,
        wait_for_response: bool,
    ) -> Result<Vec<(Option<InboundFrame>, String)>, ATMError> {
        let settled = self
            .drain(
                atm,
                profile,
                limit,
                &MediatorQueue {
                    atm,
                    profile,
                    wait_for_response,
                },
                Reader::Frames,
            )
            .await?;
        Ok(frames_of(settled))
    }

    /// Like [`send_delivery_request_frames`](Self::send_delivery_request_frames),
    /// but tells a permanent reject ([`DeliveryOutcome::Reject`], safe to ack)
    /// apart from a failure that may clear ([`DeliveryOutcome::Retry`], leave
    /// queued), so a consumer that acks rejects does not ack — and lose — a
    /// message whose signer DID merely failed to resolve this time. Each
    /// outcome is paired with the message's mediator id (the delivery
    /// attachment id), the id to ack it by. An attachment without an id is
    /// skipped. Requires the `tsp` feature.
    ///
    /// Uses the same classifier as both other drains: a reject here is exactly
    /// what [`send_delivery_request`](Self::send_delivery_request) deletes
    /// itself, and a retry is what it leaves queued.
    #[cfg(feature = "tsp")]
    pub async fn send_delivery_request_classified(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        limit: Option<usize>,
        wait_for_response: bool,
    ) -> Result<Vec<(DeliveryOutcome, String)>, ATMError> {
        let settled = self
            .drain(
                atm,
                profile,
                limit,
                &MediatorQueue {
                    atm,
                    profile,
                    wait_for_response,
                },
                Reader::Classified,
            )
            .await?;
        Ok(classified_of(settled))
    }

    /// Fetch up to `limit` queued messages that `reader` can take, reading past
    /// the ones kept because they cannot be read yet
    /// ([`crate::messages::kept`]).
    ///
    /// A delivery request always starts at the head of the queue, so it asks
    /// for as many more as are kept. A mediator returns at most
    /// [`MAX_DELIVERY`]; when that many come back and none is of use, the rest
    /// is read with [`read_past_kept`](Self::read_past_kept).
    async fn drain(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        limit: Option<usize>,
        queue: &impl Queue,
        reader: Reader,
    ) -> Result<Vec<Settled>, ATMError> {
        let limit = limit.unwrap_or(DEFAULT_DELIVERY);
        let kept = &atm.inner.kept;
        let did = &profile.inner.did;
        // Without a websocket nothing else looks.
        atm.inner.look_for_awaited_keys(did).await;
        let wait_until = Instant::now() + DOCUMENTS_WAIT;
        let mut settled = Vec::new();
        // Each round but the last finds more messages to keep, so the next
        // asks for more, until the most a mediator returns.
        for _ in 0..MAX_DELIVERY_ROUNDS {
            let waiting = kept.counts(did).waiting as usize;
            let ask = limit.max((limit + waiting).min(MAX_DELIVERY));
            let Some(attachments) = queue.head(ask).await? else {
                return Ok(settled);
            };
            let taken = self
                .settle(
                    atm,
                    profile,
                    &attachments,
                    limit,
                    reader,
                    wait_until,
                    &mut settled,
                )
                .await;
            if taken > 0 || attachments.len() < ask {
                kept.set_behind(did, false);
                return Ok(settled);
            }
            if ask >= MAX_DELIVERY || kept.counts(did).waiting as usize <= waiting {
                break;
            }
        }
        if let Err(e) = self
            .read_past_kept(atm, profile, limit, queue, reader, wait_until, &mut settled)
            .await
        {
            if kept.set_behind(did, true) {
                warn!(
                    profile = %profile.inner.alias,
                    error = %e,
                    "every message the mediator returned is one that cannot be read yet, and the \
                     queue behind them could not be read over REST: newer messages may be waiting"
                );
            }
        } else {
            kept.set_behind(did, false);
        }
        Ok(settled)
    }

    /// Read `profile`'s queue over REST, which can start after a given message,
    /// from behind the kept messages.
    #[allow(clippy::too_many_arguments)]
    async fn read_past_kept(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        limit: usize,
        queue: &impl Queue,
        reader: Reader,
        wait_until: Instant,
        settled: &mut Vec<Settled>,
    ) -> Result<(), ATMError> {
        let kept = &atm.inner.kept;
        let did = &profile.inner.did;
        for _ in 0..MAX_REST_PAGES {
            let page = queue.after(kept.cursor(did)).await?;
            let full = page.len() >= MAX_DELIVERY;
            let mut taken = 0;
            for element in page {
                // The mediator's id is a hash of the message, so the copy a
                // delivery request returned has the same one.
                // One that is kept was tried a moment ago, unless a key was
                // loaded.
                let waits =
                    kept.is_kept(did, &element.msg_id) && !kept.is_due(did, &element.msg_id);
                if let Some(frame) = element.msg
                    && !waits
                    && !is_settled(settled, Some(&element.msg_id))
                {
                    let id = element.msg_id;
                    let mut waiting = Vec::new();
                    match classify_packed(atm, profile, Some(&id), frame).await {
                        Classified::Rejected(Rejected {
                            kind: RejectKind::Waits,
                            raw,
                            ..
                        }) => {
                            waiting.push((settled.len(), raw));
                            settled.push(Settled::Left(Some(id)));
                        }
                        classified => {
                            let one = reader.settle(atm, profile, Some(id), classified).await;
                            taken += usize::from(one.is_taken());
                            settled.push(one);
                        }
                    }
                    taken +=
                        settle_waiting(atm, profile, reader, waiting, wait_until, settled).await;
                }
                if taken == 0
                    && let Some(stream_id) = element.receive_id
                {
                    kept.advance_cursor(did, stream_id);
                }
                if taken >= limit {
                    break;
                }
            }
            if taken > 0 || !full {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Settle `attachments` for `reader`, stopping once it has `limit` to take.
    /// Returns how many it has.
    #[allow(clippy::too_many_arguments)]
    async fn settle(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        attachments: &[Attachment],
        limit: usize,
        reader: Reader,
        wait_until: Instant,
        settled: &mut Vec<Settled>,
    ) -> usize {
        let mut taken = 0;
        let mut waiting = Vec::new();
        for attachment in attachments {
            if taken + waiting.len() >= limit {
                break;
            }
            // Without an id it can't be acked individually; leaving it queued
            // is preferable to acking the wrong message.
            if attachment.id.is_none() && reader != Reader::Messages {
                warn!("Delivery attachment has no id; cannot ack — skipping");
                continue;
            }
            // Asked for again, with more behind it.
            if is_settled(settled, attachment.id.as_deref()) {
                continue;
            }
            let classified = classify_attachment(atm, profile, attachment).await;
            if let Classified::Rejected(Rejected {
                kind: RejectKind::Waits,
                raw,
                ..
            }) = classified
            {
                waiting.push((settled.len(), raw));
                settled.push(Settled::Left(attachment.id.clone()));
                continue;
            }
            let one = reader
                .settle(atm, profile, attachment.id.clone(), classified)
                .await;
            taken += usize::from(one.is_taken());
            settled.push(one);
        }
        taken + settle_waiting(atm, profile, reader, waiting, wait_until, settled).await
    }

    /// Send a Message-Pickup 3.0 delivery-request and return the mediator's
    /// `delivery` message (whose attachments are the queued messages), or
    /// `None` when `wait_for_response` is false. Shared by
    /// [`send_delivery_request`] and [`send_delivery_request_frames`].
    async fn _request_delivery(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        limit: Option<usize>,
        wait_for_response: bool,
    ) -> Result<Option<Message>, ATMError> {
        let _span = span!(Level::DEBUG, "send_delivery_request",);

        async move {
            debug!(
                "Profile ({}): Delivery Request limit: {:?}",
                profile.inner.alias, limit
            );
            let (profile_did, mediator_did) = profile.dids()?;

            let body = MessagePickupDeliveryRequest {
                recipient_did: profile_did.into(),
                limit: limit.unwrap_or(DEFAULT_DELIVERY),
            };

            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs();

            let mut msg = Message::build(
                Uuid::new_v4().to_string(),
                "https://didcomm.org/messagepickup/3.0/delivery-request".to_owned(),
                serde_json::to_value(body).unwrap(),
            )
            .to(mediator_did.into())
            .from(profile_did.into())
            .created_time(now)
            .expires_time(now + 300)
            .finalize();
            msg.extra
                .insert("return_route".to_string(), Value::String("all".into()));

            let msg_id = msg.id.clone();

            debug!("Delivery-Request message: {:?}", msg);

            // Pack the message
            let msg = {
                let (msg, _) = atm
                    .inner
                    .pack_encrypted(&msg, mediator_did, Some(profile_did))
                    .await
                    .map_err(|e| ATMError::MsgSendError(format!("Error packing message: {e}")))?;

                msg
            };

            let response = atm
                .send_message(profile, &msg, &msg_id, wait_for_response, false)
                .await?;
            match (wait_for_response, response) {
                (true, SendMessageResponse::Message(message)) => Ok(Some(*message)),
                (false, SendMessageResponse::EmptyResponse | SendMessageResponse::RestAPI(_)) => {
                    Ok(None)
                }
                (_, other) => Err(ATMError::MsgReceiveError(format!(
                    "No Messages from API: {other:?}"
                ))),
            }
        }
        .instrument(_span)
        .await
    }

    /// What [`send_delivery_request`](Self::send_delivery_request) makes of one
    /// `delivery` message.
    #[cfg(test)]
    pub(crate) async fn _handle_delivery(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        message: &Message,
    ) -> Result<Vec<(Message, UnpackMetadata)>, ATMError> {
        let settled = self
            .settle_all(atm, profile, message, Reader::Messages)
            .await;
        Ok(messages_of(settled))
    }

    /// The same for
    /// [`send_delivery_request_frames`](Self::send_delivery_request_frames).
    #[cfg(all(test, feature = "tsp"))]
    pub(crate) async fn _handle_delivery_frames(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        message: &Message,
    ) -> Result<Vec<(Option<InboundFrame>, String)>, ATMError> {
        let settled = self.settle_all(atm, profile, message, Reader::Frames).await;
        Ok(frames_of(settled))
    }

    /// The same for
    /// [`send_delivery_request_classified`](Self::send_delivery_request_classified).
    #[cfg(all(test, feature = "tsp"))]
    pub(crate) async fn _handle_delivery_classified(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        message: &Message,
    ) -> Vec<(DeliveryOutcome, String)> {
        let settled = self
            .settle_all(atm, profile, message, Reader::Classified)
            .await;
        classified_of(settled)
    }

    #[cfg(test)]
    async fn settle_all(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        message: &Message,
        reader: Reader,
    ) -> Vec<Settled> {
        let mut settled = Vec::new();
        let attachments = message.attachments.as_deref().unwrap_or_default();
        self.settle(
            atm,
            profile,
            attachments,
            usize::MAX,
            reader,
            Instant::now() + DOCUMENTS_WAIT,
            &mut settled,
        )
        .await;
        settled
    }

    /// Sends a Message Pickup 3.0 `Messages Received` message
    /// This effectively deletes the messages from the server
    /// atm           : The ATM SDK to use
    /// list          : List of messages to delete (SHA256 message Hashes)
    ///
    /// A status reply will be returned if successful
    pub async fn send_messages_received(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        list: &Vec<String>,
        wait_for_response: bool,
    ) -> Result<Option<MessagePickupStatusReply>, ATMError> {
        let _span = span!(Level::DEBUG, "send_messages_received",);

        async move {
            debug!(
                "Profile ({}): Messages Received, # msgs to delete: {}",
                profile.inner.alias,
                list.len()
            );

            let (profile_did, mediator_did) = profile.dids()?;

            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs();

            let mut msg = Message::build(
                Uuid::new_v4().to_string(),
                "https://didcomm.org/messagepickup/3.0/messages-received".to_owned(),
                json!({"message_id_list": list}),
            )
            .to(mediator_did.into())
            .from(profile_did.into())
            .created_time(now)
            .expires_time(now + 300)
            .finalize();
            msg.extra
                .insert("return_route".to_string(), Value::String("all".into()));

            let msg_id = msg.id.clone();

            debug!("messages-received message: {:?}", msg);

            // Pack the message
            let (msg, _) = atm
                .inner
                .pack_encrypted(&msg, mediator_did, Some(profile_did))
                .await
                .map_err(|e| ATMError::MsgSendError(format!("Error packing message: {e}")))?;

            match atm
                .send_message(profile, &msg, &msg_id, wait_for_response, false)
                .await
            {
                Ok(SendMessageResponse::Message(message)) => {
                    if wait_for_response {
                        self._parse_status_response(&message).await
                    } else {
                        Ok(None)
                    }
                }
                Ok(SendMessageResponse::EmptyResponse) => Ok(None),
                // REST without waiting answers with the POST's own body.
                Ok(SendMessageResponse::RestAPI(_)) if !wait_for_response => Ok(None),
                Err(err) => Err(ATMError::MsgReceiveError(format!(
                    "Invalid response from API: {err}"
                ))),
                _ => Err(ATMError::MsgReceiveError(
                    "Wrong type received from API".into(),
                )),
            }
        }
        .instrument(_span)
        .await
    }

    /// Waits for the next message to be received via websocket live delivery
    /// Returns the message as a packed string without unpacking
    /// atm         : The ATM SDK to use
    /// profile     : The profile to use
    /// wait        : How long to wait for a message before returning None.
    ///                 If None, will block forever until a message is received
    /// auto_delete : If true, queues the message's deletion at the mediator
    ///               after receiving it (a deletion that cannot be queued is
    ///               logged; the message is still returned)
    /// Returns the packed message string, or None if no message was received
    pub async fn live_stream_next_packed(
        &self,
        atm: &ATM,
        profile: &Arc<ATMProfile>,
        wait: Option<Duration>,
        auto_delete: bool,
    ) -> Result<Option<String>, ATMError> {
        let _span = span!(Level::DEBUG, "live_stream_next_packed");

        async move {
            let Some(mediator) = &*profile.inner.mediator else {
                warn!("Mediator not set for profile {}", profile.inner.alias);
                return Err(ATMError::ProfileError("No Mediator set for profile".into()));
            };

            let (tx, rx) = tokio::sync::oneshot::channel();
            // Send the next request to the profile websocket
            // Clone the sender, then drop the read guard *before* the wait
            // below. `stop_websocket` takes the WRITE lock on this same
            // `ws_channel_tx`, so a guard held across the wait blocks every
            // shutdown until the poll window elapses — and with `wait: None`
            // that window is `Duration::MAX`, i.e. forever. The sender is an
            // `mpsc::Sender`, so a clone is cheap and carries no borrow.
            let ws_channel = {
                let guard = mediator.ws_channel_tx.read().await;
                let Some(ws_channel) = guard.as_ref() else {
                    warn!(
                        "WebSocket channel not set for profile {}",
                        profile.inner.alias
                    );
                    return Err(ATMError::ProfileError(
                        "No WebSocket channel set for profile".into(),
                    ));
                };
                ws_channel.clone()
            };

            let tx_uuid = mediator.get_tx_uuid();
            ws_channel
                .send(WebSocketCommands::Next(tx_uuid, tx))
                .await
                .map_err(|err| {
                    ATMError::TransportError(format!(
                        "Could not send Next command to websocket: {err:?}"
                    ))
                })?;
            debug!("sent next request to websocket for packed message");

            let Some(value) =
                await_next(&ws_channel, rx, wait, WebSocketCommands::CancelNext(tx_uuid)).await?
            else {
                return Ok(None);
            };
            match value {
                Ok(WebSocketResponses::PackedMessageReceived(packed_msg)) => {
                    // If auto_delete is true, delete the message
                    if auto_delete {
                        let sha256_hash = sha256::digest(packed_msg.as_str());
                        auto_delete_message(atm, profile, &sha256_hash).await;
                    }
                    Ok(Some(*packed_msg))
                }
                Ok(WebSocketResponses::Disconnected) => {
                    // Connection dropped while waiting. Treat as "no
                    // message right now" so streaming callers quietly
                    // retry on the reconnected socket.
                    debug!("WebSocket disconnected while awaiting next packed message");
                    Ok(None)
                }
                Ok(WebSocketResponses::MessageReceived(_, _)) => {
                    Err(ATMError::MsgReceiveError(
                        "Received unpacked message when expecting packed message. Make sure WebSocket is configured with skip_unpack_messages=true".into()
                    ))
                }
                Err(e) => {
                    warn!("Error receiving message: {:?}", e);
                    Err(ATMError::MsgReceiveError(format!(
                        "Error receiving message: {e:?}"
                    )))
                }
            }
        }
        .instrument(_span)
        .await
    }
}

/// Wrapper struct that holds a reference to ATM, enabling the `atm.message_pickup().method()` pattern
pub struct MessagePickupOps<'a> {
    pub(crate) atm: &'a ATM,
}

impl<'a> MessagePickupOps<'a> {
    /// Sends a Message Pickup 3.0 `Status Request` message
    /// See [`MessagePickup::send_status_request`] for full documentation
    pub async fn send_status_request(
        &self,
        profile: &Arc<ATMProfile>,
        wait_for_response: bool,
        wait: Option<Duration>,
    ) -> Result<Option<MessagePickupStatusReply>, ATMError> {
        MessagePickup::default()
            .send_status_request(self.atm, profile, wait_for_response, wait)
            .await
    }

    /// Sends a Message Pickup 3.0 `Live Delivery` message
    /// See [`MessagePickup::toggle_live_delivery`] for full documentation
    pub async fn toggle_live_delivery(
        &self,
        profile: &Arc<ATMProfile>,
        live_delivery: bool,
    ) -> Result<String, ATMError> {
        MessagePickup::default()
            .toggle_live_delivery(self.atm, profile, live_delivery)
            .await
    }

    /// Waits for the next message to be received via websocket live delivery
    /// See [`MessagePickup::live_stream_next`] for full documentation
    pub async fn live_stream_next(
        &self,
        profile: &Arc<ATMProfile>,
        wait: Option<Duration>,
        auto_delete: bool,
    ) -> Result<Option<(Message, Box<UnpackMetadata>)>, ATMError> {
        MessagePickup::default()
            .live_stream_next(self.atm, profile, wait, auto_delete)
            .await
    }

    /// Attempts to retrieve a specific message from the server via websocket live delivery
    /// See [`MessagePickup::live_stream_get`] for full documentation
    pub async fn live_stream_get(
        &self,
        profile: &Arc<ATMProfile>,
        msg_id: &str,
        wait: Option<Duration>,
        auto_delete: bool,
    ) -> Result<Option<(Message, Box<UnpackMetadata>)>, ATMError> {
        MessagePickup::default()
            .live_stream_get(self.atm, profile, msg_id, wait, auto_delete)
            .await
    }

    /// Sends a Message Pickup 3.0 `Delivery Request` message
    /// See [`MessagePickup::send_delivery_request`] for full documentation
    pub async fn send_delivery_request(
        &self,
        profile: &Arc<ATMProfile>,
        limit: Option<usize>,
        wait_for_response: bool,
    ) -> Result<Vec<(Message, UnpackMetadata)>, ATMError> {
        MessagePickup::default()
            .send_delivery_request(self.atm, profile, limit, wait_for_response)
            .await
    }

    /// Sends a Message Pickup 3.0 `Messages Received` message
    /// See [`MessagePickup::send_messages_received`] for full documentation
    pub async fn send_messages_received(
        &self,
        profile: &Arc<ATMProfile>,
        list: &Vec<String>,
        wait_for_response: bool,
    ) -> Result<Option<MessagePickupStatusReply>, ATMError> {
        MessagePickup::default()
            .send_messages_received(self.atm, profile, list, wait_for_response)
            .await
    }

    /// Waits for the next message to be received via websocket live delivery (packed)
    /// See [`MessagePickup::live_stream_next_packed`] for full documentation
    pub async fn live_stream_next_packed(
        &self,
        profile: &Arc<ATMProfile>,
        wait: Option<Duration>,
        auto_delete: bool,
    ) -> Result<Option<String>, ATMError> {
        MessagePickup::default()
            .live_stream_next_packed(self.atm, profile, wait, auto_delete)
            .await
    }

    /// Waits for the next inbound frame (DIDComm or TSP) via websocket live delivery
    /// See [`MessagePickup::live_stream_next_frame`] for full documentation
    pub async fn live_stream_next_frame(
        &self,
        profile: &Arc<ATMProfile>,
        wait: Option<Duration>,
        auto_delete: bool,
    ) -> Result<Option<InboundFrame>, ATMError> {
        MessagePickup::default()
            .live_stream_next_frame(self.atm, profile, wait, auto_delete)
            .await
    }

    /// Sends a Message Pickup 3.0 `Delivery Request` and returns each queued
    /// message as an [`InboundFrame`] (DIDComm or TSP) paired with its ack id —
    /// the offline/backlog counterpart of [`live_stream_next_frame`].
    /// See [`MessagePickup::send_delivery_request_frames`] for full documentation.
    #[cfg(feature = "tsp")]
    pub async fn send_delivery_request_frames(
        &self,
        profile: &Arc<ATMProfile>,
        limit: Option<usize>,
        wait_for_response: bool,
    ) -> Result<Vec<(Option<InboundFrame>, String)>, ATMError> {
        MessagePickup::default()
            .send_delivery_request_frames(self.atm, profile, limit, wait_for_response)
            .await
    }

    /// Sends a Message Pickup 3.0 `Delivery Request` and returns each queued
    /// message's [`DeliveryOutcome`] — a frame, a permanent reject to ack, or
    /// a failure to leave queued — paired with its ack id.
    /// See [`MessagePickup::send_delivery_request_classified`] for full documentation.
    #[cfg(feature = "tsp")]
    pub async fn send_delivery_request_classified(
        &self,
        profile: &Arc<ATMProfile>,
        limit: Option<usize>,
        wait_for_response: bool,
    ) -> Result<Vec<(DeliveryOutcome, String)>, ATMError> {
        MessagePickup::default()
            .send_delivery_request_classified(self.atm, profile, limit, wait_for_response)
            .await
    }
}

/// Wait up to `wait` (forever when `None`) for the websocket task's answer on
/// `rx`. When the wait runs out, `cancel` withdraws the request and the result
/// is `None`.
///
/// A frame handed over at the instant the wait runs out must not be lost. The
/// websocket task re-homes a frame only when the hand-over *fails*, which
/// needs the receiver gone, and a receiver that has timed out but is not yet
/// dropped accepts the frame and then discards it with itself. So on timeout
/// the receiver is closed first — any later hand-over fails and is re-homed —
/// and whatever was handed over before the close is kept. A frame that is
/// never stored (a monitor batch) has no other copy to fall back on.
async fn await_next(
    ws_channel: &mpsc::Sender<WebSocketCommands>,
    mut rx: oneshot::Receiver<WebSocketResponses>,
    wait: Option<Duration>,
    cancel: WebSocketCommands,
) -> Result<Option<Result<WebSocketResponses, oneshot::error::RecvError>>, ATMError> {
    let Some(wait) = wait else {
        return Ok(Some(rx.await));
    };
    if let Ok(value) = tokio::time::timeout(wait, &mut rx).await {
        return Ok(Some(value));
    }
    rx.close();
    if let Ok(value) = rx.try_recv() {
        debug!("Message arrived as the wait ran out; keeping it");
        return Ok(Some(Ok(value)));
    }
    debug!("Timeout reached, no message received");
    ws_channel.send(cancel).await.map_err(|err| {
        ATMError::TransportError(format!(
            "Could not send the cancel command to websocket: {err:?}"
        ))
    })?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    //! Unprocessable-message resistance of the delivery drain ([`MessagePickup::_handle_delivery`]).
    //!
    //! A pickup delivery batch is attacker-influenced: anyone can forward an
    //! arbitrary (malformed, or policy-rejected) envelope into a recipient's
    //! mediator queue. These tests confirm such a message cannot take the drain
    //! (and therefore the pickup loop / mediator connection) down: every
    //! unprocessable attachment is skipped (deleted best-effort) while the valid
    //! messages around it are still surfaced, and the call never panics, errors,
    //! or hangs.
    use super::*;
    use crate::config::ATMConfig;
    use crate::profiles::{ATMProfile, ATMProfileInner};
    use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
    use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose, PeerKeyType};
    use affinidi_messaging_didcomm::jwe::encrypt::authcrypt;
    use affinidi_messaging_didcomm::jws::sign::{JwsSigner, sign_multi};
    use affinidi_messaging_didcomm::message::{Attachment, Message as DcMessage};
    use affinidi_secrets_resolver::SecretsResolver;
    use affinidi_secrets_resolver::secrets::Secret;
    use affinidi_tdk_common::TDKSharedState;
    use affinidi_tdk_common::config::TDKConfig;
    use serde_json::json;

    /// A did:peer:2 with Ed25519 (V, #key-1) + X25519 (E, #key-2); returns the
    /// DID and the X25519 secret keyed at `#key-2`.
    fn peer_with_x25519() -> (String, Secret) {
        let x = Secret::generate_x25519(Some("t"), None).unwrap();
        let x_mb = x.get_public_keymultibase().unwrap();
        let keys = vec![
            PeerCreateKey::new(PeerKeyPurpose::Verification, PeerKeyType::Ed25519),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, x_mb),
        ];
        let (did, _) = DID::generate_peer(&keys, None).unwrap();
        let did = did.to_string();
        let mut s = x;
        s.id = format!("{did}#key-2");
        (did, s)
    }

    /// An ATM with the **secure default** policy and one recipient secret loaded.
    async fn atm_with_secret(secret: Secret) -> ATM {
        let config = ATMConfig::builder().build().unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        tdk.secrets_resolver().insert(secret).await;
        ATM::new(config, tdk).await.unwrap()
    }

    /// A profile with no mediator — the drain only uses the profile for the
    /// (channel-based, fire-and-forget) purge, which needs no live mediator.
    fn fake_profile() -> Arc<ATMProfile> {
        Arc::new(ATMProfile {
            inner: Arc::new(ATMProfileInner {
                did: "did:peer:fake".to_string(),
                alias: "test".to_string(),
                mediator: Arc::new(None),
            }),
        })
    }

    /// `authcrypt(plaintext)` from sender → recipient, base64url-no-pad encoded
    /// as it would appear inside a pickup delivery attachment.
    fn authcrypt_b64(
        sender_did: &str,
        sender_x: &Secret,
        recipient_did: &str,
        recipient_x: &Secret,
        id: &str,
    ) -> String {
        let msg = DcMessage::build(
            id.to_string(),
            "example/v1".to_string(),
            json!({"hello": "world"}),
        )
        .from(sender_did.to_string())
        .to(recipient_did.to_string())
        .finalize();
        let plaintext = serde_json::to_string(&msg).unwrap();
        let sender_priv =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, sender_x.get_private_bytes())
                .unwrap();
        let recipient_pub =
            PublicKeyAgreement::from_raw_bytes(Curve::X25519, recipient_x.get_public_bytes())
                .unwrap();
        let jwe = authcrypt(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-2"),
            &sender_priv,
            &[(&format!("{recipient_did}#key-2"), &recipient_pub)],
        )
        .unwrap();
        BASE64_URL_SAFE_NO_PAD.encode(jwe.as_bytes())
    }

    /// Build a pickup `delivery` message carrying the given attachments.
    fn delivery_with(attachments: Vec<Attachment>) -> Message {
        let mut b = Message::build(
            "delivery-1".to_string(),
            "https://didcomm.org/messagepickup/3.0/delivery".to_string(),
            json!({}),
        );
        for a in attachments {
            b = b.attachment(a);
        }
        b.finalize()
    }

    /// A recipient whose DID lists two X25519 keys, `#key-2` and `#key-3`, of
    /// which only the first is loaded, registered with an ATM.
    struct Rotating {
        atm: ATM,
        profile: Arc<ATMProfile>,
        did: String,
        loaded: Secret,
        not_loaded: Secret,
    }

    async fn rotating() -> Rotating {
        let mut secrets: Vec<Secret> = (0..2)
            .map(|_| Secret::generate_x25519(Some("t"), None).unwrap())
            .collect();
        let mut keys = vec![PeerCreateKey::new(
            PeerKeyPurpose::Verification,
            PeerKeyType::Ed25519,
        )];
        keys.extend(secrets.iter().map(|x| {
            PeerCreateKey::from_multibase(
                PeerKeyPurpose::Encryption,
                x.get_public_keymultibase().unwrap(),
            )
        }));
        let did = DID::generate_peer(&keys, None).unwrap().0.to_string();
        for (n, secret) in secrets.iter_mut().enumerate() {
            secret.id = format!("{did}#key-{}", n + 2);
        }
        let not_loaded = secrets.pop().unwrap();
        let loaded = secrets.pop().unwrap();
        let atm = atm_with_secret(loaded.clone()).await;
        let profile = ATMProfile {
            inner: Arc::new(ATMProfileInner {
                did: did.clone(),
                alias: "rotating".to_string(),
                mediator: Arc::new(None),
            }),
        };
        let profile = atm.profile_add(&profile, false).await.unwrap();
        Rotating {
            atm,
            profile,
            did,
            loaded,
            not_loaded,
        }
    }

    impl Rotating {
        /// A message `id` sealed to `key`, named as `kid`.
        fn sealed(&self, id: &str, key: &Secret, kid: &str) -> String {
            let (sender_did, sender_x) = peer_with_x25519();
            let msg = DcMessage::build(id.to_string(), "example/v1".to_string(), json!({}))
                .from(sender_did.clone())
                .to(self.did.clone())
                .finalize();
            let private =
                PrivateKeyAgreement::from_raw_bytes(Curve::X25519, sender_x.get_private_bytes())
                    .unwrap();
            let public =
                PublicKeyAgreement::from_raw_bytes(Curve::X25519, key.get_public_bytes()).unwrap();
            authcrypt(
                serde_json::to_string(&msg).unwrap().as_bytes(),
                &format!("{sender_did}#key-2"),
                &private,
                &[(kid, &public)],
            )
            .unwrap()
        }

        fn readable(&self, id: &str) -> String {
            self.sealed(id, &self.loaded, &self.loaded.id)
        }

        fn unreadable(&self, id: &str) -> String {
            self.sealed(id, &self.not_loaded, &self.not_loaded.id)
        }

        async fn drain(&self, queue: &FakeQueue, limit: usize) -> Vec<String> {
            let settled = MessagePickup {}
                .drain(
                    &self.atm,
                    &self.profile,
                    Some(limit),
                    queue,
                    Reader::Messages,
                )
                .await
                .unwrap();
            messages_of(settled)
                .into_iter()
                .map(|(m, _)| m.id)
                .collect()
        }

        /// `frames` were kept before, during an outage.
        fn keep(&self, frames: &[String]) {
            let outage = ATMError::DIDError("the resolver is down".into());
            for frame in frames {
                let id = sha256::digest(frame);
                assert!(
                    !self
                        .atm
                        .give_up_on_frame(&self.profile, &id, frame, &outage)
                );
            }
        }

        /// The key not loaded so far is, and the SDK is told.
        async fn load(&self) {
            let secrets = self.atm.get_tdk().secrets_resolver().clone();
            secrets.insert(self.not_loaded.clone()).await;
        }

        fn waiting(&self) -> u32 {
            self.atm.inner.kept.counts(&self.did).waiting
        }
    }

    /// A mediator's queue: delivery requests answer from its head, REST from
    /// behind a stream id (here, the place in the queue).
    struct FakeQueue {
        frames: Vec<String>,
        rest: bool,
        rest_pages: std::sync::atomic::AtomicUsize,
    }

    impl FakeQueue {
        fn new(frames: Vec<String>, rest: bool) -> Self {
            Self {
                frames,
                rest,
                rest_pages: Default::default(),
            }
        }
    }

    impl Queue for FakeQueue {
        async fn head(&self, limit: usize) -> Result<Option<Vec<Attachment>>, ATMError> {
            assert!(limit <= MAX_DELIVERY);
            let attachment = |frame: &String| {
                Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode(frame))
                    .id(sha256::digest(frame))
                    .finalize()
            };
            Ok(Some(
                self.frames.iter().take(limit).map(attachment).collect(),
            ))
        }

        async fn after(&self, after: Option<String>) -> Result<MessageList, ATMError> {
            if !self.rest {
                return Err(ATMError::TransportError("No mediator URL found".into()));
            }
            self.rest_pages
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let start = after.map_or(0, |id| id.parse::<usize>().unwrap() + 1);
            Ok(self
                .frames
                .iter()
                .enumerate()
                .skip(start)
                .take(MAX_DELIVERY)
                .map(|(n, frame)| {
                    serde_json::from_value(json!({
                        "msg_id": sha256::digest(frame),
                        "receive_id": n.to_string(),
                        "size": frame.len(),
                        "timestamp": 0,
                        "msg": frame,
                    }))
                    .unwrap()
                })
                .collect())
        }
    }

    /// Fifty messages this profile cannot read yet, all one sender may have
    /// queued, do not hide the one behind them, though a drain asks for ten.
    #[tokio::test]
    async fn a_drain_reads_past_messages_it_cannot_read_yet() {
        let r = rotating().await;
        let mut frames: Vec<String> = (0..50).map(|n| r.unreadable(&format!("u{n}"))).collect();
        frames.push(r.readable("good"));
        let queue = FakeQueue::new(frames, false);
        assert_eq!(r.drain(&queue, 10).await, ["good"]);
        assert_eq!(r.waiting(), 50, "all kept, none deleted");
    }

    /// More of them than a mediator returns at a time: the queue is read on
    /// over REST, from where the last drain got to.
    #[tokio::test]
    async fn a_drain_reads_on_over_rest_behind_a_page_of_kept_messages() {
        let r = rotating().await;
        let mut frames: Vec<String> = (0..250).map(|n| r.unreadable(&format!("u{n}"))).collect();
        r.keep(&frames);
        frames.extend(["a", "b", "c"].map(|id| r.readable(id)));
        let queue = FakeQueue::new(frames, true);
        assert_eq!(r.drain(&queue, 2).await, ["a", "b"]);
        assert_eq!(r.waiting(), 250);
        let pages = |q: &FakeQueue| q.rest_pages.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(pages(&queue), 3);
        assert_eq!(r.drain(&queue, 2).await, ["a", "b"], "nothing was acked");
        assert_eq!(
            pages(&queue),
            4,
            "one page: it started behind the kept ones"
        );
    }

    /// Without REST the drain ends, deletes nothing, and says it is stuck.
    #[tokio::test]
    async fn a_drain_stuck_behind_kept_messages_without_rest_deletes_nothing() {
        let r = rotating().await;
        let mut frames: Vec<String> = (0..100).map(|n| r.unreadable(&format!("u{n}"))).collect();
        frames.push(r.readable("good"));
        let queue = FakeQueue::new(frames, false);
        assert!(r.drain(&queue, 10).await.is_empty());
        assert_eq!(r.waiting(), 100);
        assert!(
            !r.atm.inner.kept.set_behind(&r.did, true),
            "already recorded, so warned about once"
        );
    }

    /// The messages kept are read once their key is loaded, and forgotten.
    #[tokio::test]
    async fn kept_messages_are_read_once_the_key_is_loaded() {
        let r = rotating().await;
        let queue = FakeQueue::new(vec![r.unreadable("late")], false);
        assert!(r.drain(&queue, 10).await.is_empty());
        let mut readable = r.atm.kept_messages_readable(&r.profile);
        r.atm
            .get_tdk()
            .secrets_resolver()
            .insert(r.not_loaded.clone())
            .await;
        r.atm.profile_keys_changed(&r.profile).await;
        assert!(readable.has_changed().unwrap());
        readable.mark_unchanged();
        assert_eq!(r.drain(&queue, 10).await, ["late"]);
        assert_eq!(r.waiting(), 0);
    }

    /// Also when more than a page of others, still unreadable, is in front of
    /// it, and nobody says that the key is there.
    #[tokio::test]
    async fn a_kept_message_behind_a_page_of_others_is_read_once_its_key_is_loaded() {
        let r = rotating().await;
        // From a sender whose DID cannot be resolved now.
        let front = |n: usize| {
            let (_, sender) = peer_with_x25519();
            let private =
                PrivateKeyAgreement::from_raw_bytes(Curve::X25519, sender.get_private_bytes())
                    .unwrap();
            let public =
                PublicKeyAgreement::from_raw_bytes(Curve::X25519, r.loaded.get_public_bytes())
                    .unwrap();
            authcrypt(
                format!("{n}").as_bytes(),
                "did:web:unreachable.invalid#k",
                &private,
                &[(r.loaded.id.as_str(), &public)],
            )
            .unwrap()
        };
        let mut frames: Vec<String> = (0..MAX_DELIVERY).map(front).collect();
        frames.push(r.unreadable("late"));
        let queue = FakeQueue::new(frames, true);
        assert!(r.drain(&queue, 10).await.is_empty());
        assert_eq!(r.waiting(), 101);
        r.load().await;
        assert_eq!(r.drain(&queue, 10).await, ["late"]);
        assert_eq!(r.waiting(), 100);
    }

    /// A page of TSP frames the caller could not read hides nothing either:
    /// they are offered again, on top of the others, when they are due.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn kept_tsp_frames_do_not_block_a_drain() {
        let r = rotating().await;
        let mut frames: Vec<String> = (0..100u8)
            .map(|n| BASE64_URL_SAFE_NO_PAD.encode([crate::tsp_wire::TSP_MAGIC_BYTE, 1, 2, n]))
            .collect();
        r.keep(&frames);
        frames.push(r.readable("good"));
        let queue = FakeQueue::new(frames, true);
        let drain = async || {
            let settled = MessagePickup {}
                .drain(&r.atm, &r.profile, Some(10), &queue, Reader::Classified)
                .await
                .unwrap();
            let count = |kind: fn(&DeliveryOutcome) -> bool, all: &[(DeliveryOutcome, String)]| {
                all.iter().filter(|(one, _)| kind(one)).count()
            };
            let all = classified_of(settled);
            let mut ids: Vec<&String> = all.iter().map(|(_, id)| id).collect();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), all.len(), "each once");
            (
                count(
                    |o| matches!(o, DeliveryOutcome::Frame(InboundFrame::DidComm(..))),
                    &all,
                ),
                count(
                    |o| matches!(o, DeliveryOutcome::Frame(InboundFrame::Tsp(_))),
                    &all,
                ),
                count(|o| matches!(o, DeliveryOutcome::Retry), &all),
            )
        };
        assert_eq!(drain().await, (1, 0, 100));
        r.atm.profile_keys_changed(&r.profile).await;
        assert_eq!(drain().await, (1, 100, 0), "worth another try");
        assert_eq!(drain().await, (1, 0, 100));
    }

    /// What names a key that is held, in an envelope that key cannot open,
    /// waits for nothing.
    #[tokio::test]
    async fn a_message_to_a_key_that_is_held_never_waits() {
        let r = rotating().await;
        let header = BASE64_URL_SAFE_NO_PAD
            .encode(r#"{"alg":"HPKE-10-KE","typ":"application/didcomm-encrypted+json"}"#);
        let frame = json!({
            "protected": header,
            "recipients": [{"header": {"kid": r.loaded.id}, "encrypted_key": "AA"}],
            "iv": "AA", "ciphertext": "AA", "tag": "AA",
        });
        let queue = FakeQueue::new(vec![frame.to_string()], false);
        assert!(r.drain(&queue, 10).await.is_empty());
        assert_eq!(r.waiting(), 0);
        assert!(r.atm.inner.kept.awaited_keys(&r.did).is_empty());
    }

    /// The DID whose queue is drained is ours, registered or not.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn a_drain_keeps_messages_for_a_profile_that_is_not_registered() {
        let r = rotating().await;
        r.atm.profile_remove(&r.profile.inner.alias).await.unwrap();
        let delivery = delivery_with(vec![
            Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode(r.unreadable("u")))
                .id("u".into())
                .finalize(),
        ]);
        let out = MessagePickup {}
            ._handle_delivery_classified(&r.atm, &r.profile, &delivery)
            .await;
        assert!(matches!(out[0].0, DeliveryOutcome::Retry));
    }

    /// A `did:web` document proves nothing, so a drain waits for any key of
    /// that DID, listed or not. The live stream deletes such a message, as it
    /// always has, but not one a drain has kept.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn a_drain_keeps_messages_to_a_did_web_key_that_is_not_loaded() {
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
        let did = "did:web:example.com".to_string();
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let document = serde_json::from_value(json!({
            "@context": ["https://www.w3.org/ns/did/v1"], "id": did,
        }));
        resolver.add_did_document(&did, document.unwrap()).await;
        let config = TDKConfig::builder()
            .with_load_environment(false)
            .with_did_resolver(resolver)
            .build()
            .unwrap();
        let tdk = Arc::new(TDKSharedState::new(config).await.unwrap());
        let atm = ATM::new(ATMConfig::builder().build().unwrap(), tdk)
            .await
            .unwrap();
        let profile = ATMProfile::new(&atm, None, did.clone(), None)
            .await
            .unwrap();
        let profile = atm.profile_add(&profile, false).await.unwrap();

        let (_, sender) = peer_with_x25519();
        let (_, next) = peer_with_x25519();
        let private =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, sender.get_private_bytes()).unwrap();
        let public =
            PublicKeyAgreement::from_raw_bytes(Curve::X25519, next.get_public_bytes()).unwrap();
        let kid = format!("{did}#next");
        let frame = authcrypt(
            b"{}",
            "did:web:peer.example#k",
            &private,
            &[(&kid, &public)],
        );
        let frame = frame.unwrap();
        let live = atm.unpack(&frame).await.unwrap_err();
        assert!(!live.is_transient_unpack_failure(), "{live:?}");
        let delivery = delivery_with(vec![
            Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode(&frame))
                .id(sha256::digest(&frame))
                .finalize(),
        ]);
        let out = MessagePickup {}
            ._handle_delivery_classified(&atm, &profile, &delivery)
            .await;
        assert!(matches!(out[0].0, DeliveryOutcome::Retry));
        assert_eq!(atm.inner.kept.awaited_keys(&did), [kid]);
        let live = atm.unpack(&frame).await.unwrap_err();
        assert!(matches!(live, ATMError::KeyNotAvailable(_)), "{live:?}");
    }

    /// Only a key our own document lists is waited for. One nobody has, one of
    /// somebody else's DID, and one that is withdrawn are never coming.
    #[tokio::test]
    async fn a_message_to_a_key_that_is_not_coming_is_given_up_at_once() {
        let r = rotating().await;
        let made_up = r.sealed("m", &r.not_loaded, &format!("{}#key-9", r.did));
        let foreign = r.sealed("f", &r.not_loaded, "did:web:other.example#key-3");
        let queue = FakeQueue::new(vec![made_up, foreign], false);
        assert!(r.drain(&queue, 10).await.is_empty());
        assert_eq!(r.waiting(), 0);

        let queue = FakeQueue::new(vec![r.unreadable("w")], false);
        assert!(r.drain(&queue, 10).await.is_empty());
        assert_eq!(r.waiting(), 1, "it is listed, so it may come");
        r.atm
            .profile_set_withdrawn_kids(&r.profile, vec![r.not_loaded.id.clone()])
            .await
            .unwrap();
        assert!(r.drain(&queue, 10).await.is_empty());
        assert_eq!(r.waiting(), 0, "withdrawn: it will not");
        assert!(
            r.atm
                .profile_set_withdrawn_kids(&r.profile, vec!["did:web:other.example#k".into()])
                .await
                .is_err()
        );
    }

    /// A batch interleaving valid messages with four kinds of unprocessable
    /// input — malformed base64, valid-base64-but-not-utf8, an unsupported
    /// attachment type, and a policy-rejected plaintext — must not panic, error,
    /// or abort: the drain skips each unprocessable attachment and still surfaces
    /// the valid messages that came *before and after* them.
    #[tokio::test]
    async fn unprocessable_messages_are_skipped_and_do_not_stall_the_drain() {
        let (sender_did, sender_x) = peer_with_x25519();
        let (recipient_did, recipient_x) = peer_with_x25519();
        let atm = atm_with_secret(recipient_x.clone()).await;
        let profile = fake_profile();

        // Valid authcrypt messages (must be surfaced), one before and one after
        // the unprocessable ones, to prove the batch keeps going.
        let good1 = Attachment::base64(authcrypt_b64(
            &sender_did,
            &sender_x,
            &recipient_did,
            &recipient_x,
            "m1",
        ))
        .id("good-1".to_string())
        .finalize();
        let good2 = Attachment::base64(authcrypt_b64(
            &sender_did,
            &sender_x,
            &recipient_did,
            &recipient_x,
            "m2",
        ))
        .id("good-2".to_string())
        .finalize();

        // Unprocessable 1: malformed base64.
        let bad_b64 = Attachment::base64("!!!not-valid-base64!!!".to_string())
            .id("bad-base64".to_string())
            .finalize();
        // Unprocessable 2: valid base64 but not utf8.
        let bad_utf8 = Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode([0xFF, 0xFE, 0xFD]))
            .id("bad-utf8".to_string())
            .finalize();
        // Unprocessable 3: a plaintext the secure default policy rejects.
        let plaintext = DcMessage::build(
            "evil".to_string(),
            "example/v1".to_string(),
            json!({"x": 1}),
        )
        .from(sender_did.clone())
        .to(recipient_did.clone())
        .finalize();
        let rejected_plaintext = Attachment::base64(
            BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_string(&plaintext).unwrap().as_bytes()),
        )
        .id("rejected-plaintext".to_string())
        .finalize();
        // Unprocessable 4: unsupported attachment type (json, no base64).
        let unsupported = Attachment::json(json!({"not": "base64"}))
            .id("unsupported-json".to_string())
            .finalize();

        let delivery = delivery_with(vec![
            good1,
            bad_b64,
            bad_utf8,
            rejected_plaintext,
            unsupported,
            good2,
        ]);

        let out = MessagePickup {}
            ._handle_delivery(&atm, &profile, &delivery)
            .await
            .expect("the drain must not error on an unprocessable batch");

        // Only the two valid authcrypt messages surface; every unprocessable one is skipped.
        // Each keeps its sender's id, and carries the mediator's (attachment)
        // id as the one to ack it by (#1018).
        let ids: Vec<(&str, &str)> = out
            .iter()
            .map(|(m, meta)| (m.id.as_str(), meta.sha256_hash.as_str()))
            .collect();
        assert_eq!(
            out.len(),
            2,
            "only the valid messages should surface, got ids: {ids:?}"
        );
        assert!(ids.contains(&("m1", "good-1")));
        assert!(ids.contains(&("m2", "good-2")));
        // The secure default held: everything surfaced is authenticated authcrypt.
        for (_, meta) in &out {
            assert!(
                meta.authenticated,
                "surfaced pickup messages must be authcrypt-authenticated"
            );
        }
    }

    /// An *entirely* unprocessable batch surfaces nothing and still returns `Ok`
    /// — a fully-hostile delivery cannot take the drain (or the pickup loop) down.
    #[tokio::test]
    async fn all_unprocessable_batch_surfaces_nothing_without_error() {
        let (_recipient_did, recipient_x) = peer_with_x25519();
        let atm = atm_with_secret(recipient_x).await;
        let profile = fake_profile();

        let delivery = delivery_with(vec![
            Attachment::base64("###".to_string())
                .id("p1".to_string())
                .finalize(),
            Attachment::json(json!({"x": 1}))
                .id("p2".to_string())
                .finalize(),
        ]);

        let out = MessagePickup {}
            ._handle_delivery(&atm, &profile, &delivery)
            .await
            .expect("all-unprocessable batch must not error");
        assert!(out.is_empty(), "no unprocessable message should surface");
    }

    /// With an unprocessable-message channel configured, an unprocessable
    /// attachment is broadcast (id + retained raw payload + reason) *before* it
    /// is deleted or retained, while a valid message is delivered normally and
    /// never reported.
    #[tokio::test]
    async fn unprocessable_messages_are_reported_on_the_channel() {
        let (sender_did, sender_x) = peer_with_x25519();
        let (recipient_did, recipient_x) = peer_with_x25519();

        // ATM with the secure default policy *and* an unprocessable-message channel.
        let config = ATMConfig::builder()
            .with_unprocessable_message_channel(16)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        tdk.secrets_resolver().insert(recipient_x.clone()).await;
        let atm = ATM::new(config, tdk).await.unwrap();
        let mut rx = atm
            .get_unprocessable_message_channel()
            .expect("unprocessable channel");
        let profile = fake_profile();

        // One valid authcrypt (delivered, never reported) + one rejected plaintext
        // (the secure default rejects the unauthenticated wrapping).
        let good = Attachment::base64(authcrypt_b64(
            &sender_did,
            &sender_x,
            &recipient_did,
            &recipient_x,
            "m1",
        ))
        .id("good-1".to_string())
        .finalize();
        let plaintext = DcMessage::build(
            "evil".to_string(),
            "example/v1".to_string(),
            json!({"x": 1}),
        )
        .from(sender_did.clone())
        .to(recipient_did.clone())
        .finalize();
        let rejected = Attachment::base64(
            BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_string(&plaintext).unwrap().as_bytes()),
        )
        .id("rejected-1".to_string())
        .finalize();

        let out = MessagePickup {}
            ._handle_delivery(&atm, &profile, &delivery_with(vec![good, rejected]))
            .await
            .expect("drain must not error");

        // The good message is delivered.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0.id, "m1", "the sender's id is kept");
        assert_eq!(out[0].1.sha256_hash, "good-1", "the mediator's id acks it");

        // Exactly one unprocessable event — for the plaintext — carrying its id,
        // the retained raw payload, and a reason. The good message is not reported.
        let p = rx
            .try_recv()
            .expect("the unprocessable message should be reported");
        assert_eq!(p.attachment_id.as_deref(), Some("rejected-1"));
        assert!(
            !p.raw.is_empty(),
            "the raw payload is retained for quarantine"
        );
        assert!(!p.reason.is_empty(), "a rejection reason is included");
        assert!(
            rx.try_recv().is_err(),
            "only the unprocessable message is reported, not the valid one"
        );
    }

    /// Malformed / non-recoverable input — invalid base64, valid base64 that
    /// isn't UTF-8, and an unsupported (non-base64) attachment type — is still
    /// reported on the unprocessable-message channel (each with its id and a
    /// reason) *before* it is deleted. This guards the guarantee across the
    /// delete-by-default path: reporting happens regardless of whether the
    /// message is subsequently purged, so a consumer observes every one.
    #[tokio::test]
    async fn malformed_messages_are_reported_on_the_channel() {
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
        let profile = fake_profile();

        // Invalid base64, valid base64 that isn't UTF-8, and an unsupported
        // (non-base64) attachment type — three distinct non-recoverable paths.
        let bad_b64 = Attachment::base64("!!!not-valid-base64!!!".to_string())
            .id("bad-base64".to_string())
            .finalize();
        let bad_utf8 = Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode([0xFF, 0xFE, 0xFD]))
            .id("bad-utf8".to_string())
            .finalize();
        let unsupported = Attachment::json(json!({"not": "base64"}))
            .id("unsupported-json".to_string())
            .finalize();

        let out = MessagePickup {}
            ._handle_delivery(
                &atm,
                &profile,
                &delivery_with(vec![bad_b64, bad_utf8, unsupported]),
            )
            .await
            .expect("drain must not error");
        assert!(out.is_empty(), "no malformed message surfaces");

        // Every malformed attachment is reported, each with a non-empty reason.
        let mut reported = std::collections::HashMap::new();
        while let Ok(p) = rx.try_recv() {
            assert!(!p.reason.is_empty(), "a reason is included");
            reported.insert(p.attachment_id.clone().unwrap_or_default(), p.reason);
        }
        assert_eq!(
            reported.len(),
            3,
            "all three malformed attachments are reported, got: {reported:?}"
        );
        assert!(
            reported.contains_key("bad-base64"),
            "invalid base64 reported"
        );
        assert!(
            reported.contains_key("bad-utf8"),
            "non-UTF-8 payload reported"
        );
        assert!(
            reported.contains_key("unsupported-json"),
            "unsupported attachment type reported"
        );
    }

    /// The unprocessable-message channel is purely opt-in: with none configured
    /// the drain still skips/deletes unprocessable messages without error.
    #[tokio::test]
    async fn unprocessable_channel_is_optional() {
        let (_recipient_did, recipient_x) = peer_with_x25519();
        let atm = atm_with_secret(recipient_x).await; // no unprocessable-message channel
        assert!(atm.get_unprocessable_message_channel().is_none());
        let profile = fake_profile();

        let delivery = delivery_with(vec![
            Attachment::base64("###".to_string())
                .id("p1".to_string())
                .finalize(),
        ]);
        let out = MessagePickup {}
            ._handle_delivery(&atm, &profile, &delivery)
            .await
            .expect("drain must not error without an unprocessable channel");
        assert!(out.is_empty());
    }

    /// A did:peer:2 with Ed25519 (V, #key-1) + X25519 (E, #key-2); returns the
    /// DID and the Ed25519 *signing* secret keyed at `#key-1`.
    fn peer_with_ed25519() -> (String, Secret) {
        let ed = Secret::generate_ed25519(Some("t"), None);
        let ed_mb = ed.get_public_keymultibase().unwrap();
        let x = Secret::generate_x25519(Some("t"), None).unwrap();
        let x_mb = x.get_public_keymultibase().unwrap();
        let keys = vec![
            PeerCreateKey::from_multibase(PeerKeyPurpose::Verification, ed_mb),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, x_mb),
        ];
        let (did, _) = DID::generate_peer(&keys, None).unwrap();
        let did = did.to_string();
        let mut ed = ed;
        ed.id = format!("{did}#key-1");
        (did, ed)
    }

    /// Regression: a message with an **invalid signature** is a *deterministic*
    /// failure (it fails verification identically on every redelivery), so the
    /// drain must **delete** it, not leave it queued to loop forever. A
    /// transiently unresolvable signer DID would instead be left queued — the
    /// distinction the [`ATMError::VerificationFailed`] variant draws.
    ///
    /// The signature is verified during layer unwrapping, *before* the wrapping
    /// allow-list runs, so the policy here accepts `SignedPlaintext` to prove
    /// the purge is driven by the bad signature and not a wrapping rejection.
    /// Observed via the unprocessable-message channel: the "left queued for
    /// retry" path does **not** report, so a report proves the delete path ran.
    #[tokio::test]
    async fn invalid_signature_is_purged_not_left_queued() {
        use crate::config::{MessageWrappingType, UnpackPolicy};

        let (signer_did, ed) = peer_with_ed25519();

        // Accept signed-only so the only possible failure is the bad signature.
        let config = ATMConfig::builder()
            .with_unprocessable_message_channel(16)
            .with_unpack_policy(UnpackPolicy {
                expected: vec![MessageWrappingType::SignedPlaintext],
                validate_addressing_consistency: false,
                max_signatures: 5,
                max_recipients: 100,
            })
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
        let profile = fake_profile();

        // Sign a plaintext, then corrupt the signature bytes.
        let msg = DcMessage::build(
            "evil-sig".to_string(),
            "example/v1".to_string(),
            json!({"x": 1}),
        )
        .from(signer_did.clone())
        .to("did:example:recipient".to_string())
        .finalize();
        let plaintext = serde_json::to_string(&msg).unwrap();
        let ed_priv: [u8; 32] = ed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{signer_did}#key-1"),
                private: &ed_priv,
            }],
        )
        .unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&signed).unwrap();
        let sig = v["signatures"][0]["signature"]
            .as_str()
            .unwrap()
            .to_string();
        let first = sig.chars().next().unwrap();
        let repl = if first == 'A' { 'B' } else { 'A' };
        let corrupted: String = std::iter::once(repl).chain(sig.chars().skip(1)).collect();
        v["signatures"][0]["signature"] = serde_json::Value::String(corrupted);
        let tampered = serde_json::to_string(&v).unwrap();

        let attachment = Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode(tampered.as_bytes()))
            .id("bad-sig".to_string())
            .finalize();

        let out = MessagePickup {}
            ._handle_delivery(&atm, &profile, &delivery_with(vec![attachment]))
            .await
            .expect("drain must not error");
        assert!(
            out.is_empty(),
            "an invalid-signature message is not surfaced"
        );

        // A report proves the deterministic-delete path ran; the
        // "left queued for retry" path emits nothing.
        let p = rx
            .try_recv()
            .expect("an invalid signature must be purged (reported), not left queued");
        assert_eq!(p.attachment_id.as_deref(), Some("bad-sig"));
        assert!(
            p.reason.contains("Verification failed"),
            "reason should name the verification failure, got: {}",
            p.reason
        );
        assert!(rx.try_recv().is_err(), "exactly one unprocessable event");
    }

    /// The TSP-aware frames drain reports unprocessable messages on the channel
    /// too: an unprocessable attachment is yielded as `(None, id)` for the caller
    /// to ack *and* broadcast on the channel, while a valid message is delivered
    /// as a `DidComm` frame and never reported.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn frames_drain_reports_unprocessable_on_the_channel() {
        let (sender_did, sender_x) = peer_with_x25519();
        let (recipient_did, recipient_x) = peer_with_x25519();

        let config = ATMConfig::builder()
            .with_unprocessable_message_channel(16)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        tdk.secrets_resolver().insert(recipient_x.clone()).await;
        let atm = ATM::new(config, tdk).await.unwrap();
        let mut rx = atm
            .get_unprocessable_message_channel()
            .expect("unprocessable channel");

        let good = Attachment::base64(authcrypt_b64(
            &sender_did,
            &sender_x,
            &recipient_did,
            &recipient_x,
            "m1",
        ))
        .id("good-1".to_string())
        .finalize();
        let plaintext = DcMessage::build(
            "evil".to_string(),
            "example/v1".to_string(),
            json!({"x": 1}),
        )
        .from(sender_did.clone())
        .to(recipient_did.clone())
        .finalize();
        let rejected = Attachment::base64(
            BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_string(&plaintext).unwrap().as_bytes()),
        )
        .id("rejected-1".to_string())
        .finalize();

        let out = MessagePickup {}
            ._handle_delivery_frames(&atm, &fake_profile(), &delivery_with(vec![good, rejected]))
            .await
            .expect("frames drain must not error");

        // Good delivered as a frame; the unprocessable one yielded as (None, id).
        assert_eq!(out.len(), 2);
        assert!(out.iter().any(|(f, id)| id == "good-1" && f.is_some()));
        assert!(out.iter().any(|(f, id)| id == "rejected-1" && f.is_none()));

        // VTI-49: the delivered message keeps its sender's id — what a reply
        // threads to — while the mediator's id ("good-1") is the one returned
        // to ack it.
        let delivered = out
            .iter()
            .find_map(|(f, id)| match f {
                Some(InboundFrame::DidComm(m, _)) if id == "good-1" => Some(m.id.clone()),
                _ => None,
            })
            .expect("the good attachment is a DIDComm frame");
        assert_eq!(delivered, "m1");

        // The unprocessable frame is also reported on the channel.
        let p = rx
            .try_recv()
            .expect("the unprocessable frame should be reported");
        assert_eq!(p.attachment_id.as_deref(), Some("rejected-1"));
        assert!(!p.raw.is_empty(), "the raw payload is retained");
        assert!(
            rx.try_recv().is_err(),
            "only the unprocessable frame is reported, not the valid one"
        );
    }

    /// #1148: the two drains share one classifier, so on the same batch they
    /// surface the same DIDComm messages under the same ack ids and reject the
    /// same attachments. They differ only where intended: the frames drain
    /// surfaces a TSP frame and yields rejects as `(None, id)` for the caller
    /// to ack, while the DIDComm-only drain reports the TSP frame and purges
    /// rejects itself.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn both_drains_classify_a_batch_alike() {
        let (sender_did, sender_x) = peer_with_x25519();
        let (recipient_did, recipient_x) = peer_with_x25519();
        let config = ATMConfig::builder()
            .with_unprocessable_message_channel(32)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        tdk.secrets_resolver().insert(recipient_x.clone()).await;
        let atm = ATM::new(config, tdk).await.unwrap();
        let mut rx = atm.get_unprocessable_message_channel().unwrap();
        let profile = fake_profile();

        let good = |id: &str, msg_id: &str| {
            Attachment::base64(authcrypt_b64(
                &sender_did,
                &sender_x,
                &recipient_did,
                &recipient_x,
                msg_id,
            ))
            .id(id.to_string())
            .finalize()
        };
        let plaintext = DcMessage::build("evil".to_string(), "example/v1".to_string(), json!({}))
            .from(sender_did.clone())
            .to(recipient_did.clone())
            .finalize();
        let tsp_stored = BASE64_URL_SAFE_NO_PAD.encode([crate::tsp_wire::TSP_MAGIC_BYTE, 1, 2, 3]);
        let delivery = delivery_with(vec![
            good("good-1", "m1"),
            Attachment::base64("!!!".to_string())
                .id("bad-base64".to_string())
                .finalize(),
            Attachment::json(json!({"x": 1}))
                .id("unsupported".to_string())
                .finalize(),
            Attachment::base64(
                BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_string(&plaintext).unwrap()),
            )
            .id("rejected".to_string())
            .finalize(),
            Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode(&tsp_stored))
                .id("tsp-1".to_string())
                .finalize(),
            good("good-2", "m2"),
        ]);
        let drain_reports = |rx: &mut tokio::sync::broadcast::Receiver<UnprocessableMessage>| {
            let mut ids = Vec::new();
            while let Ok(p) = rx.try_recv() {
                ids.push(p.attachment_id.unwrap());
            }
            ids.sort();
            ids
        };

        let frames = MessagePickup {}
            ._handle_delivery_frames(&atm, &profile, &delivery)
            .await
            .unwrap();
        let frame_reports = drain_reports(&mut rx);
        let didcomm = MessagePickup {}
            ._handle_delivery(&atm, &profile, &delivery)
            .await
            .unwrap();
        let didcomm_reports = drain_reports(&mut rx);

        let mut from_frames: Vec<(String, String)> = Vec::new();
        let mut rejected: Vec<String> = Vec::new();
        let mut tsp: Vec<(String, String)> = Vec::new();
        for (frame, id) in frames {
            match frame {
                Some(InboundFrame::DidComm(m, u)) => {
                    assert_eq!(u.sha256_hash, id, "one ack id per message");
                    from_frames.push((m.id.clone(), id));
                }
                Some(InboundFrame::Tsp(f)) => tsp.push((*f, id)),
                None => rejected.push(id),
            }
        }
        let from_didcomm: Vec<(String, String)> = didcomm
            .into_iter()
            .map(|(m, u)| (m.id, u.sha256_hash))
            .collect();
        assert_eq!(from_frames, from_didcomm);
        assert_eq!(
            from_didcomm,
            vec![
                ("m1".to_string(), "good-1".to_string()),
                ("m2".to_string(), "good-2".to_string())
            ]
        );

        assert_eq!(tsp, vec![(tsp_stored, "tsp-1".to_string())]);
        rejected.sort();
        assert_eq!(rejected, ["bad-base64", "rejected", "unsupported"]);
        assert_eq!(frame_reports, rejected);
        assert_eq!(
            didcomm_reports,
            ["bad-base64", "rejected", "tsp-1", "unsupported"]
        );
    }

    /// The classified drain tells a permanent reject (ack it) from a failure
    /// that may clear (leave it queued): a message for a key this agent does
    /// not hold yet is `Retry` and is not reported, while malformed and
    /// policy-rejected attachments are `Reject` and reported. The frames drain
    /// yields the rejects as `(None, id)`, and leaves the other out.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn the_classified_drain_leaves_transient_failures_queued() {
        let (sender_did, sender_x) = peer_with_x25519();
        let (recipient_did, recipient_x) = peer_with_x25519();
        let (other_did, other_x) = peer_with_x25519();
        let config = ATMConfig::builder()
            .with_unprocessable_message_channel(32)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        tdk.secrets_resolver().insert(recipient_x.clone()).await;
        let atm = ATM::new(config, tdk).await.unwrap();
        let mut rx = atm.get_unprocessable_message_channel().unwrap();
        // An identity of ours whose key is not loaded.
        let other = ATMProfile::new(&atm, None, other_did.clone(), None)
            .await
            .unwrap();
        atm.profile_add(&other, false).await.unwrap();

        let plaintext = DcMessage::build("evil".to_string(), "example/v1".to_string(), json!({}))
            .from(sender_did.clone())
            .to(recipient_did.clone())
            .finalize();
        let delivery = delivery_with(vec![
            Attachment::base64(authcrypt_b64(
                &sender_did,
                &sender_x,
                &recipient_did,
                &recipient_x,
                "m1",
            ))
            .id("good".to_string())
            .finalize(),
            // Encrypted to a key of ours not loaded here: unpack fails, but
            // not permanently (the secret may yet be loaded).
            Attachment::base64(authcrypt_b64(
                &sender_did,
                &sender_x,
                &other_did,
                &other_x,
                "m2",
            ))
            .id("transient".to_string())
            .finalize(),
            Attachment::base64("!!!".to_string())
                .id("bad-base64".to_string())
                .finalize(),
            Attachment::base64(
                BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_string(&plaintext).unwrap()),
            )
            .id("rejected".to_string())
            .finalize(),
        ]);

        let out = MessagePickup {}
            ._handle_delivery_classified(&atm, &fake_profile(), &delivery)
            .await;
        let summary: Vec<(&str, &str)> = out
            .iter()
            .map(|(o, id)| {
                let kind = match o {
                    DeliveryOutcome::Frame(InboundFrame::DidComm(..)) => "didcomm",
                    DeliveryOutcome::Frame(_) => "frame",
                    DeliveryOutcome::Reject => "reject",
                    DeliveryOutcome::Retry => "retry",
                };
                (id.as_str(), kind)
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("good", "didcomm"),
                ("transient", "retry"),
                ("bad-base64", "reject"),
                ("rejected", "reject"),
            ]
        );
        let mut reported = Vec::new();
        while let Ok(p) = rx.try_recv() {
            reported.push(p.attachment_id.unwrap());
        }
        assert_eq!(
            reported,
            ["bad-base64", "rejected"],
            "a retry is not reported"
        );

        // The frames drain has no way to say "retry", so it leaves that one out.
        let frames = MessagePickup {}
            ._handle_delivery_frames(&atm, &fake_profile(), &delivery)
            .await
            .unwrap();
        let none: Vec<&str> = frames
            .iter()
            .filter(|(f, _)| f.is_none())
            .map(|(_, id)| id.as_str())
            .collect();
        assert_eq!(none, ["bad-base64", "rejected"]);
    }

    /// `InboundFrame::ack_id` is the mediator's id: the unpack hash for
    /// DIDComm, sha256 of the stored frame for TSP.
    #[test]
    fn inbound_frame_ack_ids() {
        let WebSocketResponses::MessageReceived(msg, meta) = received("x") else {
            unreachable!()
        };
        assert_eq!(InboundFrame::DidComm(msg, meta).ack_id(), "hash-x");
        let stored = "-EABframe".to_string();
        assert_eq!(
            InboundFrame::Tsp(Box::new(stored.clone())).ack_id(),
            sha256::digest(stored.as_str())
        );
    }

    /// The multiplexed live stream hands a TSP frame over with the id to ack
    /// it by, so a consumer pulling with `auto_delete = false` can ack it after
    /// handling.
    #[tokio::test]
    async fn a_live_tsp_frame_carries_its_ack_id() {
        let (_, secret) = peer_with_x25519();
        let atm = atm_with_secret(secret).await;
        let (tx, mut rx) = mpsc::channel(8);
        let profile = profile_with_ws("did:peer:fake", "did:peer:fake-mediator", tx);
        let transport = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                if let WebSocketCommands::Next(_, sender) = cmd {
                    let _ = sender.send(WebSocketResponses::PackedMessageReceived(Box::new(
                        "-EABframe".to_string(),
                    )));
                }
            }
        });

        let frame = atm
            .message_pickup()
            .live_stream_next_frame(&profile, Some(Duration::from_secs(10)), false)
            .await
            .unwrap()
            .expect("the frame is returned");
        assert!(matches!(frame, InboundFrame::Tsp(_)));
        assert_eq!(frame.ack_id(), sha256::digest("-EABframe"));
        transport.abort();
    }

    // ── live stream / request helpers against a stand-in websocket task ────

    /// A profile whose mediator has a websocket "running": `tx` is the
    /// command channel a test drives in place of the transport task.
    fn profile_with_ws(
        did: &str,
        mediator_did: &str,
        tx: mpsc::Sender<WebSocketCommands>,
    ) -> Arc<ATMProfile> {
        use crate::profiles::Mediator;
        use std::sync::atomic::AtomicU32;
        use tokio::sync::RwLock;
        let mediator = Mediator {
            did: mediator_did.to_string(),
            rest_endpoint: None,
            websocket_endpoint: Some("ws://127.0.0.1:1/".to_string()),
            ws_channel_tx: RwLock::new(Some(tx)),
            ws_conn_state_rx: RwLock::new(None),
            ws_receive_health_rx: RwLock::new(None),
            mux: RwLock::new(None),
            tx_uuid: AtomicU32::new(0),
        };
        Arc::new(ATMProfile {
            inner: Arc::new(ATMProfileInner {
                did: did.to_string(),
                alias: "ws-test".to_string(),
                mediator: Arc::new(Some(mediator)),
            }),
        })
    }

    fn received(id: &str) -> WebSocketResponses {
        let msg = DcMessage::build(id.to_string(), "example/v1".to_string(), json!({})).finalize();
        let meta = UnpackMetadata {
            sha256_hash: format!("hash-{id}"),
            ..Default::default()
        };
        WebSocketResponses::MessageReceived(Box::new(msg), Box::new(meta))
    }

    /// A message the transport has handed over is returned even when its
    /// auto-delete cannot be queued (#1008). It used to be turned into an
    /// error carrying neither the message nor its id.
    #[tokio::test]
    async fn a_received_message_survives_a_delete_that_cannot_be_queued() {
        let (_, secret) = peer_with_x25519();
        let atm = atm_with_secret(secret).await;
        let (tx, mut rx) = mpsc::channel(8);
        let profile = profile_with_ws("did:peer:fake", "did:peer:fake-mediator", tx);

        // Stop the deletion handler and fill its queue: every delete now fails.
        atm.graceful_shutdown().await;
        while atm.try_delete_message_background(&profile, "filler") {}
        assert!(
            atm.delete_message_background(&profile, "probe")
                .await
                .is_err(),
            "precondition: deletes cannot be queued"
        );

        // Stand-in transport: answer each request with a message.
        let transport = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    WebSocketCommands::Next(_, sender) => {
                        let _ = sender.send(received("next"));
                    }
                    WebSocketCommands::GetMessage(id, sender) => {
                        let _ = sender.send(received(&id));
                    }
                    _ => {}
                }
            }
        });

        let wait = Some(Duration::from_secs(10));
        let (msg, meta) = atm
            .message_pickup()
            .live_stream_next(&profile, wait, true)
            .await
            .expect("a delete that cannot be queued must not fail the receive")
            .expect("the message is returned");
        assert_eq!(msg.id, "next");
        assert_eq!(meta.sha256_hash, "hash-next");

        let frame = atm
            .message_pickup()
            .live_stream_next_frame(&profile, wait, true)
            .await
            .expect("nor fail live_stream_next_frame");
        assert!(matches!(frame, Some(InboundFrame::DidComm(..))));

        let (got, _) = atm
            .message_pickup()
            .live_stream_get(&profile, "wanted", wait, true)
            .await
            .expect("nor fail live_stream_get")
            .expect("the wanted message is returned");
        assert_eq!(got.id, "wanted");

        transport.abort();
    }

    /// A status or delivery request sent with `wait_for_response = false`
    /// returns nothing once it is sent, rather than an error (#1009).
    #[tokio::test]
    async fn requests_sent_without_waiting_return_nothing_not_an_error() {
        let (profile_did, profile_x) = peer_with_x25519();
        let (mediator_did, _) = peer_with_x25519();
        let atm = atm_with_secret(profile_x).await;
        let (tx, mut rx) = mpsc::channel(8);
        let profile = profile_with_ws(&profile_did, &mediator_did, tx);

        // Stand-in transport: confirm every write, and count them.
        let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = written.clone();
        let transport = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                if let WebSocketCommands::SendMessage(_, reply) = cmd {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = reply.send(Ok(()));
                }
            }
        });

        let status = atm
            .message_pickup()
            .send_status_request(&profile, false, None)
            .await
            .expect("a sent status request is not an error");
        assert!(status.is_none());

        let delivered = atm
            .message_pickup()
            .send_delivery_request(&profile, Some(5), false)
            .await
            .expect("a sent delivery request is not an error");
        assert!(delivered.is_empty());

        #[cfg(feature = "tsp")]
        {
            let frames = atm
                .message_pickup()
                .send_delivery_request_frames(&profile, Some(5), false)
                .await
                .expect("nor is a sent frames delivery request");
            assert!(frames.is_empty());
        }

        let expected = if cfg!(feature = "tsp") { 3 } else { 2 };
        assert_eq!(
            written.load(std::sync::atomic::Ordering::SeqCst),
            expected,
            "each request was actually written"
        );
        transport.abort();
        atm.graceful_shutdown().await;
    }

    /// `send_status_request`'s `wait` bounds the wait for the reply (#1009);
    /// it used to be ignored in favour of a fixed 10 seconds.
    #[tokio::test]
    async fn the_status_request_wait_is_honoured() {
        let (profile_did, profile_x) = peer_with_x25519();
        let (mediator_did, _) = peer_with_x25519();
        let atm = atm_with_secret(profile_x).await;
        let (tx, mut rx) = mpsc::channel(8);
        let profile = profile_with_ws(&profile_did, &mediator_did, tx);

        // Confirms the write; never answers.
        let transport = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                if let WebSocketCommands::SendMessage(_, reply) = cmd {
                    let _ = reply.send(Ok(()));
                }
            }
        });

        let started = std::time::Instant::now();
        let result = atm
            .message_pickup()
            .send_status_request(&profile, true, Some(Duration::from_millis(300)))
            .await;
        assert!(result.is_err(), "no reply arrives");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the caller's wait is used, not the default 10s: {:?}",
            started.elapsed()
        );
        transport.abort();
        atm.graceful_shutdown().await;
    }

    // ── `await_next`: a frame handed over as the wait runs out ──────────────

    fn frame(n: usize) -> WebSocketResponses {
        WebSocketResponses::PackedMessageReceived(Box::new(format!("frame-{n}")))
    }

    /// A frame already handed over when the wait runs out is returned, not
    /// dropped with the receiver, and the request is not cancelled — the
    /// websocket task has already retired it.
    #[tokio::test]
    async fn a_frame_ready_when_the_wait_runs_out_is_kept() {
        for n in 0..200 {
            let (ws_tx, mut ws_rx) = mpsc::channel(4);
            let (tx, rx) = oneshot::channel();
            assert!(tx.send(frame(n)).is_ok());

            let got = await_next(
                &ws_tx,
                rx,
                Some(Duration::ZERO),
                WebSocketCommands::CancelNext(1),
            )
            .await
            .expect("no transport error");

            assert!(
                matches!(got, Some(Ok(WebSocketResponses::PackedMessageReceived(ref m))) if **m == format!("frame-{n}")),
                "iteration {n}: a frame handed over before the timeout was lost"
            );
            assert!(
                ws_rx.try_recv().is_err(),
                "a retired request is not cancelled"
            );
        }
    }

    /// Under a real race between the hand-over and the timeout, every frame
    /// ends up somewhere: either the waiter returns it, or the hand-over fails
    /// and the websocket task gets it back to re-home. A hand-over that
    /// succeeds while the waiter returns `None` is a lost frame.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hand_over_racing_the_timeout_is_never_lost() {
        let wait = Duration::from_micros(500);
        for n in 0..500 {
            let (ws_tx, _ws_rx) = mpsc::channel(4);
            let (tx, rx) = oneshot::channel();
            let sender = tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                tx.send(frame(n)).is_ok()
            });

            let got = await_next(&ws_tx, rx, Some(wait), WebSocketCommands::CancelNext(1))
                .await
                .expect("no transport error");
            let accepted = sender.await.expect("sender task");

            assert_eq!(
                accepted,
                got.is_some(),
                "iteration {n}: hand-over accepted={accepted} but the waiter returned {}",
                if got.is_some() {
                    "the frame"
                } else {
                    "nothing"
                }
            );
        }
    }

    /// A drain from an empty document cache reads what a slow host's document
    /// is needed for, in order, and waits no longer than that can help.
    #[tokio::test(start_paused = true)]
    async fn a_drain_waits_a_while_for_the_documents_of_senders() {
        use crate::messages::sender_documents::tests::{Answer, Hosts, Sender, receiver};
        let second = Duration::from_secs(1);
        let hosts = Hosts::default();
        let to = receiver(&hosts).await;
        let slow = Sender::new("did:web:slow.example");
        let quick = Sender::new("did:web:quick.org");
        let absent = Sender::new("did:web:absent.net");
        let failing = Sender::new("did:web:failing.net");
        hosts.publish(&slow, 12 * second);
        hosts.publish(&quick, second);
        hosts.answer(&failing.did, second, Answer::Failure);
        let drain = async |frames: Vec<String>| {
            let began = Instant::now();
            let queue = FakeQueue::new(frames, true);
            let settled = MessagePickup {}
                .drain(&to.atm, &to.profile, Some(10), &queue, Reader::Messages)
                .await
                .unwrap();
            let read = messages_of(settled).into_iter().map(|(m, _)| m.id);
            (read.collect::<Vec<_>>(), began.elapsed())
        };
        let frames = vec![
            slow.didcomm(&to, "1"),
            quick.didcomm(&to, "2"),
            slow.didcomm(&to, "3"),
        ];
        let (read, took) = drain(frames).await;
        assert_eq!(read, ["1", "2", "3"]);
        assert!(took < 13 * second, "{took:?}");

        let frames = vec![absent.didcomm(&to, "4"), quick.didcomm(&to, "5")];
        let (read, took) = drain(frames).await;
        assert_eq!(read, ["5"]);
        assert!(took <= DOCUMENTS_WAIT, "{took:?}");

        // Nothing is under way for this one after its look-up failed.
        let frames = vec![failing.didcomm(&to, "6")];
        let (read, took) = drain(frames).await;
        assert!(read.is_empty() && took < 3 * second, "{took:?}");
        // Nor for the next, as it is not looked up again so soon.
        let frames = vec![failing.didcomm(&to, "7")];
        let (read, took) = drain(frames).await;
        assert!(read.is_empty() && took < second, "{took:?}");
    }
}
