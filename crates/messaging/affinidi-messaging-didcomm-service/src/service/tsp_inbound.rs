//! One path for inbound TSP frames, used by the live stream and by the offline
//! drain: decode, take a place in the [`UnpackQueue`], unpack and record, and
//! only then take a handler permit and run the handler.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use affinidi_messaging_sdk::ATM;
use affinidi_messaging_sdk::errors::ATMError;
use affinidi_messaging_sdk::profiles::ATMProfile;
use affinidi_messaging_sdk::protocols::tsp::InboundTsp;
use affinidi_tsp::message::control::{ControlMessage, ControlType};
use tokio::sync::{Semaphore, oneshot};
use tracing::{debug, warn};

use super::inflight::Claim;
use super::listener::{AckConn, Listener};
use super::poison::{Disposition, Interrupted, isolate};
use super::unpack_queue::{Place, UnpackQueue};
use crate::handler::{HandlerContext, TspHandler};
use crate::utils::new_message_id;

/// How long unpacking one frame may take, with recording a control message.
/// Past it the frame is left queued, like one whose sender did not resolve.
const UNPACK_LIMIT: Duration = Duration::from_secs(60);

/// What a listener needs to take in TSP frames on one connection.
#[derive(Clone)]
pub(crate) struct TspInbound {
    pub listener_id: String,
    pub handler: Arc<dyn TspHandler>,
    pub conn: AckConn,
    pub queue: Arc<UnpackQueue>,
    pub permits: Arc<Semaphore>,
    /// Set for the offline drain, which runs one sender's handlers one at a
    /// time, in order. The live stream runs them side by side.
    pub in_turn: Option<HandlerTurns>,
}

/// Which handler of each sender runs last, so that the next one waits for it.
#[derive(Clone, Default)]
pub(crate) struct HandlerTurns(Arc<Mutex<HashMap<String, oneshot::Receiver<()>>>>);

/// A handler's turn. Dropping it lets the sender's next handler run, also when
/// the task that holds it panics or is aborted.
struct Turn {
    prev: Option<oneshot::Receiver<()>>,
    _done: oneshot::Sender<()>,
}

impl HandlerTurns {
    /// The next turn of `sender`. Does not wait; [`Turn::comes`] does.
    fn next(&self, sender: &str) -> Turn {
        let mut last = self.0.lock().unwrap_or_else(|p| p.into_inner());
        // Drop the senders whose handlers are all done.
        last.retain(|_, tail| matches!(tail.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        let (done, tail) = oneshot::channel();
        Turn {
            prev: last.insert(sender.to_string(), tail),
            _done: done,
        }
    }
}

impl Turn {
    async fn comes(&mut self) {
        if let Some(prev) = self.prev.take() {
            // An error is the turn before this one being dropped: it is over.
            let _ = prev.await;
        }
    }
}

/// What becomes of a frame offered to [`TspInbound::admit`].
pub(crate) enum Admitted {
    /// It can never be handled: ack it.
    Undecodable(Claim),
    /// Not now. Its claim is released, and it stays queued.
    Left,
    /// Run this on a task of its own. It handles and settles the frame, and
    /// yields whether the frame was acked.
    Work(Pin<Box<dyn Future<Output = bool> + Send>>),
}

/// A frame once it is unpacked.
enum Unpacked {
    /// It failed for a reason that may clear.
    Retry,
    /// Nothing is left to do for it: refused for good, or not for a handler.
    Done,
    Application {
        payload: Vec<u8>,
        sender: String,
    },
    Control {
        control: Box<ControlMessage>,
        sender: String,
        thread_digest: [u8; 32],
    },
}

impl Unpacked {
    /// The sender of a frame that goes to a handler.
    fn sender(&self) -> Option<&str> {
        match self {
            Self::Application { sender, .. } | Self::Control { sender, .. } => Some(sender),
            Self::Retry | Self::Done => None,
        }
    }
}

impl TspInbound {
    /// Decode a frame and find it a place. Does not wait.
    pub(crate) fn admit(&self, claim: Claim, packed: String) -> Admitted {
        let alias = &self.conn.profile.inner.alias;
        // The pickup socket and the drain hand out the stored form, the qb64
        // text of the frame. `decode` is base64url plus a check of the TSP
        // magic bytes: a pure function of the bytes the mediator holds, so a
        // failure is permanent. The frame is acked so it stops being
        // redelivered, and reported on the unprocessable-message channel with
        // its raw body, so the loss is observable and the frame recoverable.
        let qb2 = match self.conn.atm.tsp().decode(&packed) {
            Ok(bytes) => bytes,
            Err(e) => {
                warn!(
                    profile = %alias,
                    error = %e,
                    "Failed to decode TSP frame; dropping (acked) and reporting it as unprocessable"
                );
                self.conn.atm.report_unprocessable(
                    Some(claim.id().to_string()),
                    packed,
                    format!("TSP frame could not be decoded: {e}"),
                );
                return Admitted::Undecodable(claim);
            }
        };
        self.offer(claim, qb2.into())
    }

    /// Find a decoded frame a place. Does not wait. A frame that is left queued
    /// is kept as a copy too, for the drain to offer again.
    pub(crate) fn offer(&self, claim: Claim, qb2: Arc<[u8]>) -> Admitted {
        // A frame whose envelope does not parse is refused by the unpack
        // without asking anybody, so it needs no place.
        let place = match affinidi_tsp::MetaEnvelope::parse(&qb2) {
            Ok(meta) => match self.queue.enter_frame(&meta.sender, claim.id(), &qb2) {
                Some(place) => Some((place, meta.sender)),
                None => {
                    debug!(
                        profile = %self.conn.profile.inner.alias,
                        "TSP frame left queued for a later sync"
                    );
                    return Admitted::Left;
                }
            },
            Err(_) => None,
        };
        Admitted::Work(Box::pin(self.clone().process(claim, qb2, place)))
    }

    async fn process(self, claim: Claim, qb2: Arc<[u8]>, place: Option<(Place, String)>) -> bool {
        let (place, sender) = place.unzip();
        let disposition = self.handle(claim.id(), qb2.clone(), place).await;
        // Before the claim is released, so that nobody takes the frame up while
        // its copy is out of date.
        match (&disposition, sender) {
            (Disposition::Leave, Some(sender)) => self.queue.keep(&sender, claim.id(), &qb2),
            _ => self.queue.drop_copy(claim.id()),
        }
        Listener::settle(&self.conn, claim, disposition).await
    }

    async fn handle(&self, id: &str, qb2: Arc<[u8]>, mut place: Option<Place>) -> Disposition {
        let (atm, profile) = (self.conn.atm.clone(), self.conn.profile.clone());
        let ours = match place.as_mut() {
            Some(place) => place.turn().await,
            None => true,
        };
        let unpacked = if ours {
            let qb2 = qb2.clone();
            isolate(
                UNPACK_LIMIT,
                async move { unpack(&atm, &profile, &qb2).await },
            )
            .await
        } else {
            debug!(
                profile = %self.conn.profile.inner.alias,
                "An earlier TSP frame from this sender is still to come; this one is left queued"
            );
            Ok(Unpacked::Retry)
        };
        // The place is given up here, before the handler runs, so the sender's
        // next frame goes ahead and the room is free again.
        let (unpacked, disposition) = match unpacked {
            Ok(Unpacked::Retry) => (None, Disposition::Leave),
            Ok(Unpacked::Done) => (None, Disposition::Ack),
            Ok(unpacked) => (Some(unpacked), Disposition::Ack),
            Err(Interrupted::TimedOut) => {
                warn!(
                    profile = %self.conn.profile.inner.alias,
                    limit_secs = UNPACK_LIMIT.as_secs(),
                    "Unpacking an inbound TSP frame took too long; left queued for a later retry"
                );
                (None, Disposition::Leave)
            }
            Err(Interrupted::Panicked) => {
                (None, self.conn.guard.failed(id, "unpacking it panicked"))
            }
            Err(Interrupted::Cancelled) => (
                None,
                self.conn.guard.failed(id, "unpacking it was cancelled"),
            ),
        };
        // Taken while the frame still has its place, so in the order in which
        // the sender's frames are unpacked.
        let turn = match (&self.in_turn, unpacked.as_ref().and_then(Unpacked::sender)) {
            (Some(turns), Some(sender)) => Some(turns.next(sender)),
            _ => None,
        };
        if let Some(place) = place {
            if disposition == Disposition::Leave {
                place.leave_frame(&qb2);
            } else if matches!(unpacked, Some(Unpacked::Application { .. })) {
                place.admitted();
            } else if matches!(&unpacked, Some(Unpacked::Control { control, .. })
                if control.control_type == ControlType::RelationshipCancel)
            {
                place.cancelled();
            }
        }
        let Some(unpacked) = unpacked else {
            return disposition;
        };
        self.run_handler(id, unpacked, turn).await
    }

    /// Run the handler for an unpacked frame when its turn comes, if it has
    /// one, and there is a permit. It waits for its turn without a permit.
    async fn run_handler(
        &self,
        id: &str,
        unpacked: Unpacked,
        mut turn: Option<Turn>,
    ) -> Disposition {
        if let Some(turn) = turn.as_mut() {
            turn.comes().await;
        }
        let Ok(_permit) = self.permits.clone().acquire_owned().await else {
            return Disposition::Leave;
        };
        let this = self.clone();
        self.conn
            .guard
            .run(id, async move {
                this.dispatch(unpacked).await;
                true
            })
            .await
    }

    /// Hand an unpacked frame to the handler and send its reply.
    async fn dispatch(&self, unpacked: Unpacked) {
        let (atm, profile) = (&self.conn.atm, &self.conn.profile);
        let ctx = |sender: &str, message_id: String, thread_id: String| HandlerContext {
            listener_id: self.listener_id.clone(),
            atm: atm.clone(),
            profile: profile.clone(),
            sender_did: Some(sender.to_string()),
            message_id,
            thread_id,
            parent_thread_id: None,
        };
        match unpacked {
            Unpacked::Application { payload, sender } => {
                // A TSP frame carries no DIDComm thread/message id; synthesize
                // one so handlers and logs have a stable id.
                let ctx = ctx(&sender, new_message_id(), String::new());
                match self.handler.handle(ctx, payload, sender.clone()).await {
                    Ok(Some(response)) => {
                        if let Err(e) =
                            Listener::send_tsp_reply(atm, profile, &sender, &response).await
                        {
                            warn!(profile = %profile.inner.alias, error = %e, "Failed to send TSP reply");
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!(profile = %profile.inner.alias, error = %e, "Unhandled TSP handler error");
                    }
                }
            }
            Unpacked::Control {
                control,
                sender,
                thread_digest,
            } => {
                // A TSP control message carries no DIDComm ids; its thread
                // digest is the stable one.
                let id = control_message_id(&thread_digest);
                let ctx = ctx(&sender, id.clone(), id);
                self.handler
                    .handle_control(ctx, *control, sender, thread_digest)
                    .await;
            }
            Unpacked::Retry | Unpacked::Done => {}
        }
    }
}

/// Unpack a frame and record it if it is a control message.
///
/// A control message and an application message are indistinguishable until
/// opened — the kind lives in the encrypted payload, not the envelope — so
/// unpack once and branch on what comes back.
async fn unpack(atm: &ATM, profile: &Arc<ATMProfile>, qb2: &[u8]) -> Unpacked {
    let alias = &profile.inner.alias;
    let inbound = match atm.tsp().unpack_message(profile, qb2).await {
        Ok(inbound) => inbound,
        // A failure that may clear — the sender's DID did not resolve, its key
        // state is not confirmed after a silence (Rev 3 §7.4.2) because a
        // refresh failed, or the relationship store did not answer. The frame
        // may well be valid, so it is not acked: it stays queued at the
        // mediator and the next offline sync offers it again.
        Err(e) if may_clear(&e) => {
            warn!(
                profile = %alias,
                error = %e,
                "Could not unpack an inbound TSP frame yet; left queued for a later retry"
            );
            return Unpacked::Retry;
        }
        Err(e) => {
            // Includes an application message the relationship gate discarded
            // (§7.2.2) — the one case where a peer's data is lost.
            warn!(
                profile = %alias,
                error = %e,
                "Dropped an inbound TSP frame: it could not be unpacked"
            );
            return Unpacked::Done;
        }
    };
    match inbound {
        InboundTsp::Application { payload, sender } => Unpacked::Application { payload, sender },
        // §9.4: "The receiver SHOULD silently discard padding messages."
        // Logged at debug and dropped — it is normal traffic whose whole
        // purpose is to carry nothing, so anything louder would turn the
        // countermeasure into noise in the operator's log.
        InboundTsp::Padding { sender } => {
            debug!(profile = %alias, from = %sender, "Discarded a TSP padding message");
            Unpacked::Done
        }
        // Carried like an application message but labelled as control for the
        // layer above. This service has no upper layer of its own to hand it
        // to, so it is dropped rather than passed off as user data — which is
        // what would happen if the label were ignored.
        InboundTsp::UpperLayerControl { sender, .. } => {
            debug!(
                profile = %alias,
                from = %sender,
                "Ignored an upper-layer TSP control message (XCTL); this service has no upper \
                 layer to route it to"
            );
            Unpacked::Done
        }
        InboundTsp::Control {
            control,
            sender,
            thread_digest,
        } => {
            // Record it, and stop. Recording an invite is what admits the
            // application messages that follow it (§7.2.2 with §3.6), so a
            // service that did not would gate itself into silence.
            //
            // It is recorded but not answered. Whether to accept a relationship
            // an invite proposes is the application's decision, not the
            // framework's — so the invite is surfaced to the handler, which may
            // call `accept_relationship` with the digest carried here.
            match atm
                .tsp()
                .record_incoming_control(profile, &sender, &control)
                .await
            {
                Ok(incoming) => {
                    debug!(
                        profile = %alias,
                        sender = %sender,
                        state = ?incoming.state,
                        reply_expected = incoming.reply_expected,
                        "Recorded inbound TSP control message"
                    );
                    Unpacked::Control {
                        control,
                        sender,
                        thread_digest,
                    }
                }
                // Not refused by a rule: the DID it introduces did not resolve,
                // or the store did not answer, whatever error a store reports.
                // The sender's next frames need this one recorded.
                Err(e) if !matches!(e, ATMError::MsgReceiveError(_) | ATMError::ConfigError(_)) => {
                    warn!(
                        profile = %alias,
                        error = %e,
                        "Could not record an inbound TSP control message yet; left queued for a \
                         later retry"
                    );
                    Unpacked::Retry
                }
                Err(e) => {
                    // Discarded by a protocol rule — a cancellation for a
                    // relationship we do not hold, the losing side of an invite
                    // race, or a copy of an invite already acted on. Not an
                    // error to answer.
                    debug!(
                        profile = %alias,
                        sender = %sender,
                        error = %e,
                        "Inbound TSP control message not recorded (a cancellation for a \
                         relationship we do not hold, the losing side of an invite race, or a \
                         copy of an invite already acted on)"
                    );
                    Unpacked::Done
                }
            }
        }
        // `InboundTsp` is `#[non_exhaustive]`: a kind added later must not fall
        // through to the application-message path, which is what an exhaustive
        // match would have forced on the next person to add one. Dropped and
        // named, so it shows up as unhandled rather than as user data.
        other => {
            warn!(
                profile = %alias,
                kind = ?std::mem::discriminant(&other),
                "Dropped a TSP message of a kind this service does not handle"
            );
            Unpacked::Done
        }
    }
}

/// Whether taking in a frame failed for a reason that may clear, so that it must
/// stay queued. On this path only the relationship store reports an `SDKError`.
fn may_clear(e: &ATMError) -> bool {
    e.is_transient_unpack_failure() || matches!(e, ATMError::SDKError(_))
}

/// A stable id for a TSP control message, derived from its thread digest.
///
/// A control message carries no DIDComm message or thread id, so handlers and
/// logs get one built from the digest that identifies the exchange.
fn control_message_id(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    digest
        .iter()
        .fold(String::from("tsp-control-"), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DIDCommServiceError;
    use crate::handler::TspResponse;
    use affinidi_did_resolver_cache_sdk::{
        DIDCacheClient, config::DIDCacheConfigBuilder, network_resolvers::HostPolicy,
    };
    use affinidi_messaging_sdk::config::ATMConfig;
    use affinidi_messaging_sdk::protocols::tsp::RelationshipStore;
    use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
    use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};
    use affinidi_tsp::{MessageType, RelationshipState, message::direct};
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Records when each handler starts and ends, by payload.
    #[derive(Default)]
    struct Recorder(Mutex<Vec<String>>);

    #[async_trait]
    impl TspHandler for Recorder {
        async fn handle(
            &self,
            _ctx: HandlerContext,
            payload: Vec<u8>,
            _sender_vid: String,
        ) -> Result<Option<TspResponse>, DIDCommServiceError> {
            let name = String::from_utf8(payload).unwrap();
            self.0.lock().unwrap().push(format!("{name} starts"));
            // The first is the slowest.
            let ms = if name.ends_with('1') { 60 } else { 5 };
            tokio::time::sleep(Duration::from_millis(ms)).await;
            self.0.lock().unwrap().push(format!("{name} ends"));
            assert!(name != "a2", "a handler that panics");
            Ok(None)
        }
    }

    async fn inbound(handler: Arc<Recorder>, in_turn: Option<HandlerTurns>) -> TspInbound {
        let ctx = crate::handler::test_context().await;
        TspInbound {
            listener_id: "l1".into(),
            handler,
            conn: AckConn {
                atm: ctx.atm,
                profile: ctx.profile,
                auto_delete: true,
                guard: Arc::new(super::super::poison::HandlerGuard::new(
                    Duration::from_secs(10),
                    5,
                )),
            },
            queue: Arc::default(),
            permits: Arc::new(Semaphore::new(8)),
            in_turn,
        }
    }

    /// Run the handlers of `a1`, `a2`, `a3` and `b1`, unpacked in that order.
    async fn run(in_turn: Option<HandlerTurns>) -> Vec<String> {
        let recorder = Arc::new(Recorder::default());
        let inbound = inbound(recorder.clone(), in_turn).await;
        let mut tasks = tokio::task::JoinSet::new();
        for name in ["a1", "a2", "a3", "b1"] {
            let sender = format!("did:example:{}", &name[..1]);
            let turn = inbound.in_turn.as_ref().map(|t| t.next(&sender));
            let unpacked = Unpacked::Application {
                payload: name.into(),
                sender,
            };
            let inbound = inbound.clone();
            tasks.spawn(async move { inbound.run_handler(name, unpacked, turn).await });
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap();
        }
        let log = recorder.0.lock().unwrap();
        log.clone()
    }

    #[tokio::test]
    async fn the_drain_runs_one_senders_handlers_one_at_a_time_in_order() {
        let turns = HandlerTurns::default();
        let log = run(Some(turns.clone())).await;
        let of_a: Vec<_> = log.iter().filter(|l| l.starts_with('a')).collect();
        assert_eq!(
            of_a,
            [
                "a1 starts",
                "a1 ends",
                "a2 starts",
                "a2 ends",
                "a3 starts",
                "a3 ends"
            ]
        );
        let at = |what: &str| log.iter().position(|l| l == what).unwrap();
        assert!(
            at("b1 starts") < at("a1 ends"),
            "another sender waits for nobody"
        );

        let _next = turns.next("did:example:c");
        assert_eq!(
            turns.0.lock().unwrap().len(),
            1,
            "finished senders are dropped"
        );
    }

    #[test]
    fn only_a_failure_that_may_clear_leaves_the_frame_queued() {
        let why = || "why".to_string();
        assert!(may_clear(&ATMError::DIDError(why())), "did not resolve");
        assert!(may_clear(&ATMError::SDKError(why())), "the store failed");
        assert!(!may_clear(&ATMError::MsgReceiveError(why())), "refused");
        assert!(!may_clear(&ATMError::ConfigError(why())), "no such step");
    }

    /// A store that fails to read or to write while it is told to. What it
    /// reports for a write is an error of its own choice.
    #[derive(Default)]
    struct Store {
        no_reads: AtomicBool,
        no_writes: AtomicBool,
        states: Mutex<HashMap<String, RelationshipState>>,
    }

    #[async_trait]
    impl RelationshipStore for Store {
        async fn get(&self, _: &str, theirs: &str) -> Result<RelationshipState, ATMError> {
            if self.no_reads.load(Ordering::SeqCst) {
                return Err(ATMError::SDKError("no store".into()));
            }
            let states = self.states.lock().unwrap();
            Ok(states
                .get(theirs)
                .copied()
                .unwrap_or(RelationshipState::None))
        }
        async fn set(&self, _: &str, theirs: &str, to: RelationshipState) -> Result<(), ATMError> {
            if self.no_writes.load(Ordering::SeqCst) {
                return Err(ATMError::MsgSendError("no store".into()));
            }
            self.states.lock().unwrap().insert(theirs.into(), to);
            Ok(())
        }
    }

    /// A DID with its keys.
    struct Party {
        did: String,
        ed: Secret,
        x: Secret,
    }

    impl Party {
        fn new(did: &str) -> Self {
            Self {
                did: did.into(),
                ed: Secret::generate_ed25519(Some(&format!("{did}#ed")), None),
                x: Secret::generate_x25519(Some(&format!("{did}#x")), None).unwrap(),
            }
        }

        fn signing_key(&self) -> [u8; 32] {
            self.ed.get_private_bytes().try_into().unwrap()
        }

        async fn publish(&self, resolver: &DIDCacheClient) {
            let did = &self.did;
            let key = |name: &str, of: &Secret| {
                serde_json::json!({
                    "id": format!("{did}#{name}"), "type": "Multikey", "controller": did,
                    "publicKeyMultibase": of.get_public_keymultibase().unwrap(),
                })
            };
            let document = serde_json::json!({
                "id": did,
                "verificationMethod": [key("ed", &self.ed), key("x", &self.x)],
                "authentication": [format!("{did}#ed")],
                "keyAgreement": [format!("{did}#x")],
            });
            let document = serde_json::from_value(document).unwrap();
            resolver.clone().add_did_document(did, document).await;
        }

        fn to(&self, to: &Party, kind: MessageType, body: &[u8]) -> Vec<u8> {
            let x = to.x.get_public_bytes().try_into().unwrap();
            direct::pack(body, kind, &self.did, &to.did, &self.signing_key(), &x)
                .unwrap()
                .bytes
        }
    }

    /// A receiver and a sender whose documents are held, with `store`.
    async fn parties(store: Arc<Store>) -> (ATM, Arc<ATMProfile>, DIDCacheClient, Party, Party) {
        let resolver = DIDCacheClient::new(
            DIDCacheConfigBuilder::default()
                .with_host_policy(HostPolicy::AllowPrivate)
                .build(),
        )
        .await
        .unwrap();
        let me = Party::new("did:web:me.example");
        let sender = Party::new("did:web:sender.example");
        me.publish(&resolver).await;
        sender.publish(&resolver).await;
        let tdk = TDKConfig::builder()
            .with_did_resolver(resolver.clone())
            .build()
            .unwrap();
        let tdk = TDKSharedState::new(tdk).await.unwrap();
        for secret in [&me.ed, &me.x] {
            tdk.secrets_resolver().insert(secret.clone()).await;
        }
        let config = ATMConfig::builder().with_relationship_store(store);
        let atm = ATM::new(config.build().unwrap(), Arc::new(tdk))
            .await
            .unwrap();
        // It needs a mediator, which nothing here talks to.
        let profile = ATMProfile::new(&atm, None, me.did.clone(), Some(sender.did.clone()))
            .await
            .unwrap();
        (atm, Arc::new(profile), resolver, me, sender)
    }

    #[tokio::test]
    async fn a_store_that_fails_costs_no_frame() {
        let store = Arc::new(Store::default());
        let (atm, profile, _, me, sender) = parties(store.clone()).await;
        let invite = sender.to(
            &me,
            MessageType::Control,
            &ControlMessage::invite().encode(),
        );
        let payload = sender.to(&me, MessageType::Direct, b"hello");
        store.no_writes.store(true, Ordering::SeqCst);
        let unpacked = unpack(&atm, &profile, &invite).await;
        assert!(matches!(unpacked, Unpacked::Retry));
        store.no_writes.store(false, Ordering::SeqCst);
        let unpacked = unpack(&atm, &profile, &invite).await;
        assert!(matches!(unpacked, Unpacked::Control { .. }));

        store.no_reads.store(true, Ordering::SeqCst);
        let unpacked = unpack(&atm, &profile, &payload).await;
        assert!(matches!(unpacked, Unpacked::Retry));
        store.no_reads.store(false, Ordering::SeqCst);
        let unpacked = unpack(&atm, &profile, &payload).await;
        assert!(matches!(unpacked, Unpacked::Application { .. }));
    }

    /// An invite that introduces another DID waits until that one is found.
    #[tokio::test]
    async fn an_invite_waits_for_the_did_it_introduces() {
        let store = Arc::new(Store::default());
        let (atm, profile, resolver, me, sender) = parties(store.clone()).await;
        let known = RelationshipState::Bidirectional;
        store.set(&me.did, &sender.did, known).await.unwrap();
        // Nothing listens there.
        let introduced = Party::new("did:web:localhost%3A9");
        let invite = direct::pack_referral_invite(
            &ControlMessage::invite_referral(&introduced.did),
            &sender.did,
            &me.did,
            &sender.signing_key(),
            &introduced.signing_key(),
            &me.x.get_public_bytes().try_into().unwrap(),
        )
        .unwrap()
        .bytes;
        let unpacked = unpack(&atm, &profile, &invite).await;
        assert!(matches!(unpacked, Unpacked::Retry));
        introduced.publish(&resolver).await;
        let unpacked = unpack(&atm, &profile, &invite).await;
        assert!(matches!(unpacked, Unpacked::Control { .. }));
    }

    #[tokio::test]
    async fn the_live_stream_runs_one_senders_handlers_side_by_side() {
        let log = run(None).await;
        let at = |what: &str| log.iter().position(|l| l == what).unwrap();
        assert!(at("a2 starts") < at("a1 ends"));
    }
}
