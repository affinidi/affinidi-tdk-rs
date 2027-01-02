//! # affinidi-tsp
//!
//! Trust Spanning Protocol (TSP) implementation for the Affinidi TDK.
//!
//! TSP is a ToIP Layer 2 protocol that provides authenticated, encrypted
//! messaging between Verifiable Identifiers (VIDs). It uses HPKE-Base for
//! encryption, Ed25519 for signing, and CESR for encoding. It speaks TSP 1.0
//! (wire version `1.0`); section numbers in this crate's docs cite Rev 3 of the
//! specification where 1.0 left them unchanged.
//!
//! ## Quick Start
//!
//! ```rust
//! use affinidi_tsp::{TspAgent, vid::PrivateVid};
//!
//! // Create an agent
//! let agent = TspAgent::new();
//!
//! // Generate identities
//! let alice = PrivateVid::generate("did:example:alice");
//! let bob = PrivateVid::generate("did:example:bob");
//!
//! // Register identities
//! let bob_public = bob.to_resolved();
//! agent.add_private_vid(alice);
//! agent.add_verified_vid(bob_public);
//!
//! // Send a message (after establishing a relationship)
//! // let packed = agent.send("did:example:alice", "did:example:bob", b"Hello!")?;
//! ```
//!
//! ## Repeated messages
//!
//! [`TspAgent::receive`] refuses a copy of an invite it has already acted on
//! for that VID pair, so a repeated invite cannot reopen an established
//! relationship. An application message carries no identifier or sequence
//! number to check, so `receive` returns the same payload each time it is
//! handed the same message: a consumer that must act once deduplicates it.

#[cfg(feature = "messaging-core")]
pub mod adapter;
pub mod crypto;
pub mod error;
pub mod inbound_control;
pub mod keystate;
pub mod message;
pub mod receive;
pub mod relationship;
pub mod store;
pub mod vid;

pub use error::TspError;
pub use keystate::{KeyStatePolicy, ManualClock, SystemClock};
pub use message::MessageType;
pub use message::direct::{Padding, pack_padding_message, pack_signed_only};
pub use message::meta::{MetaEnvelope, TSP_MAGIC_BYTE, is_tsp};
pub use message::routed::{MAX_HOPS, RouteStep};
pub use receive::ReceivePolicy;
pub use relationship::{RelationshipPolicy, RelationshipState};
pub use vid::resolver::VidResolver;
#[cfg(feature = "did-resolver")]
pub use vid::{DidVidResolver, TSP_SERVICE_TYPE};
pub use vid::{PrivateVid, ResolvedVid};

use keystate::{Clock, KeyStateTracker};
use message::control::ControlMessage;
use message::direct::{self, PackedMessage};
use relationship::RelationshipEvent;
use store::TspStore;
use vid::resolver::DelegatingVidResolver;

/// High-level TSP agent for sending and receiving messages.
///
/// The agent manages local identities (private VIDs), known remote identities,
/// and relationship state. It provides a simple API for the full TSP lifecycle:
///
/// 1. Create/register identities
/// 2. Form relationships (RFI/RFA handshake)
/// 3. Send and receive encrypted, authenticated messages
pub struct TspAgent {
    pub(crate) store: TspStore,
    pub(crate) resolver: DelegatingVidResolver,
    pub(crate) relationship_policy: RelationshipPolicy,
    pub(crate) key_state_policy: KeyStatePolicy,
    pub(crate) key_state: KeyStateTracker,
    pub(crate) clock: Box<dyn Clock>,
    pub(crate) receive_policy: ReceivePolicy,
}

impl TspAgent {
    /// Create a new TSP agent with an in-memory store and resolver.
    pub fn new() -> Self {
        Self {
            store: TspStore::new(),
            resolver: DelegatingVidResolver::new(),
            relationship_policy: RelationshipPolicy::default(),
            key_state_policy: KeyStatePolicy::default(),
            key_state: KeyStateTracker::new(),
            clock: Box::new(keystate::SystemClock),
            receive_policy: ReceivePolicy::default(),
        }
    }

    /// Set what [`receive`](Self::receive) refuses beyond what verification
    /// refuses — e.g. [`ReceivePolicy::require_confidential`] to refuse
    /// signed-only (Rev 3 §3.5) messages, control messages included. The
    /// default accepts them.
    pub fn with_receive_policy(mut self, policy: ReceivePolicy) -> Self {
        self.receive_policy = policy;
        self
    }

    /// Keep the key-state bookkeeping of at most `limit` peers whose
    /// relationships have ended (default
    /// [`keystate::DEFAULT_RETAINED_KEY_STATE`]); past it the one whose
    /// relationship ended longest ago is forgotten, and re-forming a
    /// relationship with it confirms its key state afresh.
    pub fn with_retained_key_state_limit(self, limit: usize) -> Self {
        self.key_state.set_retained_limit(limit);
        self
    }

    /// Remember the invite history (repeated-invite refusal) of at most
    /// `limit` VID pairs (default [`store::DEFAULT_INVITE_HISTORY_PAIRS`]),
    /// forgetting the pair first recorded longest ago.
    pub fn with_invite_history_limit(self, limit: usize) -> Self {
        self.store.set_invite_history_limit(limit);
        self
    }

    /// Set how this endpoint keeps a peer's key state fresh (Rev 3 §7.4.2).
    pub fn with_key_state_policy(mut self, policy: KeyStatePolicy) -> Self {
        self.key_state_policy = policy;
        self
    }

    /// Replace the VID resolver used for DID-shaped VIDs.
    ///
    /// The builder form of [`TspAgent::with_did_resolver`], for chaining onto
    /// an agent that already has other settings.
    pub fn with_resolver(mut self, resolver: Box<dyn VidResolver>) -> Self {
        self.resolver = DelegatingVidResolver::new().with_did_resolver(resolver);
        self
    }

    /// Replace the clock the freshness rules measure against. For tests.
    pub fn with_clock(mut self, clock: Box<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Set whether inbound application messages are gated on an existing
    /// relationship (Rev 3 §7.2.2). Defaults to [`RelationshipPolicy::Gated`];
    /// a node that is not an endpoint — an intermediary — sets `Ungated`.
    pub fn with_relationship_policy(mut self, policy: RelationshipPolicy) -> Self {
        self.relationship_policy = policy;
        self
    }

    /// Create a TSP agent with a custom DID resolver for DID-based VIDs.
    pub fn with_did_resolver(did_resolver: Box<dyn VidResolver>) -> Self {
        Self {
            store: TspStore::new(),
            resolver: DelegatingVidResolver::new().with_did_resolver(did_resolver),
            relationship_policy: RelationshipPolicy::default(),
            key_state_policy: KeyStatePolicy::default(),
            key_state: KeyStateTracker::new(),
            clock: Box::new(keystate::SystemClock),
            receive_policy: ReceivePolicy::default(),
        }
    }

    // --- Identity management ---

    /// Register a private VID (an identity this agent controls).
    pub fn add_private_vid(&self, vid: PrivateVid) {
        let resolved = vid.to_resolved();
        self.resolver.insert(resolved);
        self.store.add_private_vid(vid);
    }

    /// Register a remote VID (a known external identity).
    pub fn add_verified_vid(&self, vid: ResolvedVid) {
        self.resolver.insert(vid.clone());
        self.store.add_remote_vid(vid);
    }

    /// Generate and register a new private VID.
    pub fn create_vid(&self, id: impl Into<String>) -> ResolvedVid {
        let vid = PrivateVid::generate(id);
        let resolved = vid.to_resolved();
        self.add_private_vid(vid);
        resolved
    }

    // --- Relationship management ---

    /// Get the relationship state between two VIDs.
    pub fn relationship_state(&self, our_vid: &str, their_vid: &str) -> RelationshipState {
        self.store.relationship_state(our_vid, their_vid)
    }

    /// Build and pack a Relationship Forming Invite (RFI).
    ///
    /// This sends a control message to initiate a relationship. The invite's
    /// thread digest (`SHA256` of its plaintext frame) is remembered so a later
    /// accept can be correlated, and is used as the cancel reference.
    pub fn send_relationship_invite(
        &self,
        our_vid: &str,
        their_vid: &str,
    ) -> Result<PackedMessage, TspError> {
        let control = ControlMessage::invite();
        let packed = self.pack_control(our_vid, their_vid, &control)?;

        self.store
            .transition_relationship(our_vid, their_vid, RelationshipEvent::SendInvite)?;
        // Remember the invite's thread digest to correlate the accept and to
        // reference on cancel.
        self.store
            .set_thread_digest(our_vid, their_vid, packed.thread_digest);

        Ok(packed)
    }

    /// Build and pack a Relationship Forming Accept (RFA).
    ///
    /// The accept's `reply` is the thread digest of the invite being accepted
    /// — the `thread_digest` of the received invite (see
    /// [`ReceivedMessage::thread_digest`]), which the FSM remembers when it
    /// transitions to [`RelationshipState::InviteReceived`]. The accept's own
    /// thread digest then becomes the relationship reference for cancel.
    pub fn send_relationship_accept(
        &self,
        our_vid: &str,
        their_vid: &str,
    ) -> Result<PackedMessage, TspError> {
        let invite_digest = self
            .store
            .thread_digest(our_vid, their_vid)
            .ok_or_else(|| {
                TspError::Relationship(format!("no invite on record from {their_vid} to accept"))
            })?;
        let control = ControlMessage::accept(invite_digest);
        let packed = self.pack_control(our_vid, their_vid, &control)?;

        self.store
            .transition_relationship(our_vid, their_vid, RelationshipEvent::SendAccept)?;
        // The accept's own digest identifies the other half. The inviter
        // records it on receipt; the accepter must too, or a cancellation that
        // names this half (§7.2.1 allows either) is refused as unrecognised.
        self.store
            .set_reply_thread_digest(our_vid, their_vid, packed.thread_digest);

        Ok(packed)
    }

    /// Build and pack a Relationship Cancel (RFD).
    ///
    /// The cancel's `reply` references the relationship-forming message's thread
    /// digest (the remembered invite digest); if none is on record (e.g. a
    /// degenerate teardown) a zero digest is used.
    pub fn send_relationship_cancel(
        &self,
        our_vid: &str,
        their_vid: &str,
    ) -> Result<PackedMessage, TspError> {
        let reply = self
            .store
            .thread_digest(our_vid, their_vid)
            .unwrap_or([0u8; 32]);
        let control = ControlMessage::cancel(reply);
        let packed = self.pack_control(our_vid, their_vid, &control)?;

        self.store
            .transition_relationship(our_vid, their_vid, RelationshipEvent::SendCancel)?;
        self.store.clear_thread_digest(our_vid, their_vid);
        self.store.set_reply_path(our_vid, their_vid, Vec::new());
        self.key_state.retire(their_vid);

        Ok(packed)
    }

    /// Answer a peer's cancellation (Rev 3 §7.3) with one of our own, naming
    /// `relationship_digest` — the digest the peer's cancellation named
    /// (`ReceivedMessage::control`'s `reply`).
    ///
    /// [`receive`](Self::receive) reports that one is owed with
    /// [`ControlOutcome::ReplyToCancellation`]. By then the relationship is
    /// already forgotten, which is why
    /// [`send_relationship_cancel`](Self::send_relationship_cancel) cannot be
    /// used (`SendCancel` is not a transition out of `None`): this packs the
    /// cancellation without running the state machine. Refused while a
    /// relationship with `their_vid` is still held.
    pub fn answer_cancellation(
        &self,
        our_vid: &str,
        their_vid: &str,
        relationship_digest: [u8; 32],
    ) -> Result<PackedMessage, TspError> {
        let state = self.store.relationship_state(our_vid, their_vid);
        if state != RelationshipState::None {
            return Err(TspError::Relationship(format!(
                "no §7.3 answer to send: {our_vid} still holds a relationship with {their_vid} \
                 ({state:?}); cancel it with send_relationship_cancel"
            )));
        }
        self.pack_control(
            our_vid,
            their_vid,
            &ControlMessage::cancel(relationship_digest),
        )
    }

    /// The `Reply_Path` (Rev 3 §7.2.4) the invite from `their_vid` carried:
    /// the route the accept must travel back over. Empty for a direct reply.
    pub fn reply_path(&self, our_vid: &str, their_vid: &str) -> Vec<String> {
        self.store.reply_path(our_vid, their_vid)
    }

    // --- Messaging ---

    /// Pack (seal + sign) a direct message.
    ///
    /// Requires a `Bidirectional` relationship with the recipient.
    pub fn send(
        &self,
        our_vid: &str,
        their_vid: &str,
        payload: &[u8],
    ) -> Result<PackedMessage, TspError> {
        // Check relationship
        let state = self.store.relationship_state(our_vid, their_vid);
        if !state.can_send() {
            return Err(TspError::Relationship(format!(
                "cannot send: relationship with {their_vid} is {state:?}, not Bidirectional"
            )));
        }

        self.pack_message(our_vid, their_vid, payload, MessageType::Direct)
    }

    /// Unpack (verify + decrypt) a received message.
    ///
    /// Returns the decrypted payload along with sender/receiver metadata.
    /// For control messages, also updates the relationship state, through
    /// the control core shared with the messaging SDK
    /// ([`inbound_control::apply_control`]): a §7.2.5 referral is verified and
    /// reported, not applied; a duplicate accept is a no-op; an invite's
    /// `Reply_Path` is recorded ([`reply_path`](Self::reply_path)); a
    /// cancellation of a bidirectional relationship reports
    /// [`ControlOutcome::ReplyToCancellation`]
    /// (see [`answer_cancellation`](Self::answer_cancellation)); and the
    /// peer's key-state bookkeeping is kept across a cancellation.
    ///
    /// A message the [`ReceivePolicy`] refuses (with
    /// [`with_receive_policy`](Self::with_receive_policy)) is
    /// [`TspError::Discarded`] and changes nothing.
    ///
    /// An invite whose thread digest has already been acted on for this pair
    /// is refused with [`TspError::Discarded`] (or, re-sent while it is still
    /// the invite awaiting our decision, accepted as a no-op). An application
    /// message is returned each time it is received; deduplicating it is the
    /// caller's job.
    pub fn receive(&self, our_vid: &str, wire: &[u8]) -> Result<ReceivedMessage, TspError> {
        // Addressing, the relationship lookup, key-state freshness (§7.4.2)
        // and verification are the shared receive path in `receive`, which the
        // SDK runs too. Everything this agent hands it is synchronous, so the
        // whole receive completes in one poll.
        let our_private = self.store.get_private_vid(our_vid)?;
        let resolver = receive::SyncVidResolver(&self.resolver);
        let ctx = receive::ReceiveContext {
            resolver: &resolver,
            relationships: &self.store,
            key_state: &self.key_state,
            policy: &self.key_state_policy,
            now_ms: self.clock.now_ms(),
        };
        let verified = receive::complete_now(receive::receive_with_policy(
            &ctx,
            &self.receive_policy,
            our_vid,
            &our_private.decryption_key,
            wire,
        ))
        .ok_or_else(|| {
            TspError::InvalidMessage("synchronous receive path unexpectedly pending".into())
        })?
        // This agent has no queue to leave a message in, so key state that is
        // not yet confirmed is reported as it always was: the verification
        // failure that prompted the refresh, or a discard.
        .map_err(|e| match e {
            TspError::KeyStateUnconfirmed {
                verification: Some(verification),
                ..
            } => *verification,
            TspError::KeyStateUnconfirmed { reason, .. } => TspError::Discarded(reason),
            other => other,
        })?;
        let now_ms = ctx.now_ms;
        let unpacked = verified.unpacked;

        // Handle control messages
        if unpacked.message_type == MessageType::Control {
            let control = unpacked
                .control
                .clone()
                .ok_or_else(|| TspError::InvalidMessage("control message has no payload".into()))?;
            let control_ctx = inbound_control::ControlContext {
                resolver: &resolver,
                store: &self.store,
                key_state: &self.key_state,
                now_ms,
            };
            let applied = receive::complete_now(inbound_control::apply_control(
                &control_ctx,
                our_vid,
                &unpacked.sender,
                &control,
            ))
            .ok_or_else(|| {
                TspError::InvalidMessage("synchronous control path unexpectedly pending".into())
            })??;
            let outcome = if applied.cancellation_answer.is_some() {
                ControlOutcome::ReplyToCancellation
            } else {
                ControlOutcome::None
            };

            return Ok(ReceivedMessage {
                payload: unpacked.payload,
                sender: unpacked.sender,
                receiver: unpacked.receiver,
                message_type: unpacked.message_type,
                thread_digest: unpacked.thread_digest,
                control: Some(control),
                outcome,
                confidential: unpacked.confidential,
            });
        }

        // §7.2.2: an application message from a VID we hold no relationship
        // with is dropped. An exchange begins with control messages, and this
        // enforces that ordering — it is not admission control, which stays a
        // decision the application makes when it sees the invite.
        if self.relationship_policy == RelationshipPolicy::Gated
            && !self
                .store
                .relationship_state(our_vid, &unpacked.sender)
                .admits_application_message()
        {
            return Err(TspError::Discarded(format!(
                "application message from {} with no relationship to {our_vid}",
                unpacked.sender
            )));
        }

        Ok(ReceivedMessage {
            payload: unpacked.payload,
            sender: unpacked.sender,
            receiver: unpacked.receiver,
            message_type: unpacked.message_type,
            thread_digest: unpacked.thread_digest,
            control: None,
            outcome: ControlOutcome::None,
            confidential: unpacked.confidential,
        })
    }

    // --- Routed / nested messaging (§5.3 / §5.5) ---

    /// Send a message to `final_vid` routed through `intermediaries` (in order).
    ///
    /// The payload is sealed end-to-end to `final_vid` (so intermediaries cannot
    /// read it), then wrapped in a routed layer addressed to the first
    /// intermediary. Each intermediary calls [`TspAgent::forward_routed`] to
    /// advance the message. With an empty `intermediaries` list this is an
    /// ordinary direct send.
    ///
    /// Unlike [`TspAgent::send`], this does not check the relationship state
    /// with `final_vid` (or with any intermediary): the caller decides whether
    /// the relationship admits the message. A peer that enforces §7.2.2 drops
    /// an application message from a VID it holds no relationship with.
    /// Resolution of every hop's keys is via the agent resolver.
    pub fn send_routed(
        &self,
        our_vid: &str,
        final_vid: &str,
        intermediaries: &[&str],
        payload: &[u8],
    ) -> Result<PackedMessage, TspError> {
        // Inner: end-to-end sealed to the final recipient.
        let inner = self.pack_message(our_vid, final_vid, payload, MessageType::Direct)?;

        if intermediaries.is_empty() {
            return Ok(inner);
        }

        // Route is the intermediaries followed by the final recipient, so the
        // last intermediary forwards the inner directly to `final_vid`.
        let mut route: Vec<String> = intermediaries[1..].iter().map(|s| s.to_string()).collect();
        route.push(final_vid.to_string());

        let first_hop = intermediaries[0];
        let our_private = self.store.get_private_vid(our_vid)?;
        let first_resolved = self.resolver.resolve(first_hop)?;

        message::routed::pack_routed(
            &inner.bytes,
            &route,
            our_vid,
            first_hop,
            &our_private.signing_key,
            &first_resolved.encryption_key,
        )
    }

    /// Wrap an already-packed message inside a nested outer message addressed to
    /// `intermediary_vid`, for metadata privacy (§5.5). The intermediary can
    /// open the outer but not the opaque inner.
    pub fn send_nested(
        &self,
        our_vid: &str,
        intermediary_vid: &str,
        inner: &PackedMessage,
    ) -> Result<PackedMessage, TspError> {
        let our_private = self.store.get_private_vid(our_vid)?;
        let intermediary = self.resolver.resolve(intermediary_vid)?;
        message::routed::pack_nested(
            inner,
            our_vid,
            intermediary_vid,
            &our_private.signing_key,
            &intermediary.encryption_key,
        )
    }

    /// Process a routed message addressed to `our_vid` as an intermediary:
    /// open our routing layer, then either re-seal the remaining route to the
    /// next intermediary, or hand the opaque inner to the final recipient.
    pub fn forward_routed(&self, our_vid: &str, wire: &[u8]) -> Result<ForwardOutcome, TspError> {
        // Parse the envelope to authenticate the previous hop (the sender).
        let (envelope, _) = message::envelope::Envelope::decode(wire)?;
        if envelope.receiver != our_vid {
            return Err(TspError::InvalidMessage(format!(
                "routed message addressed to {}, not {our_vid}",
                envelope.receiver
            )));
        }
        let our_private = self.store.get_private_vid(our_vid)?;
        let prev = self.resolver.resolve(&envelope.sender)?;
        let open = |key: &[u8; 32]| direct::unpack(wire, &our_private.decryption_key, key);
        let unpacked = match open(&prev.signing_key) {
            Err(e) if e.is_verification() => {
                let listed = self.resolver.ed25519_keys(&envelope.sender);
                let other = receive::other_signing_key(&listed, &prev.signing_key, |others| {
                    let keys: Vec<_> = others
                        .iter()
                        .map(|k| direct::VerifyingKey::Ed25519(k))
                        .collect();
                    direct::signing_key_index(wire, &keys)
                });
                match other {
                    Some(key) => open(&key)?,
                    None => return Err(e),
                }
            }
            result => result?,
        };

        // The message kind lives in the encrypted payload (the cleartext envelope
        // reports a Direct placeholder), so verify it after unpacking.
        if unpacked.message_type != MessageType::Routed {
            return Err(TspError::InvalidMessage(format!(
                "expected a Routed message, got {:?}",
                unpacked.message_type
            )));
        }

        match message::routed::next_hop(&unpacked)? {
            // Last intermediary: deliver the opaque inner to the final recipient.
            message::routed::RouteStep::Forward {
                next,
                remaining,
                inner,
            } if remaining.is_empty() => Ok(ForwardOutcome::Deliver {
                to: next,
                message: inner,
            }),
            // Re-seal the remaining route to the next intermediary.
            message::routed::RouteStep::Forward {
                next,
                remaining,
                inner,
            } => {
                let next_resolved = self.resolver.resolve(&next)?;
                let relayed = message::routed::pack_routed(
                    &inner,
                    &remaining,
                    our_vid,
                    &next,
                    &our_private.signing_key,
                    &next_resolved.encryption_key,
                )?;
                Ok(ForwardOutcome::Relay {
                    to: next,
                    message: relayed,
                })
            }
            // Empty route: the inner is for us to consume.
            message::routed::RouteStep::Deliver { inner } => Ok(ForwardOutcome::Deliver {
                to: our_vid.to_string(),
                message: inner,
            }),
        }
    }

    // --- Internal helpers ---

    fn pack_message(
        &self,
        our_vid: &str,
        their_vid: &str,
        payload: &[u8],
        msg_type: MessageType,
    ) -> Result<PackedMessage, TspError> {
        let our_private = self.store.get_private_vid(our_vid)?;
        let their_resolved = self.resolver.resolve(their_vid)?;

        direct::pack(
            payload,
            msg_type,
            our_vid,
            their_vid,
            &our_private.signing_key,
            &their_resolved.encryption_key,
        )
    }

    fn pack_control(
        &self,
        our_vid: &str,
        their_vid: &str,
        control: &ControlMessage,
    ) -> Result<PackedMessage, TspError> {
        let payload = control.encode();
        self.pack_message(our_vid, their_vid, &payload, MessageType::Control)
    }

    /// How many refreshes of `peer_vid`'s key state have failed in a row
    /// since the last one that succeeded (or since the resolver re-resolved
    /// it, see [`VidResolver::completed_refresh`]).
    ///
    /// A refresh runs after a silence longer than the re-verification
    /// threshold, and on a verification failure inside a relationship. Only
    /// the first kind gates messages: while it is unconfirmed, messages from
    /// `peer_vid` that arrive after the silence are discarded. A failure of
    /// the second kind can be provoked by any message that names `peer_vid`
    /// as its sender, so a non-zero count on its own does not mean messages
    /// are being discarded; it does mean the resolver could not reach the
    /// peer's provenance chain.
    pub fn key_state_refresh_failures(&self, peer_vid: &str) -> u32 {
        self.key_state.consecutive_refresh_failures(peer_vid)
    }
}

impl Default for TspAgent {
    fn default() -> Self {
        Self::new()
    }
}

/// What a control message asks of the receiving endpoint beyond updating state.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ControlOutcome {
    /// Nothing further to do.
    #[default]
    None,
    /// The peer cancelled a relationship we held in both directions, so §7.3
    /// asks us to answer with a cancellation of our own before forgetting it.
    ReplyToCancellation,
}

/// A received and unpacked TSP message.
#[derive(Debug, Clone)]
pub struct ReceivedMessage {
    /// The decrypted payload bytes.
    pub payload: Vec<u8>,
    /// The sender's VID.
    pub sender: String,
    /// The receiver's VID.
    pub receiver: String,
    /// The message type.
    pub message_type: MessageType,
    /// The TSP thread digest. For an invite this is the value an accept must
    /// echo back; for an accept, this message's own digest.
    pub thread_digest: [u8; 32],
    /// If this is a control message, the parsed control payload.
    pub control: Option<ControlMessage>,
    /// What the message asks of this endpoint beyond a state change — see
    /// [`ControlOutcome`]. Always [`ControlOutcome::None`] for a non-control
    /// message.
    pub outcome: ControlOutcome,
    /// Whether the message was sealed (HPKE or sealed box) rather than signed
    /// only. Rev 3 §3.5 lets a sender send a non-confidential, signed-only
    /// message; it verifies just the same, so a consumer that requires
    /// confidentiality must check this, or refuse them all with
    /// [`ReceivePolicy::require_confidential`]
    /// ([`TspAgent::with_receive_policy`]). Under the default policy
    /// `receive` does not refuse a signed-only message, and applies a
    /// signed-only control message to the relationship state like any other.
    pub confidential: bool,
}

/// The result of forwarding a routed message at an intermediary
/// ([`TspAgent::forward_routed`]).
#[derive(Debug, Clone)]
pub enum ForwardOutcome {
    /// A re-sealed routed layer to relay onward to the next intermediary.
    Relay {
        /// The next intermediary's VID (the new envelope receiver).
        to: String,
        /// The packed routed layer to send to `to`.
        message: PackedMessage,
    },
    /// The opaque inner message to deliver to the final recipient (last hop).
    Deliver {
        /// The final recipient's VID.
        to: String,
        /// The opaque inner message bytes (sealed to the final recipient).
        message: Vec<u8>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_agents() -> (TspAgent, TspAgent, String, String) {
        let alice_agent = TspAgent::new();
        let bob_agent = TspAgent::new();

        let alice_vid = PrivateVid::generate("did:example:alice");
        let bob_vid = PrivateVid::generate("did:example:bob");

        let alice_public = alice_vid.to_resolved();
        let bob_public = bob_vid.to_resolved();

        // Alice knows Bob, Bob knows Alice
        alice_agent.add_private_vid(alice_vid);
        alice_agent.add_verified_vid(bob_public.clone());

        bob_agent.add_private_vid(bob_vid);
        bob_agent.add_verified_vid(alice_public);

        (
            alice_agent,
            bob_agent,
            "did:example:alice".to_string(),
            "did:example:bob".to_string(),
        )
    }

    #[test]
    fn routed_through_two_intermediaries() {
        let alice = TspAgent::new();
        let m1 = TspAgent::new();
        let m2 = TspAgent::new();
        let bob = TspAgent::new();

        let alice_v = PrivateVid::generate("did:example:alice");
        let m1_v = PrivateVid::generate("did:example:m1");
        let m2_v = PrivateVid::generate("did:example:m2");
        let bob_v = PrivateVid::generate("did:example:bob");
        let (a, m1p, m2p, b) = (
            alice_v.to_resolved(),
            m1_v.to_resolved(),
            m2_v.to_resolved(),
            bob_v.to_resolved(),
        );

        // Each party knows the VIDs it must resolve along the route.
        alice.add_private_vid(alice_v);
        alice.add_verified_vid(m1p.clone()); // first hop
        alice.add_verified_vid(b.clone()); // final (inner seal)

        m1.add_private_vid(m1_v);
        m1.add_verified_vid(a.clone()); // previous hop
        m1.add_verified_vid(m2p.clone()); // next hop

        m2.add_private_vid(m2_v);
        m2.add_verified_vid(m1p.clone()); // previous hop
        m2.add_verified_vid(b.clone()); // final

        bob.add_private_vid(bob_v);
        bob.add_verified_vid(a.clone()); // inner sender

        // Alice routes a message to Bob through m1 then m2.
        let layer1 = alice
            .send_routed(
                "did:example:alice",
                "did:example:bob",
                &["did:example:m1", "did:example:m2"],
                b"hi bob",
            )
            .unwrap();

        // m1 relays to m2.
        let layer2 = match m1.forward_routed("did:example:m1", &layer1.bytes).unwrap() {
            ForwardOutcome::Relay { to, message } => {
                assert_eq!(to, "did:example:m2");
                message
            }
            other => panic!("m1 expected Relay, got {other:?}"),
        };

        // m2 is the last hop: it delivers the opaque inner to bob.
        let inner = match m2.forward_routed("did:example:m2", &layer2.bytes).unwrap() {
            ForwardOutcome::Deliver { to, message } => {
                assert_eq!(to, "did:example:bob");
                message
            }
            other => panic!("m2 expected Deliver, got {other:?}"),
        };

        // §7.2.2 gates application messages on an existing relationship, so
        // the endpoints form one before the routed exchange — as they would in
        // practice, over the same route.
        bob.store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::Bidirectional,
        );

        // Bob recovers the plaintext; only he could (the inner was sealed to him).
        let received = bob.receive("did:example:bob", &inner).unwrap();
        assert_eq!(received.payload, b"hi bob");
        assert_eq!(received.sender, "did:example:alice");
        assert_eq!(received.message_type, MessageType::Direct);
    }

    #[test]
    fn full_relationship_handshake() {
        let (alice, bob, alice_id, bob_id) = setup_agents();

        // Alice sends RFI to Bob
        let rfi = alice.send_relationship_invite(&alice_id, &bob_id).unwrap();
        assert_eq!(
            alice.relationship_state(&alice_id, &bob_id),
            RelationshipState::Pending
        );

        // Bob receives the RFI
        let received = bob.receive(&bob_id, &rfi.bytes).unwrap();
        assert_eq!(received.message_type, MessageType::Control);
        assert_eq!(
            bob.relationship_state(&bob_id, &alice_id),
            RelationshipState::InviteReceived
        );

        // Bob sends RFA back to Alice
        let rfa = bob.send_relationship_accept(&bob_id, &alice_id).unwrap();
        assert_eq!(
            bob.relationship_state(&bob_id, &alice_id),
            RelationshipState::Bidirectional
        );

        // Alice receives the RFA
        alice.receive(&alice_id, &rfa.bytes).unwrap();
        assert_eq!(
            alice.relationship_state(&alice_id, &bob_id),
            RelationshipState::Bidirectional
        );
    }

    #[test]
    fn send_after_handshake() {
        let (alice, bob, alice_id, bob_id) = setup_agents();

        // Establish relationship
        let rfi = alice.send_relationship_invite(&alice_id, &bob_id).unwrap();
        bob.receive(&bob_id, &rfi.bytes).unwrap();
        let rfa = bob.send_relationship_accept(&bob_id, &alice_id).unwrap();
        alice.receive(&alice_id, &rfa.bytes).unwrap();

        // Now Alice can send a message
        let msg = alice.send(&alice_id, &bob_id, b"Hello Bob!").unwrap();

        let received = bob.receive(&bob_id, &msg.bytes).unwrap();
        assert_eq!(received.payload, b"Hello Bob!");
        assert_eq!(received.sender, alice_id);
        assert_eq!(received.message_type, MessageType::Direct);
    }

    #[test]
    fn send_without_relationship_fails() {
        let (alice, _bob, alice_id, bob_id) = setup_agents();

        let result = alice.send(&alice_id, &bob_id, b"premature message");
        assert!(result.is_err());
    }

    #[test]
    fn relationship_cancel() {
        let (alice, bob, alice_id, bob_id) = setup_agents();

        // Establish relationship
        let rfi = alice.send_relationship_invite(&alice_id, &bob_id).unwrap();
        bob.receive(&bob_id, &rfi.bytes).unwrap();
        let rfa = bob.send_relationship_accept(&bob_id, &alice_id).unwrap();
        alice.receive(&alice_id, &rfa.bytes).unwrap();

        // Alice cancels
        let cancel = alice.send_relationship_cancel(&alice_id, &bob_id).unwrap();
        assert_eq!(
            alice.relationship_state(&alice_id, &bob_id),
            RelationshipState::None
        );

        // Bob receives cancel
        bob.receive(&bob_id, &cancel.bytes).unwrap();
        assert_eq!(
            bob.relationship_state(&bob_id, &alice_id),
            RelationshipState::None
        );
    }

    #[test]
    fn create_vid_helper() {
        let agent = TspAgent::new();
        let resolved = agent.create_vid("did:example:test");
        assert_eq!(resolved.id, "did:example:test");

        // Should be resolvable
        let found = agent.resolver.resolve("did:example:test").unwrap();
        assert_eq!(found.id, "did:example:test");
    }

    #[test]
    fn wrong_recipient_rejects() {
        let (alice, _bob, alice_id, bob_id) = setup_agents();

        let rfi = alice.send_relationship_invite(&alice_id, &bob_id).unwrap();

        // Try to receive as Alice (but message is for Bob)
        let result = alice.receive(&alice_id, &rfi.bytes);
        assert!(result.is_err());
    }

    // ---- Rev 3 §7.2.2 / §7.2.3 / §7.3 protocol behaviour ----

    /// Build two agents that know each other's VIDs but hold no relationship.
    fn two_strangers() -> (TspAgent, TspAgent) {
        let alice = TspAgent::new();
        let bob = TspAgent::new();
        let a = PrivateVid::generate("did:example:alice");
        let b = PrivateVid::generate("did:example:bob");
        let (ap, bp) = (a.to_resolved(), b.to_resolved());
        alice.add_private_vid(a);
        alice.add_verified_vid(bp.clone());
        bob.add_private_vid(b);
        bob.add_verified_vid(ap.clone());
        (alice, bob)
    }

    /// §7.2.2: an application message from a VID we hold no relationship with
    /// is dropped. "It is not permissible that one endpoint which has learned a
    /// VID of the other simply starts with an application level message."
    #[test]
    fn an_application_message_without_a_relationship_is_dropped() {
        let (alice, bob) = two_strangers();
        // Built with the internal packer: our own `send` refuses to produce
        // this, so it stands in for a sender that does not follow the rule.
        let packed = alice
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"unsolicited",
                MessageType::Direct,
            )
            .unwrap();

        let err = bob.receive("did:example:bob", &packed.bytes).unwrap_err();
        assert!(matches!(err, TspError::Discarded(_)), "got {err:?}");
    }

    /// An invite records the inbound half, which admits the messages that
    /// follow it — §3.6 lets a sender pack user data with its invite rather
    /// than wait a round trip.
    #[test]
    fn an_invite_admits_the_messages_that_follow_it() {
        let (alice, bob) = two_strangers();

        let invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        bob.receive("did:example:bob", &invite.bytes).unwrap();

        // §3.6 lets a sender put user data alongside its invite rather than
        // wait a round trip, so this is packed directly rather than via `send`,
        // which waits for the relationship to complete.
        let packed = alice
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"now allowed",
                MessageType::Direct,
            )
            .unwrap();
        let got = bob.receive("did:example:bob", &packed.bytes).unwrap();
        assert_eq!(got.payload, b"now allowed");
    }

    /// A node that is not an endpoint — an intermediary — can opt out.
    #[test]
    fn an_ungated_agent_accepts_a_message_from_a_stranger() {
        let alice = TspAgent::new();
        let bob = TspAgent::new().with_relationship_policy(RelationshipPolicy::Ungated);
        let a = PrivateVid::generate("did:example:alice");
        let b = PrivateVid::generate("did:example:bob");
        alice.add_private_vid(a.clone());
        alice.add_verified_vid(b.to_resolved());
        bob.add_private_vid(b);
        bob.add_verified_vid(a.to_resolved());

        let packed = alice
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"ungated",
                MessageType::Direct,
            )
            .unwrap();
        let got = bob.receive("did:example:bob", &packed.bytes).unwrap();
        assert_eq!(got.payload, b"ungated");
    }

    /// §7.2.3: when both endpoints invite each other at once, both keep the
    /// invite whose digest is lexicographically lower. Run from both sides of
    /// the same pair of invites, so the two agents converge on one exchange.
    #[test]
    fn the_invite_race_is_broken_the_same_way_on_both_sides() {
        let (alice, bob) = two_strangers();

        let a_invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        let b_invite = bob
            .send_relationship_invite("did:example:bob", "did:example:alice")
            .unwrap();

        let a_lower = a_invite.thread_digest.as_slice() < b_invite.thread_digest.as_slice();

        let alice_got = alice.receive("did:example:alice", &b_invite.bytes);
        let bob_got = bob.receive("did:example:bob", &a_invite.bytes);

        if a_lower {
            // Alice keeps her own and discards Bob's; Bob adopts Alice's.
            assert!(matches!(alice_got, Err(TspError::Discarded(_))));
            assert!(bob_got.is_ok());
            assert_eq!(
                bob.store
                    .thread_digest("did:example:bob", "did:example:alice"),
                Some(a_invite.thread_digest)
            );
        } else {
            assert!(matches!(bob_got, Err(TspError::Discarded(_))));
            assert!(alice_got.is_ok());
            assert_eq!(
                alice
                    .store
                    .thread_digest("did:example:alice", "did:example:bob"),
                Some(b_invite.thread_digest)
            );
        }
    }

    /// Alice invites Bob and Bob accepts; returns the invite's wire bytes.
    fn establish_returning_invite(alice: &TspAgent, bob: &TspAgent) -> Vec<u8> {
        let invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        bob.receive("did:example:bob", &invite.bytes).unwrap();
        let accept = bob
            .send_relationship_accept("did:example:bob", "did:example:alice")
            .unwrap();
        alice.receive("did:example:alice", &accept.bytes).unwrap();
        invite.bytes
    }

    #[test]
    fn a_repeated_invite_does_not_reopen_an_established_relationship() {
        let (alice, bob) = two_strangers();
        let invite = establish_returning_invite(&alice, &bob);

        let again = bob.receive("did:example:bob", &invite);
        assert!(matches!(again, Err(TspError::Discarded(_))), "{again:?}");
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::Bidirectional
        );
        assert!(
            bob.send("did:example:bob", "did:example:alice", b"still live")
                .is_ok()
        );
    }

    #[test]
    fn the_losing_invite_of_a_race_does_not_reopen_the_relationship_later() {
        let (alice, bob) = two_strangers();
        let a_invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        let b_invite = bob
            .send_relationship_invite("did:example:bob", "did:example:alice")
            .unwrap();
        let (winner, loser, winner_vid, loser_vid, losing_invite, winning_invite) =
            if a_invite.thread_digest.as_slice() < b_invite.thread_digest.as_slice() {
                (
                    &alice,
                    &bob,
                    "did:example:alice",
                    "did:example:bob",
                    b_invite,
                    a_invite,
                )
            } else {
                (
                    &bob,
                    &alice,
                    "did:example:bob",
                    "did:example:alice",
                    a_invite,
                    b_invite,
                )
            };

        assert!(matches!(
            winner.receive(winner_vid, &losing_invite.bytes),
            Err(TspError::Discarded(_))
        ));
        loser.receive(loser_vid, &winning_invite.bytes).unwrap();
        let accept = loser
            .send_relationship_accept(loser_vid, winner_vid)
            .unwrap();
        winner.receive(winner_vid, &accept.bytes).unwrap();
        assert_eq!(
            winner.relationship_state(winner_vid, loser_vid),
            RelationshipState::Bidirectional
        );

        let late = winner.receive(winner_vid, &losing_invite.bytes);
        assert!(matches!(late, Err(TspError::Discarded(_))), "{late:?}");
        assert_eq!(
            winner.relationship_state(winner_vid, loser_vid),
            RelationshipState::Bidirectional
        );
    }

    #[test]
    fn a_repeated_invite_while_deciding_is_still_a_no_op() {
        let (alice, bob) = two_strangers();
        let invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        bob.receive("did:example:bob", &invite.bytes).unwrap();

        let again = bob.receive("did:example:bob", &invite.bytes).unwrap();
        assert_eq!(again.message_type, MessageType::Control);
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::InviteReceived
        );
        assert!(
            bob.send_relationship_accept("did:example:bob", "did:example:alice")
                .is_ok()
        );
    }

    #[test]
    fn an_invite_from_before_a_re_establishment_does_not_reopen_the_relationship() {
        let (alice, bob) = two_strangers();
        let first_invite = establish_returning_invite(&alice, &bob);

        // Alice loses her half and re-forms the relationship with a new invite.
        alice.store.set_relationship_state(
            "did:example:alice",
            "did:example:bob",
            RelationshipState::None,
        );
        alice
            .store
            .clear_thread_digest("did:example:alice", "did:example:bob");
        establish_returning_invite(&alice, &bob);

        let stale = bob.receive("did:example:bob", &first_invite);
        assert!(matches!(stale, Err(TspError::Discarded(_))), "{stale:?}");
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::Bidirectional
        );
    }

    #[test]
    fn an_invite_from_a_cancelled_relationship_is_not_acted_on_again() {
        let (alice, bob) = two_strangers();
        let invite = establish_returning_invite(&alice, &bob);
        bob.send_relationship_cancel("did:example:bob", "did:example:alice")
            .unwrap();

        let stale = bob.receive("did:example:bob", &invite);
        assert!(matches!(stale, Err(TspError::Discarded(_))), "{stale:?}");
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::None
        );
    }

    /// Drive Alice and Bob to a live `Bidirectional` relationship in both
    /// directions. Returns the two agents; Alice was the original inviter.
    fn establish(alice: &TspAgent, bob: &TspAgent) {
        let invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        bob.receive("did:example:bob", &invite.bytes).unwrap();
        let accept = bob
            .send_relationship_accept("did:example:bob", "did:example:alice")
            .unwrap();
        alice.receive("did:example:alice", &accept.bytes).unwrap();
        assert_eq!(
            alice.relationship_state("did:example:alice", "did:example:bob"),
            RelationshipState::Bidirectional
        );
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::Bidirectional
        );
    }

    /// D2 (`tsp-relationship-recovery.md`): the reconcile handshake, end to end
    /// with real crypto.
    ///
    /// The asymmetric-loss case the FSM could not previously handle: the sender
    /// lost its half (restart with an ephemeral store), the receiver still holds
    /// the relationship. The sender re-invites; the receiver takes the new
    /// `Bidirectional ──[receive RFI]──► InviteReceived` edge and re-accepts,
    /// and application traffic flows again — with no operator action.
    #[test]
    fn a_lost_half_is_recovered_by_re_inviting_the_peer_that_kept_it() {
        let (alice, bob) = two_strangers();
        establish(&alice, &bob);

        // Bob restarts onto an ephemeral store: his half is wiped. Alice still
        // holds `Bidirectional`. This is exactly the state that made every
        // message Bob sent get dropped at Alice's §7.2.2 gate — except here Bob
        // cannot even send, because `can_send()` is false on `None`.
        bob.store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::None,
        );
        bob.store
            .clear_thread_digest("did:example:bob", "did:example:alice");
        assert!(
            bob.send("did:example:bob", "did:example:alice", b"blocked")
                .is_err(),
            "a wiped half must refuse to send until re-established"
        );

        // Recovery: Bob (who knows locally he has no relationship) re-invites.
        let reinvite = bob
            .send_relationship_invite("did:example:bob", "did:example:alice")
            .unwrap();

        // Alice receives an RFI over a relationship she believes is live. Before
        // D2 this returned `InvalidTransition` and recovery deadlocked; now she
        // reopens to re-accept.
        alice.receive("did:example:alice", &reinvite.bytes).unwrap();
        assert_eq!(
            alice.relationship_state("did:example:alice", "did:example:bob"),
            RelationshipState::InviteReceived
        );

        let reaccept = alice
            .send_relationship_accept("did:example:alice", "did:example:bob")
            .unwrap();
        bob.receive("did:example:bob", &reaccept.bytes).unwrap();

        // Both halves live again.
        assert_eq!(
            alice.relationship_state("did:example:alice", "did:example:bob"),
            RelationshipState::Bidirectional
        );
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::Bidirectional
        );

        // And traffic flows both ways — the whole point of recovery.
        let from_bob = bob
            .send("did:example:bob", "did:example:alice", b"recovered")
            .unwrap();
        let got = alice.receive("did:example:alice", &from_bob.bytes).unwrap();
        assert_eq!(got.payload, b"recovered");

        let from_alice = alice
            .send("did:example:alice", "did:example:bob", b"and back")
            .unwrap();
        let got = bob.receive("did:example:bob", &from_alice.bytes).unwrap();
        assert_eq!(got.payload, b"and back");
    }

    /// The reconcile can carry its payload in the same round trip: §3.6 lets the
    /// re-inviter bundle application data with its RFI, and the peer that kept
    /// the relationship accepts it immediately on reopening — recovery costs one
    /// round trip, not an invite/accept/resend three.
    #[test]
    fn a_reconcile_invite_delivers_its_bundled_payload_immediately() {
        let (alice, bob) = two_strangers();
        establish(&alice, &bob);

        // Bob loses his half.
        bob.store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::None,
        );
        bob.store
            .clear_thread_digest("did:example:bob", "did:example:alice");

        // Bob re-invites, then — per §3.6 — sends the payload straight after,
        // without waiting for Alice's accept.
        let reinvite = bob
            .send_relationship_invite("did:example:bob", "did:example:alice")
            .unwrap();
        let bundled = bob
            .pack_message(
                "did:example:bob",
                "did:example:alice",
                b"data with the invite",
                MessageType::Direct,
            )
            .unwrap();

        // Alice reopens on the invite, then admits the payload that follows it.
        alice.receive("did:example:alice", &reinvite.bytes).unwrap();
        let got = alice.receive("did:example:alice", &bundled.bytes).unwrap();
        assert_eq!(got.payload, b"data with the invite");
    }

    /// §7.3: a cancellation naming a relationship the receiver does not hold is
    /// ignored rather than answered, so it cannot be used to probe which
    /// relationships exist.
    #[test]
    fn a_cancellation_for_an_unknown_relationship_is_ignored() {
        let (alice, bob) = two_strangers();
        // A cancellation naming a relationship neither side holds. Built
        // directly, since the helper derives the digest from stored state.
        let cancel = alice
            .pack_control(
                "did:example:alice",
                "did:example:bob",
                &ControlMessage::cancel([0x11; 32]),
            )
            .unwrap();

        let err = bob.receive("did:example:bob", &cancel.bytes).unwrap_err();
        assert!(matches!(err, TspError::Discarded(_)), "got {err:?}");
    }

    /// §7.3: cancelling a relationship held in both directions asks the
    /// receiver to answer with a cancellation of its own before forgetting it.
    #[test]
    fn cancelling_a_bidirectional_relationship_expects_a_reply() {
        let (alice, bob) = two_strangers();

        let invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        let received = bob.receive("did:example:bob", &invite.bytes).unwrap();
        let accept = bob
            .send_relationship_accept("did:example:bob", "did:example:alice")
            .unwrap();
        alice.receive("did:example:alice", &accept.bytes).unwrap();
        let _ = received;

        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::Bidirectional
        );

        let cancel = alice
            .send_relationship_cancel("did:example:alice", "did:example:bob")
            .unwrap();
        let got = bob.receive("did:example:bob", &cancel.bytes).unwrap();

        assert_eq!(got.outcome, ControlOutcome::ReplyToCancellation);
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::None
        );
        // The answer the outcome asks for can be packed now.
        let named = got.control.as_ref().and_then(|c| c.reply).unwrap();
        bob.answer_cancellation("did:example:bob", "did:example:alice", named)
            .unwrap();
    }

    /// §7.2.1: a cancellation may name either half. The accepter recognises
    /// one naming its own accept's digest, not only the invite's.
    #[test]
    fn the_accepter_recognises_a_cancellation_naming_its_accept() {
        let (alice, bob) = two_strangers();

        let invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        bob.receive("did:example:bob", &invite.bytes).unwrap();
        let accept = bob
            .send_relationship_accept("did:example:bob", "did:example:alice")
            .unwrap();
        alice.receive("did:example:alice", &accept.bytes).unwrap();

        let cancel = alice
            .pack_control(
                "did:example:alice",
                "did:example:bob",
                &ControlMessage::cancel(accept.thread_digest),
            )
            .unwrap();
        let got = bob.receive("did:example:bob", &cancel.bytes).unwrap();

        assert_eq!(got.outcome, ControlOutcome::ReplyToCancellation);
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::None
        );
    }

    /// A cancellation of a half-formed relationship removes it without a reply.
    #[test]
    fn cancelling_a_one_sided_relationship_expects_no_reply() {
        let (alice, bob) = two_strangers();

        let invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        bob.receive("did:example:bob", &invite.bytes).unwrap();

        let cancel = alice
            .send_relationship_cancel("did:example:alice", "did:example:bob")
            .unwrap();
        let got = bob.receive("did:example:bob", &cancel.bytes).unwrap();

        assert_eq!(got.outcome, ControlOutcome::None);
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::None
        );
    }

    // ---- Rev 3 §7.4.2 key-state freshness ----

    /// A resolver that counts how often each VID was re-resolved, and can be
    /// told to hand back a different key state on the next refresh — standing
    /// in for a peer that has rotated.
    #[derive(Debug, Default)]
    struct CountingResolver {
        current: std::sync::RwLock<std::collections::HashMap<String, ResolvedVid>>,
        rotated: std::sync::RwLock<std::collections::HashMap<String, ResolvedVid>>,
        refreshes: std::sync::atomic::AtomicUsize,
        refresh_fails: std::sync::atomic::AtomicBool,
        completed: std::sync::RwLock<std::collections::HashMap<String, ResolvedVid>>,
        #[allow(clippy::type_complexity)]
        block:
            std::sync::Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    }

    impl CountingResolver {
        fn insert(&self, vid: ResolvedVid) {
            self.current.write().unwrap().insert(vid.id.clone(), vid);
        }
        fn stage_rotation(&self, vid: ResolvedVid) {
            self.rotated.write().unwrap().insert(vid.id.clone(), vid);
        }
        fn refreshes(&self) -> usize {
            self.refreshes.load(std::sync::atomic::Ordering::SeqCst)
        }
        /// Make every refresh fail while still answering `resolve` from what
        /// it holds, as a caching resolver does when its source is down.
        fn set_refresh_fails(&self, fails: bool) {
            self.refresh_fails
                .store(fails, std::sync::atomic::Ordering::SeqCst);
        }
        /// Stand in for an async re-resolution that finished after a failed
        /// refresh.
        fn complete_refresh_with(&self, vid: ResolvedVid) {
            self.completed.write().unwrap().insert(vid.id.clone(), vid);
        }
        /// The next refresh signals `entered`, then waits for `release`.
        fn block_next_refresh(
            &self,
            entered: std::sync::mpsc::Sender<()>,
            release: std::sync::mpsc::Receiver<()>,
        ) {
            *self.block.lock().unwrap() = Some((entered, release));
        }
    }

    impl VidResolver for CountingResolver {
        fn resolve(&self, vid: &str) -> Result<ResolvedVid, TspError> {
            self.current
                .read()
                .unwrap()
                .get(vid)
                .cloned()
                .ok_or_else(|| TspError::VidNotFound(vid.to_string()))
        }

        fn refresh(&self, vid: &str) -> Result<ResolvedVid, TspError> {
            self.refreshes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let block = self.block.lock().unwrap().take();
            if let Some((entered, release)) = block {
                entered.send(()).unwrap();
                release.recv().unwrap();
            }
            if self.refresh_fails.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(TspError::DidResolution(format!(
                    "{vid}: source unavailable"
                )));
            }
            if let Some(rotated) = self.rotated.write().unwrap().remove(vid) {
                self.current
                    .write()
                    .unwrap()
                    .insert(vid.to_string(), rotated.clone());
                return Ok(rotated);
            }
            self.resolve(vid)
        }

        fn completed_refresh(&self, vid: &str) -> Option<ResolvedVid> {
            self.completed.read().unwrap().get(vid).cloned()
        }
    }

    /// Bob, holding a relationship with Alice, resolving key state himself,
    /// with a clock and resolver the test drives.
    fn bob_with_resolver() -> (TspAgent, std::sync::Arc<ManualClock>) {
        let clock = std::sync::Arc::new(ManualClock::new());
        let bob = TspAgent::new().with_clock(Box::new(clock.clone()));
        (bob, clock)
    }

    /// §7.4.2: a verification failure inside an established relationship may be
    /// a rotation not yet observed, so the VID is re-resolved and the
    /// verification retried once before the message is discarded.
    #[test]
    fn a_rotation_is_recovered_by_retrying_once() {
        let alice_old = PrivateVid::generate("did:example:alice");
        let alice_new = PrivateVid::generate("did:example:alice");
        let b = PrivateVid::generate("did:example:bob");

        // Bob holds Alice's *old* key state; the resolver has the new one ready.
        let resolver = std::sync::Arc::new(CountingResolver::default());
        resolver.insert(alice_old.to_resolved());
        resolver.insert(b.to_resolved());
        resolver.stage_rotation(alice_new.to_resolved());

        let (bob, _clock) = bob_with_resolver();
        let bob = bob.with_resolver(Box::new(resolver.clone()));
        bob.add_private_vid(b.clone());
        bob.store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::Bidirectional,
        );

        // Alice signs with her new key, which Bob does not yet know.
        let alice = TspAgent::new();
        alice.add_private_vid(alice_new.clone());
        alice.add_verified_vid(b.to_resolved());
        let packed = alice
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"after rotation",
                MessageType::Direct,
            )
            .unwrap();

        let got = bob.receive("did:example:bob", &packed.bytes).unwrap();
        assert_eq!(got.payload, b"after rotation");
        assert_eq!(resolver.refreshes(), 1, "exactly one retry");
    }

    /// Outside a relationship a failure is discarded at once — otherwise
    /// anyone could make the endpoint resolve by sending it noise.
    #[test]
    fn a_failure_outside_a_relationship_does_not_resolve() {
        let alice_old = PrivateVid::generate("did:example:alice");
        let alice_new = PrivateVid::generate("did:example:alice");
        let b = PrivateVid::generate("did:example:bob");

        let resolver = std::sync::Arc::new(CountingResolver::default());
        resolver.insert(alice_old.to_resolved());
        resolver.stage_rotation(alice_new.to_resolved());

        let (bob, _clock) = bob_with_resolver();
        let bob = bob.with_resolver(Box::new(resolver.clone()));
        bob.add_private_vid(b.clone());
        // No relationship recorded.

        let alice = TspAgent::new();
        alice.add_private_vid(alice_new);
        alice.add_verified_vid(b.to_resolved());
        let packed = alice
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"noise",
                MessageType::Direct,
            )
            .unwrap();

        assert!(bob.receive("did:example:bob", &packed.bytes).is_err());
        assert_eq!(resolver.refreshes(), 0, "must not resolve for a stranger");
    }

    /// §7.4.2: resolution of any one peer is rate limited, because it can be
    /// provoked by messages the endpoint has not authenticated.
    #[test]
    fn repeated_failures_resolve_only_once_within_the_rate_limit() {
        let alice_real = PrivateVid::generate("did:example:alice");
        let alice_wrong = PrivateVid::generate("did:example:alice");
        let b = PrivateVid::generate("did:example:bob");

        let resolver = std::sync::Arc::new(CountingResolver::default());
        resolver.insert(alice_wrong.to_resolved()); // Bob's view never becomes right
        let (bob, clock) = bob_with_resolver();
        let bob = bob.with_resolver(Box::new(resolver.clone()));
        bob.add_private_vid(b.clone());
        bob.store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::Bidirectional,
        );

        let alice = TspAgent::new();
        alice.add_private_vid(alice_real);
        alice.add_verified_vid(b.to_resolved());

        for _ in 0..5 {
            let packed = alice
                .pack_message(
                    "did:example:alice",
                    "did:example:bob",
                    b"never verifies",
                    MessageType::Direct,
                )
                .unwrap();
            assert!(bob.receive("did:example:bob", &packed.bytes).is_err());
        }
        assert_eq!(
            resolver.refreshes(),
            1,
            "five failures inside the limit must provoke one resolution"
        );

        // Past the limit, one more is allowed.
        clock.advance(std::time::Duration::from_secs(61));
        let packed = alice
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"never verifies",
                MessageType::Direct,
            )
            .unwrap();
        assert!(bob.receive("did:example:bob", &packed.bytes).is_err());
        assert_eq!(resolver.refreshes(), 2);
    }

    /// §7.4.2: a message arriving after a silence longer than the
    /// re-verification threshold prompts a refresh before it is acted on.
    #[test]
    fn a_message_after_a_long_silence_refreshes_first() {
        let a = PrivateVid::generate("did:example:alice");
        let b = PrivateVid::generate("did:example:bob");

        let resolver = std::sync::Arc::new(CountingResolver::default());
        resolver.insert(a.to_resolved());

        let (bob, clock) = bob_with_resolver();
        let bob = bob.with_resolver(Box::new(resolver.clone()));
        bob.add_private_vid(b.clone());
        bob.store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::Bidirectional,
        );

        let alice = TspAgent::new();
        alice.add_private_vid(a);
        alice.add_verified_vid(b.to_resolved());
        let send = || {
            alice
                .pack_message(
                    "did:example:alice",
                    "did:example:bob",
                    b"hello",
                    MessageType::Direct,
                )
                .unwrap()
        };

        // First message: no prior record, so no silence to measure.
        bob.receive("did:example:bob", &send().bytes).unwrap();
        assert_eq!(resolver.refreshes(), 0);

        // Well inside the threshold.
        clock.advance(std::time::Duration::from_secs(60));
        bob.receive("did:example:bob", &send().bytes).unwrap();
        assert_eq!(resolver.refreshes(), 0);

        // Past it.
        clock.advance(std::time::Duration::from_secs(60 * 60 * 25));
        bob.receive("did:example:bob", &send().bytes).unwrap();
        assert_eq!(resolver.refreshes(), 1, "a dormant relationship resuming");
    }

    /// Bob in a relationship with Alice, who has been silent past the
    /// re-verification threshold, with a resolver whose refreshes the test
    /// can make fail. Returns a closure that packs a message from Alice.
    fn bob_after_a_silence() -> (
        TspAgent,
        std::sync::Arc<ManualClock>,
        std::sync::Arc<CountingResolver>,
        impl Fn() -> PackedMessage,
    ) {
        let a = PrivateVid::generate("did:example:alice");
        let b = PrivateVid::generate("did:example:bob");

        let resolver = std::sync::Arc::new(CountingResolver::default());
        resolver.insert(a.to_resolved());

        let (bob, clock) = bob_with_resolver();
        let bob = bob.with_resolver(Box::new(resolver.clone()));
        bob.add_private_vid(b.clone());
        bob.store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::Bidirectional,
        );

        let alice = TspAgent::new();
        alice.add_private_vid(a);
        alice.add_verified_vid(b.to_resolved());
        let send = move || {
            alice
                .pack_message(
                    "did:example:alice",
                    "did:example:bob",
                    b"hello",
                    MessageType::Direct,
                )
                .unwrap()
        };

        bob.receive("did:example:bob", &send().bytes).unwrap();
        clock.advance(std::time::Duration::from_secs(60 * 60 * 25));
        (bob, clock, resolver, send)
    }

    /// After a silence, a refresh that fails leaves the key state unconfirmed,
    /// and it stays unconfirmed until a refresh succeeds: messages inside the
    /// rate limit are discarded too, not verified against the key we held.
    #[test]
    fn after_a_failed_refresh_messages_wait_for_a_successful_one() {
        let (bob, clock, resolver, send) = bob_after_a_silence();
        resolver.set_refresh_fails(true);

        let err = bob.receive("did:example:bob", &send().bytes).unwrap_err();
        assert!(matches!(err, TspError::Discarded(_)), "got {err:?}");
        assert_eq!(resolver.refreshes(), 1);
        assert_eq!(bob.key_state_refresh_failures("did:example:alice"), 1);

        for _ in 0..3 {
            clock.advance(std::time::Duration::from_secs(10));
            let err = bob.receive("did:example:bob", &send().bytes).unwrap_err();
            assert!(
                matches!(&err, TspError::Discarded(m) if m.contains("not confirmed")),
                "got {err:?}"
            );
        }
        assert_eq!(
            resolver.refreshes(),
            1,
            "the rate limit still bounds resolution"
        );

        resolver.set_refresh_fails(false);
        clock.advance(std::time::Duration::from_secs(31));
        let got = bob.receive("did:example:bob", &send().bytes).unwrap();
        assert_eq!(got.payload, b"hello");
        assert_eq!(resolver.refreshes(), 2);
        assert_eq!(bob.key_state_refresh_failures("did:example:alice"), 0);
    }

    /// Consecutive failed refreshes lengthen the wait before the next one,
    /// to a bound, and a success resets it.
    #[test]
    fn failed_refreshes_are_retried_with_a_bounded_backoff() {
        let (bob, clock, resolver, send) = bob_after_a_silence();
        resolver.set_refresh_fails(true);

        assert!(bob.receive("did:example:bob", &send().bytes).is_err());
        clock.advance(std::time::Duration::from_secs(60));
        assert!(bob.receive("did:example:bob", &send().bytes).is_err());
        assert_eq!(resolver.refreshes(), 2);
        assert_eq!(bob.key_state_refresh_failures("did:example:alice"), 2);

        // Two failures in a row: the next attempt waits two limits.
        clock.advance(std::time::Duration::from_secs(60));
        assert!(bob.receive("did:example:bob", &send().bytes).is_err());
        assert_eq!(resolver.refreshes(), 2);
        clock.advance(std::time::Duration::from_secs(60));
        resolver.set_refresh_fails(false);
        bob.receive("did:example:bob", &send().bytes).unwrap();
        assert_eq!(resolver.refreshes(), 3);
        assert_eq!(bob.key_state_refresh_failures("did:example:alice"), 0);
    }

    /// The fail-closed rule does not cost a peer anything after a refresh that
    /// worked: a message that fails to verify after a successful refresh does
    /// not stop the next good one inside the rate limit.
    #[test]
    fn after_a_successful_refresh_the_rate_limit_proceeds_on_the_fresh_state() {
        let (bob, clock, resolver, send) = bob_after_a_silence();

        let stranger = TspAgent::new();
        stranger.add_private_vid(PrivateVid::generate("did:example:alice"));
        stranger.add_verified_vid(bob.resolver.resolve("did:example:bob").unwrap());
        let wrongly_signed = stranger
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"hello",
                MessageType::Direct,
            )
            .unwrap();
        assert!(
            bob.receive("did:example:bob", &wrongly_signed.bytes)
                .is_err()
        );
        assert_eq!(resolver.refreshes(), 1);

        clock.advance(std::time::Duration::from_secs(5));
        bob.receive("did:example:bob", &send().bytes).unwrap();
        assert_eq!(resolver.refreshes(), 1);
    }

    /// The documented pattern with a `DidVidResolver`: its `refresh` always
    /// evicts and fails, and the application re-resolves with `resolve_did`.
    /// After that the key state counts as confirmed, so the peer is not shut
    /// out for good after one silence; before it, messages are discarded.
    #[cfg(feature = "did-resolver")]
    #[tokio::test]
    async fn a_did_resolver_refreshed_by_resolve_did_confirms_key_state() {
        use affinidi_did_resolver_cache_sdk::DIDCacheClient;
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
        use affinidi_encoding::{ED25519_PUB, encode_multikey};

        let mut a = PrivateVid::generate("placeholder");
        a.id = format!("did:key:{}", encode_multikey(ED25519_PUB, &a.verifying_key));
        let alice_did = a.id.clone();
        let b = PrivateVid::generate("did:example:bob");

        let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let resolver = std::sync::Arc::new(DidVidResolver::new(client));
        resolver.resolve_did(&alice_did).await.unwrap();

        let (bob, clock) = bob_with_resolver();
        let bob = bob.with_resolver(Box::new(resolver.clone()));
        bob.add_private_vid(b.clone());
        bob.store.set_relationship_state(
            "did:example:bob",
            &alice_did,
            RelationshipState::Bidirectional,
        );

        let alice = TspAgent::new();
        alice.add_private_vid(a);
        alice.add_verified_vid(b.to_resolved());
        let send = || {
            alice
                .pack_message(&alice_did, "did:example:bob", b"hello", MessageType::Direct)
                .unwrap()
        };

        bob.receive("did:example:bob", &send().bytes).unwrap();
        clock.advance(std::time::Duration::from_secs(60 * 60 * 25));

        let err = bob.receive("did:example:bob", &send().bytes).unwrap_err();
        assert!(matches!(err, TspError::Discarded(_)), "got {err:?}");
        assert!(
            bob.receive("did:example:bob", &send().bytes).is_err(),
            "evicted and not yet re-resolved"
        );

        resolver.resolve_did(&alice_did).await.unwrap();
        clock.advance(std::time::Duration::from_secs(1));
        let got = bob.receive("did:example:bob", &send().bytes).unwrap();
        assert_eq!(got.payload, b"hello");
        assert_eq!(bob.key_state_refresh_failures(&alice_did), 0);

        // Past the rate limit, later messages are fine too: the silence is
        // over, so no further refresh (and eviction) is due.
        clock.advance(std::time::Duration::from_secs(120));
        bob.receive("did:example:bob", &send().bytes).unwrap();
    }

    /// The same with a VID that was also registered locally
    /// (`add_verified_vid`): the re-resolved value replaces the local copy,
    /// rather than the old key being used.
    #[test]
    fn a_completed_refresh_replaces_a_locally_registered_copy() {
        let alice_old = PrivateVid::generate("did:example:alice");
        let alice_new = PrivateVid::generate("did:example:alice");

        let resolver = std::sync::Arc::new(CountingResolver::default());
        resolver.insert(alice_old.to_resolved());
        let (bob, _clock) = bob_with_resolver();
        let bob = bob.with_resolver(Box::new(resolver.clone()));
        bob.add_verified_vid(alice_old.to_resolved());

        resolver.set_refresh_fails(true);
        assert!(bob.resolver.refresh("did:example:alice").is_err());
        assert!(
            bob.resolver
                .completed_refresh("did:example:alice")
                .is_none()
        );

        resolver.complete_refresh_with(alice_new.to_resolved());
        let completed = bob.resolver.completed_refresh("did:example:alice").unwrap();
        assert_eq!(completed.signing_key, alice_new.verifying_key);
        assert_eq!(
            bob.resolver
                .resolve("did:example:alice")
                .unwrap()
                .signing_key,
            alice_new.verifying_key
        );
    }

    /// While one thread's refresh is in flight, a concurrent message after the
    /// silence is discarded with a reason that says so, and does not start a
    /// second refresh.
    #[test]
    fn a_message_during_an_in_flight_refresh_says_so() {
        let (bob, _clock, resolver, send) = bob_after_a_silence();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        resolver.block_next_refresh(entered_tx, release_rx);

        let first = send();
        let second = send();
        std::thread::scope(|scope| {
            let slow = scope.spawn(|| bob.receive("did:example:bob", &first.bytes));
            entered_rx.recv().unwrap();

            let err = bob.receive("did:example:bob", &second.bytes).unwrap_err();
            assert!(
                matches!(&err, TspError::Discarded(m) if m.contains("in progress")),
                "got {err:?}"
            );

            release_tx.send(()).unwrap();
            slow.join().unwrap().unwrap();
        });
        assert_eq!(resolver.refreshes(), 1);
    }

    /// A sender with no relationship is not tracked, so the tracker grows with
    /// relationships, not with every sender whose message verifies.
    #[test]
    fn senders_without_a_relationship_are_not_tracked() {
        let a = PrivateVid::generate("did:example:alice");
        let b = PrivateVid::generate("did:example:bob");
        let bob = TspAgent::new().with_relationship_policy(RelationshipPolicy::Ungated);
        bob.add_private_vid(b.clone());
        bob.add_verified_vid(a.to_resolved());

        let alice = TspAgent::new();
        alice.add_private_vid(a);
        alice.add_verified_vid(b.to_resolved());
        let packed = alice
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"hello",
                MessageType::Direct,
            )
            .unwrap();
        bob.receive("did:example:bob", &packed.bytes).unwrap();
        assert!(!bob.key_state.silent_longer_than(
            "did:example:alice",
            std::time::Duration::ZERO,
            u64::MAX
        ));
    }

    /// Cancelling the only relationship with a peer keeps its key-state
    /// bookkeeping (#1168, the SDK's semantics): cancelling and re-forming a
    /// relationship must not reset the peer's silence measurement or refresh
    /// back-off.
    #[test]
    fn cancelling_the_last_relationship_keeps_the_peers_key_state() {
        let (bob, _clock, _resolver, _send) = bob_after_a_silence();
        assert!(bob.key_state.silent_longer_than(
            "did:example:alice",
            std::time::Duration::ZERO,
            u64::MAX
        ));

        bob.send_relationship_cancel("did:example:bob", "did:example:alice")
            .unwrap();
        assert!(
            bob.key_state.silent_longer_than(
                "did:example:alice",
                std::time::Duration::ZERO,
                u64::MAX
            ),
            "the bookkeeping survives the cancellation"
        );
    }

    /// Peers whose relationships ended are retired, and retired key state is
    /// capped: past the limit the oldest is forgotten, and a re-formed
    /// relationship with it starts from no record (the pre-#1168 behaviour).
    #[test]
    fn retained_key_state_after_cancellations_is_bounded() {
        let bob = TspAgent::new().with_retained_key_state_limit(2);
        let b = PrivateVid::generate("did:example:bob");
        let bob_public = b.to_resolved();
        bob.add_private_vid(b);
        for i in 0..5 {
            let peer = TspAgent::new();
            let id = format!("did:example:peer-{i}");
            let p = PrivateVid::generate(id.as_str());
            bob.add_verified_vid(p.to_resolved());
            peer.add_private_vid(p);
            peer.add_verified_vid(bob_public.clone());
            let invite = peer
                .send_relationship_invite(&id, "did:example:bob")
                .unwrap();
            bob.receive("did:example:bob", &invite.bytes).unwrap();
            let accept = bob
                .send_relationship_accept("did:example:bob", &id)
                .unwrap();
            peer.receive(&id, &accept.bytes).unwrap();
            let cancel = peer
                .send_relationship_cancel(&id, "did:example:bob")
                .unwrap();
            bob.receive("did:example:bob", &cancel.bytes).unwrap();
            assert!(bob.key_state.retired_len() <= 2, "the cap holds");
        }
        assert_eq!(bob.key_state.retired_len(), 2);
        let seen = |vid: &str| {
            bob.key_state
                .silent_longer_than(vid, std::time::Duration::ZERO, u64::MAX)
        };
        assert!(seen("did:example:peer-4"), "the most recent is kept");
        assert!(!seen("did:example:peer-0"), "the oldest is forgotten");
    }

    /// The invite history is capped by pairs, oldest first.
    #[test]
    fn the_invite_history_is_bounded() {
        let store = TspStore::new();
        store.set_invite_history_limit(3);
        for i in 0..10u8 {
            store.record_seen_invite("did:example:bob", &format!("did:key:z{i}"), [i; 32]);
            assert!(store.invite_history_pairs() <= 3);
        }
        assert!(store.has_seen_invite("did:example:bob", "did:key:z9", &[9; 32]));
        assert!(
            !store.has_seen_invite("did:example:bob", "did:key:z0", &[0; 32]),
            "forgotten: a copy of it is treated as new"
        );
    }

    // ── The shared control core (#1168) ────────────────────────────────────

    /// A re-sent accept for a relationship already held is a no-op, not an
    /// invalid transition.
    #[test]
    fn a_duplicate_accept_is_idempotent() {
        let (alice, bob) = two_strangers();
        let invite = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        bob.receive("did:example:bob", &invite.bytes).unwrap();
        let accept = bob
            .send_relationship_accept("did:example:bob", "did:example:alice")
            .unwrap();
        alice.receive("did:example:alice", &accept.bytes).unwrap();
        let again = alice
            .receive("did:example:alice", &accept.bytes)
            .expect("a duplicate accept is accepted as a no-op");
        assert_eq!(again.outcome, ControlOutcome::None);
        assert_eq!(
            alice.relationship_state("did:example:alice", "did:example:bob"),
            RelationshipState::Bidirectional
        );
    }

    /// §7.2.4: the `Reply_Path` an invite carries is recorded, and forgotten
    /// with the relationship.
    #[test]
    fn an_invites_reply_path_is_recorded() {
        let (alice, bob) = two_strangers();
        let route = vec!["did:example:hop1".to_string(), "did:example:alice".into()];
        let packed = alice
            .pack_control(
                "did:example:alice",
                "did:example:bob",
                &ControlMessage::invite_routed(route.clone()),
            )
            .unwrap();
        bob.receive("did:example:bob", &packed.bytes).unwrap();
        assert_eq!(
            bob.reply_path("did:example:bob", "did:example:alice"),
            route
        );

        bob.send_relationship_cancel("did:example:bob", "did:example:alice")
            .unwrap();
        assert!(
            bob.reply_path("did:example:bob", "did:example:alice")
                .is_empty()
        );
    }

    /// §7.3: the owed answer to a cancellation can be packed once the
    /// relationship is gone, and the canceller ignores it rather than
    /// answering again.
    #[test]
    fn a_cancellation_answer_is_packed_and_not_answered_again() {
        let (alice, bob) = two_strangers();
        establish(&alice, &bob);
        let cancel = alice
            .send_relationship_cancel("did:example:alice", "did:example:bob")
            .unwrap();
        let got = bob.receive("did:example:bob", &cancel.bytes).unwrap();
        assert_eq!(got.outcome, ControlOutcome::ReplyToCancellation);
        let named = got.control.unwrap().reply.unwrap();
        let answer = bob
            .answer_cancellation("did:example:bob", "did:example:alice", named)
            .unwrap();
        assert!(matches!(
            alice.receive("did:example:alice", &answer.bytes),
            Err(TspError::Discarded(_))
        ));

        // Not while a relationship is held.
        establish(&alice, &bob);
        assert!(matches!(
            bob.answer_cancellation("did:example:bob", "did:example:alice", named),
            Err(TspError::Relationship(_))
        ));
    }

    /// §7.2.5: a referral the introduced VID signed is reported and changes
    /// nothing; one it did not sign is refused.
    #[test]
    fn a_referral_is_verified_and_not_applied() {
        let (alice, bob) = two_strangers();
        establish(&alice, &bob);
        let new_vid = PrivateVid::generate("did:example:alice-2");
        bob.add_verified_vid(new_vid.to_resolved());
        let alice_private = alice.store.get_private_vid("did:example:alice").unwrap();
        let bob_public = alice.resolver.resolve("did:example:bob").unwrap();

        let control = ControlMessage::invite_referral("did:example:alice-2");
        let signed = direct::pack_referral_invite(
            &control,
            "did:example:alice",
            "did:example:bob",
            &alice_private.signing_key,
            &new_vid.signing_key,
            &bob_public.encryption_key,
        )
        .unwrap();
        let got = bob.receive("did:example:bob", &signed.bytes).unwrap();
        assert_eq!(
            got.control.unwrap().referral.unwrap().new_vid,
            "did:example:alice-2"
        );
        assert_eq!(
            bob.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::Bidirectional,
            "the relationship it arrived on is not advanced"
        );

        // Signed by someone other than the introduced VID.
        let impostor = PrivateVid::generate("did:example:alice-2");
        let forged = direct::pack_referral_invite(
            &control,
            "did:example:alice",
            "did:example:bob",
            &alice_private.signing_key,
            &impostor.signing_key,
            &bob_public.encryption_key,
        )
        .unwrap();
        assert!(matches!(
            bob.receive("did:example:bob", &forged.bytes),
            Err(TspError::Discarded(_))
        ));
    }

    /// A VID that is replacing its Ed25519 key: it lists `keys`, the first of
    /// which is its `signing_key`.
    struct Listing {
        vid: ResolvedVid,
        keys: std::sync::Mutex<Vec<[u8; 32]>>,
    }

    impl VidResolver for Listing {
        fn resolve(&self, vid: &str) -> Result<ResolvedVid, TspError> {
            if vid != self.vid.id {
                return Err(TspError::VidNotFound(vid.to_string()));
            }
            let signing_key = self.keys.lock().unwrap()[0];
            Ok(ResolvedVid {
                signing_key,
                ..self.vid.clone()
            })
        }
        fn ed25519_keys(&self, _vid: &str) -> Vec<[u8; 32]> {
            self.keys.lock().unwrap().clone()
        }
    }

    /// Alice, her next key, and Bob who resolves her to `old` and `next`.
    fn replacing() -> (TspAgent, PrivateVid, TspAgent, std::sync::Arc<Listing>) {
        let old = PrivateVid::generate("did:example:alice");
        let next = PrivateVid::from_keys(
            "did:example:alice",
            PrivateVid::generate("x").signing_key,
            old.decryption_key,
        );
        let bob_vid = PrivateVid::generate("did:example:bob");
        let listing = std::sync::Arc::new(Listing {
            vid: old.to_resolved(),
            keys: std::sync::Mutex::new(vec![old.verifying_key, next.verifying_key]),
        });
        let bob = TspAgent::with_did_resolver(Box::new(listing.clone()));
        let alice = TspAgent::new();
        alice.add_verified_vid(bob_vid.to_resolved());
        alice.add_private_vid(next);
        bob.add_private_vid(bob_vid);
        for (agent, ours, theirs) in [
            (&alice, "did:example:alice", "did:example:bob"),
            (&bob, "did:example:bob", "did:example:alice"),
        ] {
            agent
                .store
                .set_relationship_state(ours, theirs, RelationshipState::Bidirectional);
        }
        (alice, old, bob, listing)
    }

    #[test]
    fn a_message_signed_with_the_second_listed_key_is_received() {
        let (alice, old, bob, listing) = replacing();
        let receive = |agent: &TspAgent| {
            let sent = agent
                .send("did:example:alice", "did:example:bob", b"hi")
                .unwrap();
            bob.receive("did:example:bob", &sent.bytes)
        };
        assert_eq!(receive(&alice).unwrap().payload, b"hi");

        let with = |vid: PrivateVid| {
            let agent = TspAgent::new();
            agent.add_verified_vid(
                bob.store
                    .get_private_vid("did:example:bob")
                    .unwrap()
                    .to_resolved(),
            );
            agent.add_private_vid(vid);
            agent.store.set_relationship_state(
                "did:example:alice",
                "did:example:bob",
                RelationshipState::Bidirectional,
            );
            agent
        };
        let before = with(old);
        receive(&before).expect("the first key counts while it is listed");

        // Retired: only the new key is listed.
        listing.keys.lock().unwrap().remove(0);
        receive(&alice).unwrap();
        assert!(matches!(receive(&before), Err(TspError::Verification(_))));
        let stranger = with(PrivateVid::generate("did:example:alice"));
        assert!(matches!(receive(&stranger), Err(TspError::Verification(_))));
    }

    #[test]
    fn a_vid_registered_with_its_own_key_keeps_that_key_alone() {
        let (alice, _, bob, listing) = replacing();
        let pinned = PrivateVid::generate("did:example:alice");
        bob.add_verified_vid(pinned.to_resolved());
        // Inside a relationship a refresh would replace the registered key.
        bob.store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::None,
        );
        let sent = alice
            .send("did:example:alice", "did:example:bob", b"hi")
            .unwrap();
        assert_eq!(listing.keys.lock().unwrap().len(), 2);
        assert!(matches!(
            bob.receive("did:example:bob", &sent.bytes),
            Err(TspError::Verification(_))
        ));
    }

    #[test]
    fn a_routed_layer_signed_with_the_second_listed_key_is_forwarded() {
        let (alice, _, bob, listing) = replacing();
        let carol = PrivateVid::generate("did:example:carol");
        alice.add_verified_vid(carol.to_resolved());
        let routed = alice
            .send_routed(
                "did:example:alice",
                "did:example:carol",
                &["did:example:bob"],
                b"hi",
            )
            .unwrap();
        assert!(matches!(
            bob.forward_routed("did:example:bob", &routed.bytes),
            Ok(ForwardOutcome::Deliver { .. })
        ));
        listing.keys.lock().unwrap().pop();
        assert!(matches!(
            bob.forward_routed("did:example:bob", &routed.bytes),
            Err(TspError::Verification(_))
        ));
    }

    #[test]
    fn a_referral_signed_with_the_second_listed_key_is_verified() {
        let (alice, _, bob, listing) = replacing();
        let next = alice.store.get_private_vid("did:example:alice").unwrap();
        let dave_vid = PrivateVid::generate("did:example:dave");
        let bob_vid = bob.store.get_private_vid("did:example:bob").unwrap();
        bob.add_verified_vid(dave_vid.to_resolved());
        let invite = direct::pack_referral_invite(
            &ControlMessage::invite_referral("did:example:alice"),
            "did:example:dave",
            "did:example:bob",
            &dave_vid.signing_key,
            &next.signing_key,
            &bob_vid.encryption_key,
        )
        .unwrap();
        bob.receive("did:example:bob", &invite.bytes).unwrap();
        listing.keys.lock().unwrap().pop();
        assert!(matches!(
            bob.receive("did:example:bob", &invite.bytes),
            Err(TspError::Discarded(_))
        ));
    }

    /// An accept that answers an invite this endpoint did not send is refused.
    #[test]
    fn an_accept_for_another_invite_is_refused() {
        let (alice, bob) = two_strangers();
        alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        let stray = bob
            .pack_control(
                "did:example:bob",
                "did:example:alice",
                &ControlMessage::accept([7u8; 32]),
            )
            .unwrap();
        assert!(matches!(
            alice.receive("did:example:alice", &stray.bytes),
            Err(TspError::Discarded(_))
        ));
        assert_eq!(
            alice.relationship_state("did:example:alice", "did:example:bob"),
            RelationshipState::Pending
        );
    }

    // ── Receive policy: signed-only messages (#1168) ────────────────────────

    fn signed_only(from: &TspAgent, payload: &[u8], kind: MessageType) -> Vec<u8> {
        let key = from.store.get_private_vid("did:example:alice").unwrap();
        pack_signed_only(
            payload,
            kind,
            "did:example:alice",
            "did:example:bob",
            &key.signing_key,
        )
        .unwrap()
        .bytes
    }

    /// The default accepts a signed-only message and reports it.
    #[test]
    fn by_default_a_signed_only_message_is_accepted() {
        let (alice, bob) = two_strangers();
        establish(&alice, &bob);
        let wire = signed_only(&alice, b"public", MessageType::Direct);
        let got = bob.receive("did:example:bob", &wire).unwrap();
        assert!(!got.confidential);
        assert_eq!(got.payload, b"public");
    }

    /// With the policy set, a signed-only application message is refused and
    /// a sealed one is not.
    #[test]
    fn a_confidential_only_endpoint_refuses_signed_only_messages() {
        let (alice, bob) = two_strangers();
        let bob = bob.with_receive_policy(ReceivePolicy::require_confidential());
        establish(&alice, &bob);
        let wire = signed_only(&alice, b"public", MessageType::Direct);
        assert!(matches!(
            bob.receive("did:example:bob", &wire),
            Err(TspError::Discarded(_))
        ));
        let sealed = alice
            .send("did:example:alice", "did:example:bob", b"private")
            .unwrap();
        assert!(
            bob.receive("did:example:bob", &sealed.bytes)
                .unwrap()
                .confidential
        );
    }

    /// A signed-only control message is refused before it touches
    /// relationship state.
    #[test]
    fn a_signed_only_control_message_changes_nothing_when_refused() {
        let (alice, bob) = two_strangers();
        let strict = bob.with_receive_policy(ReceivePolicy::require_confidential());
        let invite = signed_only(
            &alice,
            &ControlMessage::invite().encode(),
            MessageType::Control,
        );
        assert!(matches!(
            strict.receive("did:example:bob", &invite),
            Err(TspError::Discarded(_))
        ));
        assert_eq!(
            strict.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::None,
            "a refused invite records nothing"
        );

        // The same message is applied by an endpoint on the default policy.
        let (alice, lenient) = two_strangers();
        let invite = signed_only(
            &alice,
            &ControlMessage::invite().encode(),
            MessageType::Control,
        );
        let got = lenient.receive("did:example:bob", &invite).unwrap();
        assert!(!got.confidential);
        assert_eq!(
            lenient.relationship_state("did:example:bob", "did:example:alice"),
            RelationshipState::InviteReceived
        );
    }

    /// An endpoint that does not resolve key state itself takes no action of
    /// its own — §7.4.1, where the VID implementation maintains it.
    #[test]
    fn a_non_self_resolving_endpoint_never_refreshes() {
        let a = PrivateVid::generate("did:example:alice");
        let b = PrivateVid::generate("did:example:bob");

        let resolver = std::sync::Arc::new(CountingResolver::default());
        resolver.insert(a.to_resolved());

        let (bob, clock) = bob_with_resolver();
        let bob = bob
            .with_resolver(Box::new(resolver.clone()))
            .with_key_state_policy(KeyStatePolicy {
                self_resolving: false,
                ..Default::default()
            });
        bob.add_private_vid(b.clone());
        bob.store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::Bidirectional,
        );

        let alice = TspAgent::new();
        alice.add_private_vid(a);
        alice.add_verified_vid(b.to_resolved());
        let packed = alice
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"hello",
                MessageType::Direct,
            )
            .unwrap();
        bob.receive("did:example:bob", &packed.bytes).unwrap();

        clock.advance(std::time::Duration::from_secs(60 * 60 * 24 * 30));
        let packed = alice
            .pack_message(
                "did:example:alice",
                "did:example:bob",
                b"hello",
                MessageType::Direct,
            )
            .unwrap();
        bob.receive("did:example:bob", &packed.bytes).unwrap();

        assert_eq!(resolver.refreshes(), 0);
    }

    /// §5.3.3: "The final entry in the hop list is the destination's own VID
    /// with its intermediary, rather than the intermediary's VID in that
    /// relationship." Rev 2 put the intermediary's there.
    ///
    /// The identifier exposed to the source and to every intermediary along the
    /// route is therefore one the destination chose, and an intermediary can
    /// change the VIDs it uses without invalidating routing information its
    /// clients have already shared.
    #[test]
    fn a_route_ends_in_the_destinations_vid_not_the_exits() {
        let alice = TspAgent::new();
        let m1 = TspAgent::new();
        let m2 = TspAgent::new();

        let a = PrivateVid::generate("did:example:alice");
        let m1v = PrivateVid::generate("did:example:m1");
        let m2v = PrivateVid::generate("did:example:m2");
        let bv = PrivateVid::generate("did:example:bob");

        alice.add_private_vid(a);
        alice.add_verified_vid(m1v.to_resolved());
        alice.add_verified_vid(bv.to_resolved());
        m1.add_private_vid(m1v.clone());
        m1.add_verified_vid(alice.resolver.resolve("did:example:alice").unwrap());
        m1.add_verified_vid(m2v.to_resolved());
        m2.add_private_vid(m2v.clone());
        m2.add_verified_vid(m1v.to_resolved());
        m2.add_verified_vid(bv.to_resolved());

        let layer1 = alice
            .send_routed(
                "did:example:alice",
                "did:example:bob",
                &["did:example:m1", "did:example:m2"],
                b"hi bob",
            )
            .unwrap();

        // The route carried to the first hop ends in Bob's VID, not m2's.
        let at_m1 = m1.forward_routed("did:example:m1", &layer1.bytes).unwrap();
        let layer2 = match at_m1 {
            ForwardOutcome::Relay { to, message } => {
                assert_eq!(to, "did:example:m2");
                message
            }
            other => panic!("expected Relay, got {other:?}"),
        };

        // m2 is the exit, and what it delivers to is the destination's VID —
        // the last hop-list entry — rather than a VID of its own.
        match m2.forward_routed("did:example:m2", &layer2.bytes).unwrap() {
            ForwardOutcome::Deliver { to, .. } => assert_eq!(to, "did:example:bob"),
            other => panic!("expected Deliver, got {other:?}"),
        }
    }
}
