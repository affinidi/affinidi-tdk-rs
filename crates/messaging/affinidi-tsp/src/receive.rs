//! The one TSP receive path: addressing, the relationship lookup, key-state
//! freshness (Rev 3 §7.4.2) and verification, shared by [`TspAgent`] and the
//! messaging SDK (#1141).
//!
//! It is async so an endpoint that resolves VIDs over the network (the SDK)
//! can await the resolution, and generic over two small traits so an
//! endpoint with synchronous parts ([`TspAgent`], with an in-memory store and
//! a [`VidResolver`]) runs the same code: [`SyncVidResolver`] adapts a
//! synchronous resolver, every future it produces is ready at once, and
//! [`TspAgent::receive`] completes the whole receive in a single poll.
//!
//! What it does not do is apply a control message to relationship state:
//! that is [`inbound_control::apply_control`](crate::inbound_control::apply_control),
//! which both endpoints run over their own stores (an in-memory
//! [`TspStore`](crate::store::TspStore), and the SDK's durable
//! `RelationshipStore`). Nor does it apply the §7.2.2 relationship gate,
//! because which messages the gate covers depends on what the caller does with
//! control and padding messages; [`Verified::admits_application_message`]
//! answers it.
//!
//! [`TspAgent`]: crate::TspAgent
//! [`TspAgent::receive`]: crate::TspAgent::receive

use std::future::Future;

use crate::error::TspError;
use crate::keystate::{KeyStatePolicy, KeyStateTracker, RefreshStatus};
use crate::message::direct::{self, DecryptionKey, SignatureScheme, UnpackedMessage, VerifyingKey};
use crate::message::envelope::Envelope;
use crate::relationship::RelationshipState;
use crate::vid::ResolvedVid;
use crate::vid::resolver::VidResolver;

/// Resolves a VID to its current key state, possibly over the network.
///
/// The async counterpart of [`VidResolver`]; [`SyncVidResolver`] adapts one.
pub trait AsyncVidResolver: Send + Sync {
    /// Resolve `vid`, from a cache where the resolver keeps one.
    fn resolve(&self, vid: &str) -> impl Future<Output = Result<ResolvedVid, TspError>> + Send;

    /// Resolve `vid` again from its provenance chain, bypassing any cache
    /// (§7.4.2: the cached value is precisely what may have gone stale).
    fn refresh(&self, vid: &str) -> impl Future<Output = Result<ResolvedVid, TspError>> + Send;

    /// Whether [`refresh`](Self::refresh) of `vid` can be asked for now. An
    /// error ends the receive as a refresh that failed would, but is not
    /// counted as one: a resolver that looks key state up in the background
    /// answers so until it has it. By default it always can.
    fn ready_to_refresh(&self, _vid: &str) -> impl Future<Output = Result<(), TspError>> + Send {
        std::future::ready(Ok(()))
    }

    /// Key state for `vid` that the resolver re-resolved from its provenance
    /// chain on its own since a refresh failed, if it has any. See
    /// [`VidResolver::completed_refresh`]. The default has none.
    fn completed_refresh(&self, _vid: &str) -> impl Future<Output = Option<ResolvedVid>> + Send {
        std::future::ready(None)
    }

    /// Every Ed25519 key `vid` lists for signing, in its order and each once,
    /// from the key state the last [`resolve`](Self::resolve) or
    /// [`refresh`](Self::refresh) of it returned.
    ///
    /// Asked for only when a message does not verify with
    /// [`ResolvedVid::signing_key`], the first of them: a VID that is replacing
    /// a key lists both. Keys the VID no longer lists must not be returned. The
    /// default returns none, so that only `signing_key` counts.
    fn ed25519_keys(&self, _vid: &str) -> impl Future<Output = Vec<[u8; 32]>> + Send {
        std::future::ready(Vec::new())
    }

    /// The ML-DSA-65 verifying key `vid` publishes under `authentication`, from
    /// the key state the last [`resolve`](Self::resolve) or
    /// [`refresh`](Self::refresh) of it returned.
    ///
    /// [`ResolvedVid`] carries only an Ed25519 key, so a message signed under
    /// §8.1's ML-DSA-65 scheme needs this to verify. Asked only for such a
    /// message, and only by [`receive_with_keys`]. The default publishes none,
    /// which refuses every ML-DSA-65-signed message: a resolver that can
    /// read the key must override it.
    #[cfg(feature = "pq")]
    fn ml_dsa_65_key(
        &self,
        _vid: &str,
    ) -> impl Future<Output = Result<Option<MlDsa65Key>, TspError>> + Send {
        std::future::ready(Ok(None))
    }

    /// Every ML-DSA-65 key `vid` publishes under `authentication`, in its order
    /// and each once, from the same key state as
    /// [`ml_dsa_65_key`](Self::ml_dsa_65_key), which is the default's only
    /// answer.
    #[cfg(feature = "pq")]
    fn ml_dsa_65_keys(
        &self,
        vid: &str,
    ) -> impl Future<Output = Result<Vec<MlDsa65Key>, TspError>> + Send {
        async move { Ok(self.ml_dsa_65_key(vid).await?.into_iter().collect()) }
    }
}

/// An ML-DSA-65 verifying key (FIPS 204, 1952 bytes).
#[cfg(feature = "pq")]
pub type MlDsa65Key = Box<[u8; crate::crypto::ml_dsa::PK_LEN]>;

/// The relationship state the receive path needs to read.
pub trait RelationshipLookup: Send + Sync {
    /// The state of the relationship between `our_vid` and `their_vid`.
    fn relationship_state(
        &self,
        our_vid: &str,
        their_vid: &str,
    ) -> impl Future<Output = Result<RelationshipState, TspError>> + Send;
}

/// A synchronous [`VidResolver`] as an [`AsyncVidResolver`]: every future is
/// ready immediately.
pub struct SyncVidResolver<'a, R: VidResolver + ?Sized>(pub &'a R);

impl<R: VidResolver + ?Sized> AsyncVidResolver for SyncVidResolver<'_, R> {
    fn resolve(&self, vid: &str) -> impl Future<Output = Result<ResolvedVid, TspError>> + Send {
        std::future::ready(self.0.resolve(vid))
    }

    fn refresh(&self, vid: &str) -> impl Future<Output = Result<ResolvedVid, TspError>> + Send {
        std::future::ready(self.0.refresh(vid))
    }

    fn completed_refresh(&self, vid: &str) -> impl Future<Output = Option<ResolvedVid>> + Send {
        std::future::ready(self.0.completed_refresh(vid))
    }

    fn ed25519_keys(&self, vid: &str) -> impl Future<Output = Vec<[u8; 32]>> + Send {
        std::future::ready(self.0.ed25519_keys(vid))
    }
}

impl RelationshipLookup for crate::store::TspStore {
    fn relationship_state(
        &self,
        our_vid: &str,
        their_vid: &str,
    ) -> impl Future<Output = Result<RelationshipState, TspError>> + Send {
        std::future::ready(Ok(crate::store::TspStore::relationship_state(
            self, our_vid, their_vid,
        )))
    }
}

/// The two ids a TSP message has, computed from the same wire bytes.
///
/// A mediator stores and deletes a TSP message by the SHA-256 of its stored
/// form, and the SDK reports the SHA-256 of the wire bytes as the message's
/// hop id ([`MetaEnvelope::sha256`](crate::MetaEnvelope::sha256)). The
/// `messaging-core` adapter's `ReceivedMessage::id` is the BLAKE2s-256 of the
/// same bytes ([`direct::message_digest_bytes`]). Neither changes; this names
/// both so one can be found from the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MessageIds {
    /// SHA-256 of the wire bytes: the hop id.
    pub hop_id: [u8; 32],
    /// BLAKE2s-256 of the wire bytes: the adapter's `ReceivedMessage::id`
    /// (hex-encoded there).
    pub message_id: [u8; 32],
}

/// Both ids of the TSP message `wire`.
pub fn message_ids(wire: &[u8]) -> MessageIds {
    MessageIds {
        hop_id: direct::sha256(wire),
        message_id: direct::message_digest_bytes(wire),
    }
}

/// What the receive path needs besides the message: where to resolve keys,
/// where to read relationships, the freshness bookkeeping and policy, and the
/// time.
pub struct ReceiveContext<'a, R: ?Sized, S: ?Sized> {
    /// Resolves the sender's key state.
    pub resolver: &'a R,
    /// Reads the relationship with the sender.
    pub relationships: &'a S,
    /// Per-peer freshness bookkeeping. One tracker must always be fed from
    /// one clock.
    pub key_state: &'a KeyStateTracker,
    /// How key state is kept fresh.
    pub policy: &'a KeyStatePolicy,
    /// The current time, in the tracker's milliseconds.
    pub now_ms: u64,
}

/// A message that verified as its sender's.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Verified {
    /// The opened message.
    pub unpacked: UnpackedMessage,
    /// The relationship with the sender when the message arrived, before any
    /// control message in it was applied.
    pub relationship: RelationshipState,
    /// The message's ids.
    pub ids: MessageIds,
}

impl Verified {
    /// Does the relationship held when the message arrived admit an
    /// application message (§7.2.2)?
    pub fn admits_application_message(&self) -> bool {
        self.relationship.admits_application_message()
    }
}

/// What a receiving endpoint refuses beyond what verification refuses, set
/// per endpoint ([`TspAgent::with_receive_policy`](crate::TspAgent::with_receive_policy),
/// and the messaging SDK's TSP configuration).
///
/// The default accepts everything that verifies, as [`receive`] always has.
/// `#[non_exhaustive]`: build one from [`ReceivePolicy::default`] or the
/// constructors.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceivePolicy {
    /// Refuse a signed-only (non-confidential, Rev 3 §3.5) message — control
    /// messages included — with [`TspError::Discarded`].
    ///
    /// §3.5 lets a sender publish a message signed but not sealed. It verifies
    /// just as a sealed one does, so without this every consumer that relies
    /// on confidentiality has to check
    /// [`UnpackedMessage::confidential`] itself; with it a signed-only
    /// message never reaches the consumer, and a signed-only control message
    /// never changes relationship state. The refusal comes after the message
    /// verified, and before the sender is recorded as seen.
    pub require_confidential: bool,
}

impl ReceivePolicy {
    /// Accept signed-only messages (the default).
    pub const fn accept_signed_only() -> Self {
        Self {
            require_confidential: false,
        }
    }

    /// Refuse signed-only messages; accept only sealed ones.
    pub const fn require_confidential() -> Self {
        Self {
            require_confidential: true,
        }
    }

    /// Refuse `unpacked` if this policy does not admit it.
    fn check(&self, unpacked: &UnpackedMessage) -> Result<(), TspError> {
        if self.require_confidential && !unpacked.confidential {
            return Err(TspError::Discarded(format!(
                "signed-only (non-confidential) {:?} message from {} refused: this endpoint \
                 requires confidentiality",
                unpacked.message_type, unpacked.sender
            )));
        }
        Ok(())
    }
}

/// [`receive_with_policy`] under the default [`ReceivePolicy`], which accepts
/// signed-only messages.
pub async fn receive<R, S>(
    ctx: &ReceiveContext<'_, R, S>,
    our_vid: &str,
    our_decryption_key: &[u8; 32],
    wire: &[u8],
) -> Result<Verified, TspError>
where
    R: AsyncVidResolver + ?Sized,
    S: RelationshipLookup + ?Sized,
{
    receive_with_policy(
        ctx,
        &ReceivePolicy::default(),
        our_vid,
        our_decryption_key,
        wire,
    )
    .await
}

/// Open `wire`, addressed to `our_vid`, with `our_decryption_key`, verifying it
/// against its sender's key state kept fresh per Rev 3 §7.4.2, and refusing
/// what `policy` refuses.
///
/// Two occasions refresh the sender's key state, both only where this
/// endpoint resolves key state for itself ([`KeyStatePolicy::self_resolving`])
/// and holds a relationship with the sender:
///
/// * a message arriving after a silence longer than the re-verification
///   threshold is not acted on until the key state is confirmed — the case
///   that matters under compromise, since stale key state is internally
///   consistent, so a message signed with a compromised key verifies and gives
///   no warning. Confirmed means a refresh succeeded (now or, inside the rate
///   limit, the latest one), or the resolver re-resolved the VID itself since
///   one failed; otherwise the receive fails with
///   [`TspError::KeyStateUnconfirmed`], which may clear: leave the message
///   queued and receive it again later;
/// * a verification failure is retried once after a refresh, since the failure
///   may be a rotation not yet observed. A failure against freshly resolved
///   (or recently and successfully refreshed) key state is definitive and is
///   returned as is; one where the refresh failed, or the last one failed or
///   has not finished, is [`TspError::KeyStateUnconfirmed`], carrying the
///   verification failure.
///
/// Outside a relationship neither applies and a failure is returned at once,
/// or anyone could make this endpoint resolve by sending it noise. A sender
/// inside a relationship is recorded as seen once its message verifies; one
/// outside is not, so the tracker grows with relationships rather than with
/// senders. A caller whose control handling forms a relationship records the
/// sender itself ([`KeyStateTracker::record_seen`]).
pub async fn receive_with_policy<R, S>(
    ctx: &ReceiveContext<'_, R, S>,
    policy: &ReceivePolicy,
    our_vid: &str,
    our_decryption_key: &[u8; 32],
    wire: &[u8],
) -> Result<Verified, TspError>
where
    R: AsyncVidResolver + ?Sized,
    S: RelationshipLookup + ?Sized,
{
    receive_with_keys(
        ctx,
        policy,
        our_vid,
        &[DecryptionKey::X25519(our_decryption_key)],
        false,
        wire,
    )
    .await
}

/// [`receive_with_policy`] for a receiver that may hold more than one
/// decryption key, of either KEM, and may require post-quantum protection.
///
/// - **`decryption_keys`**: the receiver's *active* keys. A message is opened
///   with them in the order [`direct::unpack_trying`] gives (`keys/_shared/0.5`
///   §10.3): every `MLKEM768-X25519` key first, then every X25519 key.
/// - **`require_pq`**: the receiver's effective posture is `pq`
///   (`vta/dids/_shared/0.5` §21.6 item 3). Then an Ed25519 signature, a
///   message sealed to an X25519 key, a sealed box and a signed-only message
///   are all refused with [`TspError::PqRequired`].
///
/// The sender's key is one of the scheme its signature names
/// ([`direct::signature_scheme`]): Ed25519 from its [`ResolvedVid`] and, where
/// that one does not verify, [`AsyncVidResolver::ed25519_keys`]; ML-DSA-65
/// from [`AsyncVidResolver::ml_dsa_65_keys`] after the same resolution. Key
/// state is kept fresh exactly as [`receive_with_policy`] describes, which is
/// this with one X25519 key and nothing required.
pub async fn receive_with_keys<R, S>(
    ctx: &ReceiveContext<'_, R, S>,
    policy: &ReceivePolicy,
    our_vid: &str,
    decryption_keys: &[DecryptionKey<'_>],
    require_pq: bool,
    wire: &[u8],
) -> Result<Verified, TspError>
where
    R: AsyncVidResolver + ?Sized,
    S: RelationshipLookup + ?Sized,
{
    let (envelope, _) = Envelope::decode(wire)?;
    if envelope.receiver != our_vid {
        return Err(TspError::InvalidMessage(format!(
            "message addressed to {}, not {our_vid}",
            envelope.receiver
        )));
    }
    let sender = envelope.sender;

    let relationship = ctx
        .relationships
        .relationship_state(our_vid, &sender)
        .await?;
    let established = relationship.admits_application_message();
    let watching = ctx.policy.self_resolving && established;

    let mut sender_resolved = ctx.resolver.resolve(&sender).await?;
    if watching
        && ctx.key_state.silent_longer_than(
            &sender,
            ctx.policy.reverification_threshold,
            ctx.now_ms,
        )
    {
        sender_resolved = confirm_key_state_after_silence(ctx, &sender).await?;
    }

    let unpacked = match open(
        ctx,
        &sender,
        &sender_resolved,
        decryption_keys,
        require_pq,
        wire,
    )
    .await
    {
        Ok(unpacked) => unpacked,
        Err(first_error) => {
            if !watching {
                return Err(first_error);
            }
            match refresh_key_state(ctx, &sender).await {
                // Verified against freshly resolved key state, so a failure now
                // is definitive.
                Ok(KeyStateRefresh::Fresh(fresh)) => {
                    open(ctx, &sender, &fresh, decryption_keys, require_pq, wire).await?
                }
                Ok(KeyStateRefresh::RateLimited) => match ctx.key_state.refresh_status(&sender) {
                    // The latest refresh succeeded: the key state we verified
                    // against is current, so the failure stands.
                    RefreshStatus::Succeeded | RefreshStatus::NeverAttempted => {
                        return Err(first_error);
                    }
                    // The latest refresh failed or has not finished: the key
                    // state is not known to be current, so the message may yet
                    // verify.
                    RefreshStatus::InFlight | RefreshStatus::Failed { .. } => {
                        return Err(TspError::KeyStateUnconfirmed {
                            reason: format!(
                                "message from {sender} did not verify and its key state could \
                                 not be refreshed (the last refresh failed or is in progress)"
                            ),
                            verification: Some(Box::new(first_error)),
                        });
                    }
                },
                // A refresh that failed shows nothing about the key: the
                // message may verify against the state it would have returned.
                Err(e) => {
                    return Err(TspError::KeyStateUnconfirmed {
                        reason: format!(
                            "message from {sender} did not verify and refreshing its key state \
                             failed: {e}"
                        ),
                        verification: Some(Box::new(first_error)),
                    });
                }
            }
        }
    };

    // A message the policy refuses has no effect at all, not even on the
    // silence measurement.
    policy.check(&unpacked)?;

    if established {
        ctx.key_state.record_seen(&sender, ctx.now_ms);
    }

    Ok(Verified {
        unpacked,
        relationship,
        ids: message_ids(wire),
    })
}

/// Open `wire` from `sender`, whose key state is `resolved`, verifying it with
/// the sender's key of the scheme its signature names.
///
/// The scheme is read here rather than once up front so that a frame too
/// malformed to name one fails where an unverifiable one does, and takes the
/// same refresh-and-retry path it always has.
///
/// One classical key and nothing required is [`direct::unpack`], exactly as
/// before keys of more than one type could be held.
async fn open<R, S>(
    ctx: &ReceiveContext<'_, R, S>,
    sender: &str,
    resolved: &ResolvedVid,
    decryption_keys: &[DecryptionKey<'_>],
    require_pq: bool,
    wire: &[u8],
) -> Result<UnpackedMessage, TspError>
where
    R: AsyncVidResolver + ?Sized,
    S: RelationshipLookup + ?Sized,
{
    // A frame that names no scheme it can read goes down the Ed25519 path, so
    // it fails with the error `direct::unpack` gives it (a revision mismatch
    // attributed as one, say) rather than a bare parse error.
    let scheme = direct::signature_scheme(wire).unwrap_or(SignatureScheme::Ed25519);
    match scheme {
        SignatureScheme::Ed25519 => {
            let with = |signing_key: &[u8; 32]| {
                if let ([DecryptionKey::X25519(key)], false) = (decryption_keys, require_pq) {
                    return direct::unpack(wire, key, signing_key);
                }
                direct::unpack_trying(
                    wire,
                    decryption_keys,
                    VerifyingKey::Ed25519(signing_key),
                    require_pq,
                )
                .map(|(unpacked, _)| unpacked)
            };
            let first = match with(&resolved.signing_key) {
                Err(e) if e.is_verification() => e,
                result => return result,
            };
            let listed = ctx.resolver.ed25519_keys(sender).await;
            match other_signing_key(&listed, &resolved.signing_key, |others| {
                let keys: Vec<_> = others.iter().map(|k| VerifyingKey::Ed25519(k)).collect();
                direct::signing_key_index(wire, &keys)
            }) {
                Some(key) => with(&key),
                None => Err(first),
            }
        }
        #[cfg(feature = "pq")]
        SignatureScheme::MlDsa65 => {
            let keys = ctx.resolver.ml_dsa_65_keys(sender).await?;
            let key = match keys.as_slice() {
                [] => {
                    return Err(TspError::DidResolution(format!(
                        "message from {sender} is signed with ML-DSA-65, and {sender} publishes \
                         no ML-DSA-65 key under authentication"
                    )));
                }
                [only] => only,
                [first, ..] => {
                    let listed: Vec<_> = keys.iter().map(|k| VerifyingKey::MlDsa65(k)).collect();
                    direct::signing_key_index(wire, &listed).map_or(first, |index| &keys[index])
                }
            };
            direct::unpack_trying(
                wire,
                decryption_keys,
                VerifyingKey::MlDsa65(key),
                require_pq,
            )
            .map(|(unpacked, _)| unpacked)
        }
        #[allow(unreachable_patterns)]
        _ => {
            let _ = (ctx, sender);
            Err(TspError::InvalidMessage(format!(
                "message from {sender} is signed under {scheme:?}, which this build cannot verify"
            )))
        }
    }
}

/// The key of `listed` that `search` finds to have signed, when `first` has
/// not. `search` gets the other keys and gives a position among them.
///
/// Nothing is tried unless `listed` has `first`: then it is the key state
/// `first` was read from. It is not for a VID registered with a key of its own,
/// or one whose document changed in between.
pub(crate) fn other_signing_key(
    listed: &[[u8; 32]],
    first: &[u8; 32],
    search: impl FnOnce(&[&[u8; 32]]) -> Option<usize>,
) -> Option<[u8; 32]> {
    if listed.len() < 2 || !listed.contains(first) {
        return None;
    }
    let others: Vec<_> = listed.iter().filter(|key| *key != first).collect();
    search(&others).map(|index| *others[index])
}

fn unconfirmed(reason: String) -> TspError {
    TspError::KeyStateUnconfirmed {
        reason,
        verification: None,
    }
}

/// What [`refresh_key_state`] did.
enum KeyStateRefresh {
    /// The VID was resolved again and this is its current key state.
    Fresh(ResolvedVid),
    /// The rate limit is in force, so nothing was resolved.
    RateLimited,
}

/// The key state to verify a message from `vid` against, after a silence
/// longer than the re-verification threshold, or a `KeyStateUnconfirmed` error when it
/// cannot be confirmed.
///
/// Inside the rate limit: after a refresh that succeeded, the state the
/// resolver holds is that refresh's, so it is used; while a refresh is in
/// flight elsewhere, or after one that failed, the message is discarded (the
/// sender's retry finds the outcome), and the next attempt comes later after
/// each failure in a row ([`KeyStateTracker::next_resolution_at_ms`]).
async fn confirm_key_state_after_silence<R, S>(
    ctx: &ReceiveContext<'_, R, S>,
    vid: &str,
) -> Result<ResolvedVid, TspError>
where
    R: AsyncVidResolver + ?Sized,
    S: RelationshipLookup + ?Sized,
{
    if matches!(
        ctx.key_state.refresh_status(vid),
        RefreshStatus::Failed { .. }
    ) && let Some(resolved) = ctx.resolver.completed_refresh(vid).await
    {
        ctx.key_state.record_confirmed_after_failed_refresh(vid);
        return Ok(resolved);
    }

    match refresh_key_state(ctx, vid).await {
        Ok(KeyStateRefresh::Fresh(fresh)) => Ok(fresh),
        Ok(KeyStateRefresh::RateLimited) => {
            let next_in_ms = ctx
                .key_state
                .next_resolution_at_ms(vid, ctx.policy.resolution_rate_limit)
                .saturating_sub(ctx.now_ms);
            match ctx.key_state.refresh_status(vid) {
                RefreshStatus::Succeeded => ctx.resolver.resolve(vid).await,
                RefreshStatus::InFlight => Err(unconfirmed(format!(
                    "key state for {vid} is not confirmed after a silence: a refresh is in \
                     progress; send again once it completes"
                ))),
                RefreshStatus::Failed { consecutive } => Err(unconfirmed(format!(
                    "key state for {vid} is not confirmed after a silence: the last refresh \
                     failed ({consecutive} in a row); next refresh allowed in {next_in_ms} ms"
                ))),
                RefreshStatus::NeverAttempted => Err(unconfirmed(format!(
                    "key state for {vid} is not confirmed after a silence"
                ))),
            }
        }
        Err(e) => Err(unconfirmed(format!(
            "key state for {vid} could not be confirmed after a silence: the refresh failed: {e}"
        ))),
    }
}

/// Re-resolve `vid`, subject to the per-peer rate limit.
///
/// `RateLimited` means no resolution was attempted. §7.4.2 bounds resolution
/// because it can be provoked by an unauthenticated message, and resolution is
/// more expensive than the message provoking it. Checking the limit and
/// stamping the attempt is one step, and the outcome is recorded against this
/// attempt only, so a slow older refresh cannot overwrite a newer one's
/// result.
async fn refresh_key_state<R, S>(
    ctx: &ReceiveContext<'_, R, S>,
    vid: &str,
) -> Result<KeyStateRefresh, TspError>
where
    R: AsyncVidResolver + ?Sized,
    S: RelationshipLookup + ?Sized,
{
    if !ctx
        .key_state
        .may_resolve(vid, ctx.policy.resolution_rate_limit, ctx.now_ms)
    {
        return Ok(KeyStateRefresh::RateLimited);
    }
    ctx.resolver.ready_to_refresh(vid).await?;
    let Some(token) =
        ctx.key_state
            .try_begin_refresh(vid, ctx.policy.resolution_rate_limit, ctx.now_ms)
    else {
        return Ok(KeyStateRefresh::RateLimited);
    };
    match ctx.resolver.refresh(vid).await {
        Ok(fresh) => {
            ctx.key_state.record_refresh_succeeded(&token);
            Ok(KeyStateRefresh::Fresh(fresh))
        }
        Err(e) => {
            ctx.key_state.record_refresh_failed(&token);
            Err(e)
        }
    }
}

/// Run `future` to completion if it completes in one poll, as every future
/// built from [`SyncVidResolver`] and [`TspStore`](crate::store::TspStore)
/// does. `None` if it would have to wait.
pub(crate) fn complete_now<F: Future>(future: F) -> Option<F::Output> {
    let future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.poll(&mut cx) {
        std::task::Poll::Ready(output) => Some(output),
        std::task::Poll::Pending => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TspAgent;
    use crate::keystate::{Clock, SystemClock};
    use crate::message::MessageType;
    use crate::store::TspStore;
    use crate::vid::PrivateVid;

    /// A resolver that really waits before answering, as one going over the
    /// network does.
    struct Yielding(ResolvedVid);

    impl AsyncVidResolver for Yielding {
        async fn resolve(&self, _vid: &str) -> Result<ResolvedVid, TspError> {
            tokio::task::yield_now().await;
            Ok(self.0.clone())
        }
        async fn refresh(&self, vid: &str) -> Result<ResolvedVid, TspError> {
            self.resolve(vid).await
        }
    }

    fn invite() -> (Vec<u8>, PrivateVid, ResolvedVid) {
        let alice = TspAgent::new();
        let alice_vid = PrivateVid::generate("did:example:alice");
        let alice_public = alice_vid.to_resolved();
        let bob_vid = PrivateVid::generate("did:example:bob");
        alice.add_private_vid(alice_vid);
        alice.add_verified_vid(bob_vid.to_resolved());
        let packed = alice
            .send_relationship_invite("did:example:alice", "did:example:bob")
            .unwrap();
        (packed.bytes, bob_vid, alice_public)
    }

    #[tokio::test]
    async fn the_receive_path_runs_over_an_async_resolver() {
        let (wire, bob, alice) = invite();
        let resolver = Yielding(alice);
        let store = TspStore::new();
        let key_state = KeyStateTracker::new();
        let policy = KeyStatePolicy::default();
        let ctx = ReceiveContext {
            resolver: &resolver,
            relationships: &store,
            key_state: &key_state,
            policy: &policy,
            now_ms: SystemClock.now_ms(),
        };
        let verified = receive(&ctx, "did:example:bob", &bob.decryption_key, &wire)
            .await
            .unwrap();
        assert_eq!(verified.unpacked.sender, "did:example:alice");
        assert_eq!(verified.unpacked.message_type, MessageType::Control);
        assert_eq!(verified.relationship, RelationshipState::None);
        assert!(!verified.admits_application_message());
        assert_eq!(verified.ids, message_ids(&wire));

        let wrong = receive(&ctx, "did:example:carol", &bob.decryption_key, &wire).await;
        assert!(matches!(wrong, Err(TspError::InvalidMessage(_))));
    }

    #[test]
    fn a_synchronous_resolver_completes_in_one_poll() {
        let (wire, bob, alice) = invite();
        let memory = crate::vid::resolver::MemoryVidResolver::new();
        memory.insert(alice);
        let resolver = SyncVidResolver(&memory);
        let store = TspStore::new();
        let key_state = KeyStateTracker::new();
        let policy = KeyStatePolicy::default();
        let ctx = ReceiveContext {
            resolver: &resolver,
            relationships: &store,
            key_state: &key_state,
            policy: &policy,
            now_ms: 0,
        };
        let verified = complete_now(receive(&ctx, "did:example:bob", &bob.decryption_key, &wire))
            .expect("ready in one poll")
            .unwrap();
        assert_eq!(verified.unpacked.sender, "did:example:alice");
    }

    /// A resolver whose refresh fails while `down` is set, as one does during
    /// an outage.
    struct Flaky {
        vid: ResolvedVid,
        down: std::sync::atomic::AtomicBool,
    }

    impl AsyncVidResolver for Flaky {
        async fn resolve(&self, _vid: &str) -> Result<ResolvedVid, TspError> {
            Ok(self.vid.clone())
        }
        async fn refresh(&self, _vid: &str) -> Result<ResolvedVid, TspError> {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                Err(TspError::DidResolution("resolver unreachable".into()))
            } else {
                Ok(self.vid.clone())
            }
        }
    }

    /// After a silence, a refresh that fails transiently leaves the message
    /// unconfirmed — a failure that may clear, not a verdict on the message —
    /// and the same bytes are accepted once a later refresh succeeds.
    #[tokio::test]
    async fn a_transient_refresh_failure_after_a_silence_is_retryable() {
        let alice = TspAgent::new();
        let alice_vid = PrivateVid::generate("did:example:alice");
        let alice_public = alice_vid.to_resolved();
        let bob = PrivateVid::generate("did:example:bob");
        alice.add_private_vid(alice_vid);
        alice.add_verified_vid(bob.to_resolved());
        alice.store.set_relationship_state(
            "did:example:alice",
            "did:example:bob",
            RelationshipState::Bidirectional,
        );
        let wire = alice
            .send("did:example:alice", "did:example:bob", b"hello")
            .unwrap()
            .bytes;

        let store = TspStore::new();
        store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::Bidirectional,
        );
        let key_state = KeyStateTracker::new();
        key_state.record_seen("did:example:alice", 0);
        let policy = KeyStatePolicy::default();
        let resolver = Flaky {
            vid: alice_public,
            down: std::sync::atomic::AtomicBool::new(true),
        };
        let after_silence = policy.reverification_threshold.as_millis() as u64 + 1;

        let ctx = ReceiveContext {
            resolver: &resolver,
            relationships: &store,
            key_state: &key_state,
            policy: &policy,
            now_ms: after_silence,
        };
        let err = receive(&ctx, "did:example:bob", &bob.decryption_key, &wire)
            .await
            .unwrap_err();
        assert!(err.is_transient(), "{err}");
        assert!(matches!(
            err,
            TspError::KeyStateUnconfirmed {
                verification: None,
                ..
            }
        ));

        // Inside the backed-off rate limit it stays retryable.
        let ctx = ReceiveContext {
            now_ms: after_silence + 1_000,
            ..ctx
        };
        let err = receive(&ctx, "did:example:bob", &bob.decryption_key, &wire)
            .await
            .unwrap_err();
        assert!(err.is_transient(), "{err}");

        // The resolver recovers; a later attempt refreshes and accepts.
        resolver
            .down
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let ctx = ReceiveContext {
            now_ms: after_silence + 60 * 60 * 1_000,
            ..ctx
        };
        let verified = receive(&ctx, "did:example:bob", &bob.decryption_key, &wire)
            .await
            .unwrap();
        assert_eq!(verified.unpacked.payload, b"hello");
    }

    /// A message that does not verify against freshly refreshed key state is
    /// refused for good: the refresh shows the key it was signed with is not
    /// the sender's.
    #[tokio::test]
    async fn a_failure_against_fresh_key_state_is_permanent() {
        let (wire, bob, _alice) = invite();
        // The resolver hands out someone else's key for Alice: a rotation.
        let rotated = PrivateVid::generate("did:example:alice").to_resolved();
        let resolver = Flaky {
            vid: rotated,
            down: std::sync::atomic::AtomicBool::new(false),
        };
        let store = TspStore::new();
        store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::Bidirectional,
        );
        let key_state = KeyStateTracker::new();
        let policy = KeyStatePolicy::default();
        let ctx = ReceiveContext {
            resolver: &resolver,
            relationships: &store,
            key_state: &key_state,
            policy: &policy,
            now_ms: 0,
        };
        let err = receive(&ctx, "did:example:bob", &bob.decryption_key, &wire)
            .await
            .unwrap_err();
        assert!(!err.is_transient(), "{err}");
    }

    /// Looks up a newer document in the background.
    struct Background {
        held: ResolvedVid,
        newer: ResolvedVid,
        there: std::sync::atomic::AtomicBool,
    }

    impl AsyncVidResolver for Background {
        async fn resolve(&self, _vid: &str) -> Result<ResolvedVid, TspError> {
            Ok(self.held.clone())
        }
        async fn ready_to_refresh(&self, _vid: &str) -> Result<(), TspError> {
            if self.there.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(())
            } else {
                Err(TspError::DidResolution("being looked up".into()))
            }
        }
        async fn refresh(&self, _vid: &str) -> Result<ResolvedVid, TspError> {
            Ok(self.newer.clone())
        }
    }

    /// A refresh the resolver is not ready for is not counted, so that it can
    /// be made as soon as it is.
    #[tokio::test]
    async fn a_refresh_that_is_not_ready_is_not_counted() {
        let (wire, bob, alice) = invite();
        let resolver = Background {
            held: PrivateVid::generate("did:example:alice").to_resolved(),
            newer: alice,
            there: std::sync::atomic::AtomicBool::new(false),
        };
        let store = TspStore::new();
        store.set_relationship_state(
            "did:example:bob",
            "did:example:alice",
            RelationshipState::Bidirectional,
        );
        let key_state = KeyStateTracker::new();
        let policy = KeyStatePolicy::default();
        let ctx = ReceiveContext {
            resolver: &resolver,
            relationships: &store,
            key_state: &key_state,
            policy: &policy,
            now_ms: 0,
        };
        let receive = || receive(&ctx, "did:example:bob", &bob.decryption_key, &wire);
        for _ in 0..3 {
            let err = receive().await.unwrap_err();
            assert!(err.is_transient(), "{err}");
        }
        resolver
            .there
            .store(true, std::sync::atomic::Ordering::SeqCst);
        receive().await.unwrap();
    }

    #[test]
    fn message_ids_name_the_hop_id_and_the_adapter_id_of_the_same_bytes() {
        let (wire, _, _) = invite();
        let ids = message_ids(&wire);
        assert_eq!(
            ids.hop_id,
            crate::MetaEnvelope::parse(&wire).unwrap().sha256
        );
        assert_eq!(ids.message_id, direct::message_digest_bytes(&wire));
        assert_ne!(ids.hop_id, ids.message_id);
    }

    /// The post-quantum receive path: a sender that publishes an ML-DSA-65
    /// key beside its Ed25519 one, as a `hybrid` VID does.
    #[cfg(feature = "pq")]
    mod post_quantum {
        use super::*;
        use crate::crypto::{hpke_pq, ml_dsa};
        use crate::message::direct::{EncryptionKey, SigningKey, pack, pack_with_keys};

        struct HybridSender {
            vid: ResolvedVid,
            ml_dsa: MlDsa65Key,
        }

        impl AsyncVidResolver for HybridSender {
            async fn resolve(&self, _vid: &str) -> Result<ResolvedVid, TspError> {
                Ok(self.vid.clone())
            }
            async fn refresh(&self, vid: &str) -> Result<ResolvedVid, TspError> {
                self.resolve(vid).await
            }
            async fn ml_dsa_65_key(&self, _vid: &str) -> Result<Option<MlDsa65Key>, TspError> {
                Ok(Some(self.ml_dsa.clone()))
            }
        }

        struct Fixture {
            alice: PrivateVid,
            alice_ml_dsa_seed: [u8; 32],
            bob: PrivateVid,
            bob_hybrid_seed: [u8; 32],
            bob_hybrid_public: Box<[u8; hpke_pq::PK_LEN]>,
            resolver: HybridSender,
        }

        fn fixture() -> Fixture {
            let alice = PrivateVid::generate("did:example:alice");
            let alice_ml_dsa_seed = [7u8; 32];
            let bob = PrivateVid::generate("did:example:bob");
            let bob_hybrid_seed = [9u8; 32];
            let bob_hybrid_public = hpke_pq::public_key_from_private(&bob_hybrid_seed).unwrap();
            let resolver = HybridSender {
                vid: alice.to_resolved(),
                ml_dsa: ml_dsa::public_key_from_seed(&alice_ml_dsa_seed),
            };
            Fixture {
                alice,
                alice_ml_dsa_seed,
                bob,
                bob_hybrid_seed,
                bob_hybrid_public,
                resolver,
            }
        }

        async fn open(
            f: &Fixture,
            wire: &[u8],
            hybrid: bool,
            require_pq: bool,
        ) -> Result<Verified, TspError> {
            let store = TspStore::new();
            let key_state = KeyStateTracker::new();
            let policy = KeyStatePolicy::default();
            let ctx = ReceiveContext {
                resolver: &f.resolver,
                relationships: &store,
                key_state: &key_state,
                policy: &policy,
                now_ms: SystemClock.now_ms(),
            };
            let mut keys = Vec::new();
            if hybrid {
                keys.push(DecryptionKey::MlKem768X25519(&f.bob_hybrid_seed));
            }
            keys.push(DecryptionKey::X25519(&f.bob.decryption_key));
            receive_with_keys(
                &ctx,
                &ReceivePolicy::default(),
                "did:example:bob",
                &keys,
                require_pq,
                wire,
            )
            .await
        }

        fn hybrid_message(f: &Fixture) -> Vec<u8> {
            pack_with_keys(
                b"hello",
                MessageType::Direct,
                "did:example:alice",
                "did:example:bob",
                SigningKey::MlDsa65Seed(&f.alice_ml_dsa_seed),
                EncryptionKey::MlKem768X25519(&f.bob_hybrid_public),
            )
            .unwrap()
            .bytes
        }

        fn classical_message(f: &Fixture) -> Vec<u8> {
            pack(
                b"hello",
                MessageType::Direct,
                "did:example:alice",
                "did:example:bob",
                &f.alice.signing_key,
                &f.bob.encryption_key,
            )
            .unwrap()
            .bytes
        }

        #[tokio::test]
        async fn a_hybrid_message_opens_with_the_hybrid_key() {
            let f = fixture();
            let verified = open(&f, &hybrid_message(&f), true, true).await.unwrap();
            assert_eq!(verified.unpacked.payload, b"hello");
            assert_eq!(verified.unpacked.sender, "did:example:alice");
        }

        /// A sender that is replacing its ML-DSA-65 key lists both.
        #[tokio::test]
        async fn a_message_signed_with_the_second_listed_ml_dsa_key_opens() {
            struct Two(HybridSender, Vec<MlDsa65Key>);
            impl AsyncVidResolver for Two {
                async fn resolve(&self, vid: &str) -> Result<ResolvedVid, TspError> {
                    self.0.resolve(vid).await
                }
                async fn refresh(&self, vid: &str) -> Result<ResolvedVid, TspError> {
                    self.0.resolve(vid).await
                }
                async fn ml_dsa_65_keys(&self, _vid: &str) -> Result<Vec<MlDsa65Key>, TspError> {
                    Ok(self.1.clone())
                }
            }
            let f = fixture();
            let wire = hybrid_message(&f);
            let old = ml_dsa::public_key_from_seed(&[8; 32]);
            let new = f.resolver.ml_dsa.clone();
            let mut resolver = Two(f.resolver, vec![old.clone(), new]);
            for both in [true, false] {
                let store = TspStore::new();
                let key_state = KeyStateTracker::new();
                let policy = KeyStatePolicy::default();
                let ctx = ReceiveContext {
                    resolver: &resolver,
                    relationships: &store,
                    key_state: &key_state,
                    policy: &policy,
                    now_ms: 0,
                };
                let opened = receive_with_keys(
                    &ctx,
                    &ReceivePolicy::default(),
                    "did:example:bob",
                    &[DecryptionKey::MlKem768X25519(&f.bob_hybrid_seed)],
                    true,
                    &wire,
                )
                .await;
                match opened {
                    Ok(verified) => assert!(both && verified.unpacked.payload == b"hello"),
                    Err(e) => assert!(!both && matches!(e, TspError::Verification(_)), "{e}"),
                }
                resolver.1 = vec![old.clone()];
            }
        }

        #[tokio::test]
        async fn a_classical_message_still_opens_beside_a_hybrid_key() {
            let f = fixture();
            let verified = open(&f, &classical_message(&f), true, false).await.unwrap();
            assert_eq!(verified.unpacked.payload, b"hello");
        }

        #[tokio::test]
        async fn a_pq_receiver_refuses_a_classical_message() {
            let f = fixture();
            let err = open(&f, &classical_message(&f), true, true)
                .await
                .unwrap_err();
            assert!(matches!(err, TspError::PqRequired(_)), "{err:?}");
        }

        #[tokio::test]
        async fn a_hybrid_message_does_not_open_without_the_hybrid_key() {
            let f = fixture();
            assert!(open(&f, &hybrid_message(&f), false, false).await.is_err());
        }

        /// The default `ml_dsa_65_key` publishes none, so a resolver that has
        /// not been taught to read the key refuses ML-DSA-65 rather than
        /// verifying it against something else.
        #[tokio::test]
        async fn an_ml_dsa_message_is_refused_by_a_resolver_without_the_key() {
            let f = fixture();
            let wire = hybrid_message(&f);
            let resolver = Yielding(f.alice.to_resolved());
            let store = TspStore::new();
            let key_state = KeyStateTracker::new();
            let policy = KeyStatePolicy::default();
            let ctx = ReceiveContext {
                resolver: &resolver,
                relationships: &store,
                key_state: &key_state,
                policy: &policy,
                now_ms: SystemClock.now_ms(),
            };
            let err = receive_with_keys(
                &ctx,
                &ReceivePolicy::default(),
                "did:example:bob",
                &[DecryptionKey::MlKem768X25519(&f.bob_hybrid_seed)],
                false,
                &wire,
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("ML-DSA-65"), "{err}");
        }

        /// A routed layer sealed to a hop's hybrid key carries its route.
        #[test]
        fn a_routed_layer_seals_to_the_hybrid_key() {
            let f = fixture();
            let inner = classical_message(&f);
            let route = vec!["did:example:carol".to_string()];
            let routed = crate::message::routed::pack_routed_with_keys(
                &inner,
                &route,
                "did:example:alice",
                "did:example:bob",
                SigningKey::MlDsa65Seed(&f.alice_ml_dsa_seed),
                EncryptionKey::MlKem768X25519(&f.bob_hybrid_public),
            )
            .unwrap();
            let (opened, _) = direct::unpack_trying(
                &routed.bytes,
                &[DecryptionKey::MlKem768X25519(&f.bob_hybrid_seed)],
                VerifyingKey::MlDsa65(&f.resolver.ml_dsa),
                true,
            )
            .unwrap();
            assert_eq!(opened.message_type, MessageType::Routed);
            assert_eq!(opened.hops, route);
            assert_eq!(opened.payload, inner);
        }
    }
}
