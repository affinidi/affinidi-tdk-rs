/*!
 * Inbound frames that could not be read yet and are left at the mediator, for
 * every profile of an [`ATM`](crate::ATM).
 *
 * A frame is kept when what it needs may still arrive: a key our own DID
 * document lists and this process has not loaded, the sender's document, a
 * resolver that is down. It is not kept for ever: once it has failed
 * [`TRANSIENT_UNPACK_SIGHTINGS`](crate::transports::websockets::receive_leg::TRANSIENT_UNPACK_SIGHTINGS)
 * times and for
 * [`TRANSIENT_UNPACK_MIN_AGE`](crate::transports::websockets::receive_leg::TRANSIENT_UNPACK_MIN_AGE)
 * it is deleted. The live stream, the pickup drains and TSP receive all count
 * here, so a frame's hour is one hour whichever of them offers it.
 *
 * A frame that waits for a key is one its sender chose the key of, so how many
 * of those are kept is bounded too: past [`MAX_UNPROVEN`] or
 * [`MAX_PER_SENDER`] one is deleted at once, as every such frame is without
 * this module. A mediator holds a few hundred messages for a DID and then
 * refuses more, so without a bound one peer could fill the queue.
 *
 * It also holds what keeps such a frame from getting in the way: which ids a
 * drain has to read past, how far it has read past them over REST, a copy of
 * the frame for the live stream to try again without asking for the inbox to
 * be redelivered, and which of our keys the kept frames wait for.
 */

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{sync::watch, time::Instant};
use tracing::{debug, warn};

use crate::{
    config::ATMConfig,
    errors::ATMError,
    transports::websockets::receive_leg::{
        UnpackFailure, UnpackSightings, classify_unpack_failure, unpack_failure_disposition,
    },
};

/// How many frames are kept for want of a key, per DID of ours: those whose
/// sender is not proven, all together, those of one proven sender, and all of
/// them. A mediator holds 200 by default (`queued_receive_messages_soft`).
const MAX_UNPROVEN: usize = 100;
const MAX_PER_SENDER: usize = 50;
const MAX_WAITING_FOR_KEYS: usize = 150;

/// How many frames' senders are remembered between their check and the
/// decision about the frame.
#[cfg(feature = "tsp")]
const MAX_SENDERS: usize = 1024;

/// How long a drain leaves a kept frame alone after it was last tried, unless a
/// key is loaded.
const TRY_AGAIN_AFTER: Duration = Duration::from_secs(60);

/// How much of the kept frames the live stream holds in memory, per DID. The
/// rest wait for the mediator to offer them again.
const MAX_COPIES: usize = 64;
const MAX_COPY_BYTES: usize = 4 * 1024 * 1024;

/// How many of our key ids are watched for, per DID.
const MAX_AWAITED_KEYS: usize = 64;

/// How long a drain relies on how far it had read past kept frames. After it,
/// the frames in between are offered again.
const CURSOR_TTL: Duration = Duration::from_secs(5 * 60);

/// What to do with a frame that could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Leave it at the mediator. `first` the first time this is decided.
    Keep { first: bool },
    /// Delete it: it will never be read, or has waited long enough. Report it
    /// with [`KeptFrames::dropped`] once its deletion is under way.
    Drop,
}

/// The kept frames of one DID.
struct Kept {
    sightings: UnpackSightings,
    copies: HashMap<String, String>,
    copied_bytes: usize,
    /// The frames that wait for a key, with their sender where it is proven.
    for_keys: HashMap<String, Option<String>>,
    /// When a frame was last tried or handed over, and the value of `loaded`
    /// then.
    tried: HashMap<String, (u64, Instant)>,
    /// Frames handed to a consumer still packed, which has not said whether it
    /// could read them.
    handed_over: HashSet<String>,
    /// Our own keys that kept frames are sealed to and that were not loaded.
    awaited: BTreeSet<String>,
    /// Counts the times a key a kept frame needs may have been loaded.
    loaded: watch::Sender<u64>,
    /// The stream id up to which everything queued is kept, and since when.
    cursor: Option<(String, Instant)>,
    /// A drain could not read past the kept frames.
    behind: bool,
    /// How many frames were ever kept, and how many were dropped unread.
    kept_total: u64,
    dropped_total: u64,
}

impl Default for Kept {
    fn default() -> Self {
        Self {
            sightings: UnpackSightings::default(),
            copies: HashMap::new(),
            copied_bytes: 0,
            for_keys: HashMap::new(),
            tried: HashMap::new(),
            handed_over: HashSet::new(),
            awaited: BTreeSet::new(),
            loaded: watch::channel(0).0,
            cursor: None,
            behind: false,
            kept_total: 0,
            dropped_total: 0,
        }
    }
}

impl Kept {
    fn forget(&mut self, id: &str) {
        self.sightings.forget(id);
        if let Some(copy) = self.copies.remove(id) {
            self.copied_bytes -= copy.len();
        }
        self.for_keys.remove(id);
        self.tried.remove(id);
        self.handed_over.remove(id);
        if self.sightings.len() == 0 {
            self.awaited.clear();
            self.cursor = None;
        }
    }

    /// Whether another frame from `sender` may wait for a key.
    fn room_for(&mut self, sender: Option<&str>) -> bool {
        // One whose record expired has been given up on.
        let sightings = &self.sightings;
        self.for_keys
            .retain(|id, _| sightings.first_seen(id).is_some());
        let of_sender = self
            .for_keys
            .values()
            .filter(|from| from.as_deref() == sender)
            .count();
        let limit = match sender {
            Some(_) => MAX_PER_SENDER,
            None => MAX_UNPROVEN,
        };
        self.for_keys.len() < MAX_WAITING_FOR_KEYS && of_sender < limit
    }

    fn note_tried(&mut self, id: &str) {
        let now = (*self.loaded.borrow(), Instant::now());
        self.tried.insert(id.to_string(), now);
    }
}

/// The counters [`ReceiveHealth`](crate::ReceiveHealth) reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counts {
    pub(crate) waiting: u32,
    pub(crate) kept_total: u64,
    pub(crate) dropped_total: u64,
}

/// See the [module](self) documentation.
#[derive(Default)]
pub(crate) struct KeptFrames {
    by_did: Mutex<HashMap<String, Kept>>,
    /// Our own keys that will never be loaded again, by DID.
    withdrawn: Mutex<HashMap<String, HashSet<String>>>,
    /// The proven sender of a frame that has yet to be decided on.
    senders: Mutex<HashMap<String, String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl KeptFrames {
    /// The frame `id`, sent to `did`, could not be read. Decide whether to
    /// keep it, and log and count the decision.
    ///
    /// `copy` is the frame, for the live stream to try again; `None` when it
    /// cannot be handed to one. The log names the frame and the class of the
    /// failure only: everything else is the sender's text.
    pub(crate) fn unreadable(
        &self,
        config: &ATMConfig,
        did: &str,
        id: &str,
        copy: Option<&str>,
        err: &ATMError,
    ) -> Verdict {
        let class = classify_unpack_failure(err);
        let now = Instant::now();
        let sender = lock(&self.senders).remove(id);
        let mut by_did = lock(&self.by_did);
        let kept = by_did.entry(did.to_string()).or_default();
        kept.handed_over.remove(id);
        if matches!(err, ATMError::KeyNotAvailable(_))
            && config.delete_unprocessable()
            && kept.sightings.first_seen(id).is_none()
        {
            if !kept.room_for(sender.as_deref()) {
                warn!(
                    did,
                    frame = id,
                    waiting = kept.for_keys.len(),
                    "too many inbound messages wait for a key; deleting this one at the mediator"
                );
                return Verdict::Drop;
            }
            kept.for_keys.insert(id.to_string(), sender);
        }
        let sightings = kept.sightings.record(id, now);
        let age = kept
            .sightings
            .first_seen(id)
            .map_or(Duration::ZERO, |first| now.saturating_duration_since(first));
        let may_become_readable =
            matches!(class, UnpackFailure::Transient | UnpackFailure::LocalConfig);
        if unpack_failure_disposition(
            class,
            sightings,
            age,
            config.delete_unprocessable(),
            config.purge_policy_rejected_messages(),
        ) {
            // One that could never be read is logged by the caller.
            if may_become_readable {
                warn!(
                    did,
                    frame = id,
                    ?class,
                    sightings,
                    kept_secs = age.as_secs(),
                    "giving up on an inbound message that still cannot be read; deleting it at \
                     the mediator"
                );
            }
            return Verdict::Drop;
        }

        if let Some(copy) = copy
            && may_become_readable
            && !kept.copies.contains_key(id)
            && kept.sightings.first_seen(id).is_some()
            && kept.copies.len() < MAX_COPIES
            && kept.copied_bytes + copy.len() <= MAX_COPY_BYTES
        {
            kept.copied_bytes += copy.len();
            kept.copies.insert(id.to_string(), copy.to_string());
        }
        if sightings > 0 {
            kept.note_tried(id);
        }
        let first = sightings == 1;
        if first {
            kept.kept_total += 1;
            warn!(
                did,
                frame = id,
                ?class,
                "cannot read an inbound message yet; it is left at the mediator and tried again"
            );
        } else {
            debug!(
                did,
                frame = id,
                ?class,
                sightings,
                "still cannot read an inbound message"
            );
        }
        Verdict::Keep { first }
    }

    /// The deletion of `id` is under way.
    pub(crate) fn dropped(&self, did: &str, id: &str) {
        let mut by_did = lock(&self.by_did);
        let kept = by_did.entry(did.to_string()).or_default();
        kept.forget(id);
        kept.dropped_total += 1;
    }

    /// `id` was read, or somebody else dealt with it.
    pub(crate) fn forget(&self, did: &str, id: &str) {
        if let Some(kept) = lock(&self.by_did).get_mut(did) {
            kept.forget(id);
        }
    }

    pub(crate) fn is_kept(&self, did: &str, id: &str) -> bool {
        lock(&self.by_did)
            .get(did)
            .is_some_and(|kept| kept.sightings.first_seen(id).is_some())
    }

    /// The sender of the frame `id`, which is about to be reported unreadable,
    /// is proven.
    #[cfg(feature = "tsp")]
    pub(crate) fn sent_by(&self, id: &str, sender: Option<&str>) {
        let mut senders = lock(&self.senders);
        if let Some(sender) = sender {
            // Only frames whose consumer did not report them are left behind.
            if senders.len() >= MAX_SENDERS {
                senders.clear();
            }
            senders.insert(id.to_string(), sender.to_string());
        }
    }

    /// Whether a drain should try the kept frame `id` again: a key was loaded
    /// since it was last tried, or that was a while ago.
    pub(crate) fn is_due(&self, did: &str, id: &str) -> bool {
        lock(&self.by_did).get(did).is_none_or(|kept| {
            kept.tried.get(id).is_none_or(|(loaded, at)| {
                *loaded != *kept.loaded.borrow() || at.elapsed() >= TRY_AGAIN_AFTER
            })
        })
    }

    /// The kept frame `id` is being handed to a consumer still packed. `false`
    /// when it was before and the consumer has not answered: it need not have
    /// a second copy.
    pub(crate) fn hand_over(&self, did: &str, id: &str) -> bool {
        let mut by_did = lock(&self.by_did);
        let Some(kept) = by_did.get_mut(did) else {
            return true;
        };
        if kept.sightings.first_seen(id).is_none() {
            return true;
        }
        kept.note_tried(id);
        kept.handed_over.insert(id.to_string())
    }

    /// Whether any frame to `did` is kept.
    pub(crate) fn any(&self, did: &str) -> bool {
        self.counts(did).waiting > 0
    }

    pub(crate) fn counts(&self, did: &str) -> Counts {
        lock(&self.by_did).get(did).map_or(
            Counts {
                waiting: 0,
                kept_total: 0,
                dropped_total: 0,
            },
            |kept| Counts {
                waiting: kept.sightings.len() as u32,
                kept_total: kept.kept_total,
                dropped_total: kept.dropped_total,
            },
        )
    }

    /// The copies held of `did`'s kept frames, to try again. They stay held
    /// until [`forget`](Self::forget).
    pub(crate) fn copies(&self, did: &str) -> Vec<String> {
        let mut by_did = lock(&self.by_did);
        let Some(kept) = by_did.get_mut(did) else {
            return Vec::new();
        };
        // One whose record expired has been given up on.
        let Kept {
            sightings,
            copies,
            copied_bytes,
            ..
        } = kept;
        copies.retain(|id, copy| {
            let live = sightings.first_seen(id).is_some();
            if !live {
                *copied_bytes -= copy.len();
            }
            live
        });
        copies.values().cloned().collect()
    }

    /// Kept frames to `did` are sealed to these keys of its own, which are not
    /// loaded.
    pub(crate) fn await_keys<'a>(&self, did: &str, kids: impl IntoIterator<Item = &'a str>) {
        let mut by_did = lock(&self.by_did);
        let kept = by_did.entry(did.to_string()).or_default();
        for kid in kids {
            if kept.awaited.len() < MAX_AWAITED_KEYS {
                kept.awaited.insert(kid.to_string());
            }
        }
    }

    /// The keys `did`'s kept frames wait for.
    pub(crate) fn awaited_keys(&self, did: &str) -> Vec<String> {
        lock(&self.by_did)
            .get(did)
            .map(|kept| kept.awaited.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// `did`'s keys changed: its kept frames are worth trying again now.
    pub(crate) fn keys_loaded(&self, did: &str) {
        if let Some(kept) = lock(&self.by_did).get_mut(did)
            && kept.sightings.len() > 0
        {
            kept.awaited.clear();
            kept.cursor = None;
            kept.loaded.send_modify(|n| *n += 1);
        }
    }

    /// Changes each time [`keys_loaded`](Self::keys_loaded) is called for
    /// `did` while frames to it are kept.
    pub(crate) fn subscribe(&self, did: &str) -> watch::Receiver<u64> {
        lock(&self.by_did)
            .entry(did.to_string())
            .or_default()
            .loaded
            .subscribe()
    }

    /// Where a drain may go on reading `did`'s queue over REST.
    pub(crate) fn cursor(&self, did: &str) -> Option<String> {
        let mut by_did = lock(&self.by_did);
        let kept = by_did.get_mut(did)?;
        if let Some((_, since)) = &kept.cursor
            && since.elapsed() >= CURSOR_TTL
        {
            kept.cursor = None;
        }
        kept.cursor.as_ref().map(|(id, _)| id.clone())
    }

    /// Everything in `did`'s queue up to `stream_id` is kept.
    pub(crate) fn advance_cursor(&self, did: &str, stream_id: String) {
        if let Some(kept) = lock(&self.by_did).get_mut(did) {
            let since = kept
                .cursor
                .take()
                .map_or_else(Instant::now, |(_, since)| since);
            kept.cursor = Some((stream_id, since));
        }
    }

    /// Record whether a drain of `did` is stuck behind kept frames; whether
    /// that is new.
    pub(crate) fn set_behind(&self, did: &str, behind: bool) -> bool {
        lock(&self.by_did)
            .get_mut(did)
            .is_some_and(|kept| std::mem::replace(&mut kept.behind, behind) != behind)
    }

    /// Replace the keys of `did` that will never be loaded again.
    pub(crate) fn set_withdrawn(&self, did: &str, kids: HashSet<String>) {
        if let Some(kept) = lock(&self.by_did).get_mut(did) {
            kept.awaited.retain(|kid| !kids.contains(kid));
        }
        let mut withdrawn = lock(&self.withdrawn);
        if kids.is_empty() {
            withdrawn.remove(did);
        } else {
            withdrawn.insert(did.to_string(), kids);
        }
    }

    pub(crate) fn is_withdrawn(&self, did: &str, kid: &str) -> bool {
        lock(&self.withdrawn)
            .get(did)
            .is_some_and(|kids| kids.contains(kid))
    }

    /// The last profile of `did` is gone. Whoever watches for its keys goes on
    /// doing so, should the DID be added again.
    pub(crate) fn remove_did(&self, did: &str) {
        let mut by_did = lock(&self.by_did);
        by_did.retain(|other, kept| other != did || kept.loaded.receiver_count() > 0);
        if let Some(kept) = by_did.get_mut(did) {
            let loaded = std::mem::replace(&mut kept.loaded, watch::channel(0).0);
            *kept = Kept {
                loaded,
                ..Kept::default()
            };
        }
        drop(by_did);
        lock(&self.withdrawn).remove(did);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transports::websockets::receive_leg::TRANSIENT_UNPACK_MIN_AGE;

    const DID: &str = "did:web:me.example";

    fn not_held() -> ATMError {
        ATMError::KeyNotAvailable("not loaded".into())
    }

    fn config() -> ATMConfig {
        ATMConfig::builder().build().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_is_kept_an_hour_then_dropped_and_counted_once_each() {
        let kept = KeptFrames::default();
        let config = config();
        let try_it = || kept.unreadable(&config, DID, "a", Some("frame"), &not_held());
        assert_eq!(try_it(), Verdict::Keep { first: true });
        assert_eq!(try_it(), Verdict::Keep { first: false });
        assert_eq!(kept.copies(DID), ["frame"]);
        tokio::time::advance(TRANSIENT_UNPACK_MIN_AGE).await;
        assert_eq!(try_it(), Verdict::Drop);
        assert!(kept.is_kept(DID, "a"), "until its deletion is under way");
        kept.dropped(DID, "a");
        let counts = kept.counts(DID);
        assert_eq!((counts.waiting, counts.kept_total), (0, 1));
        assert_eq!(counts.dropped_total, 1);
        assert!(kept.copies(DID).is_empty());
        assert!(!kept.is_kept(DID, "a"));
    }

    /// However many frames a sender piles up, the ones already waiting keep
    /// their place, so each is dropped in its time.
    #[tokio::test(start_paused = true)]
    async fn a_flood_does_not_restart_the_hour_of_a_kept_frame() {
        let kept = KeptFrames::default();
        let config = config();
        let outage = ATMError::DIDError("the resolver is down".into());
        for n in 0..3000 {
            kept.unreadable(&config, DID, &format!("f{n}"), Some("x"), &outage);
        }
        assert!(kept.copies(DID).len() <= MAX_COPIES);
        assert!(kept.counts(DID).waiting < 3000);
        tokio::time::advance(TRANSIENT_UNPACK_MIN_AGE).await;
        kept.unreadable(&config, DID, "f0", None, &outage);
        assert_eq!(
            kept.unreadable(&config, DID, "f0", None, &outage),
            Verdict::Drop
        );
    }

    /// Nobody can fill the queue with messages for keys that never come: not a
    /// stranger, one peer, or several.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn frames_that_wait_for_a_key_are_bounded() {
        let kept = KeptFrames::default();
        let config = config();
        let offer = |id: &str, sender: Option<&str>| {
            kept.sent_by(id, sender);
            let verdict = kept.unreadable(&config, DID, id, None, &not_held());
            verdict != Verdict::Drop
        };
        let kept_of = |prefix: &str, sender: Option<&str>| {
            (0..300)
                .filter(|n| offer(&format!("{prefix}{n}"), sender))
                .count()
        };
        assert_eq!(kept_of("peer", Some("did:web:a.example")), MAX_PER_SENDER);
        assert_eq!(kept_of("anyone", None), MAX_UNPROVEN);
        assert!(!offer("other", Some("did:web:b.example")), "all together");
        assert!(offer("peer0", None), "one that is kept already stays");
        let outage = ATMError::DIDError("the resolver is down".into());
        assert_eq!(
            kept.unreadable(&config, DID, "outage", None, &outage),
            Verdict::Keep { first: true },
            "not one that waits for a key"
        );
        for n in 0..MAX_PER_SENDER {
            kept.forget(DID, &format!("peer{n}"));
        }
        assert!(offer("other", Some("did:web:b.example")), "room again");
    }

    #[tokio::test(start_paused = true)]
    async fn a_kept_frame_is_due_after_a_while_and_when_a_key_is_loaded() {
        let kept = KeptFrames::default();
        let config = config();
        assert!(kept.is_due(DID, "a"), "never seen");
        kept.unreadable(&config, DID, "a", None, &not_held());
        assert!(!kept.is_due(DID, "a"));
        tokio::time::advance(TRY_AGAIN_AFTER).await;
        assert!(kept.is_due(DID, "a"));
        assert!(kept.hand_over(DID, "a"));
        assert!(!kept.is_due(DID, "a"));
        assert!(!kept.hand_over(DID, "a"), "no answer to the last one yet");
        kept.keys_loaded(DID);
        assert!(kept.is_due(DID, "a"));
        kept.unreadable(&config, DID, "a", None, &not_held());
        assert!(kept.hand_over(DID, "a"));
    }

    /// Who watches a DID's keys still does after its profile was removed and
    /// added again.
    #[tokio::test]
    async fn a_watch_outlives_the_profile() {
        let kept = KeptFrames::default();
        let mut loaded = kept.subscribe(DID);
        kept.unreadable(&config(), DID, "a", None, &not_held());
        kept.remove_did(DID);
        assert_eq!(kept.counts(DID).waiting, 0);
        kept.unreadable(&config(), DID, "b", None, &not_held());
        kept.keys_loaded(DID);
        loaded.changed().await.expect("still connected");
        drop(loaded);
        kept.remove_did(DID);
        assert!(lock(&kept.by_did).is_empty());
    }

    #[tokio::test]
    async fn a_loaded_key_is_announced_while_frames_wait() {
        let kept = KeptFrames::default();
        let mut loaded = kept.subscribe(DID);
        kept.keys_loaded(DID);
        assert!(!loaded.has_changed().unwrap(), "nothing waits");
        kept.unreadable(&config(), DID, "a", None, &not_held());
        kept.await_keys(DID, ["did:web:me.example#k2"]);
        kept.advance_cursor(DID, "5-0".into());
        kept.keys_loaded(DID);
        assert!(loaded.has_changed().unwrap());
        loaded.mark_unchanged();
        assert!(kept.awaited_keys(DID).is_empty());
        assert_eq!(kept.cursor(DID), None, "the kept frames are read again");
    }

    #[tokio::test(start_paused = true)]
    async fn the_cursor_expires() {
        let kept = KeptFrames::default();
        kept.unreadable(&config(), DID, "a", None, &not_held());
        kept.advance_cursor(DID, "5-0".into());
        kept.advance_cursor(DID, "6-0".into());
        assert_eq!(kept.cursor(DID).as_deref(), Some("6-0"));
        tokio::time::advance(CURSOR_TTL).await;
        assert_eq!(kept.cursor(DID), None);
    }
}
