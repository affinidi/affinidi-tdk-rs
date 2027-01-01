//! Places for inbound TSP frames that are being unpacked.
//!
//! Unpacking a TSP frame resolves its sender's DID, which waits for the host
//! that DID names. A frame therefore takes a place here, not a handler permit,
//! until it is unpacked. The places are bounded in all, for one domain and for
//! one sender, and a part of them is kept for senders heard from under a
//! relationship before, so a host that answers slowly delays its own senders
//! and nobody else's.
//!
//! One sender's frames keep the order they arrived in: each waits until the
//! one before it is unpacked and, for a control message, recorded. An invite
//! admits the payload sent right behind it only once it is recorded; a payload
//! unpacked first is discarded by the relationship gate.
//!
//! A frame that gets no place, or whose predecessor was left queued, is left
//! queued too: it is not acked, and the mediator offers it again, to the
//! offline drain or on the live stream. The queue remembers which frames of a
//! sender it left, and lets them in again in that order only. A later frame
//! waits behind them, whichever path brings it, so a payload never overtakes
//! its invite. For a known sender, heard from under a relationship before, only
//! frames with a copy (see below) hold up later ones. Anybody can name a known
//! sender on a frame that then waits at the mediator for long.
//!
//! The mediator hands out a part of a long queue at a time and the live stream
//! brings a frame once, so a frame left behind many that cannot be read is not
//! offered again. A bounded copy of the frames left queued is therefore kept
//! here, and the offline drain offers them again itself.
//!
//! The sender is read from the cleartext envelope before anything is verified,
//! so it can be forged. A place never admits a frame, it only lets it be
//! unpacked, and everything kept here is bounded.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use tracing::warn;

/// Bytes of a stored frame that one unit of room stands for. A frame takes at
/// least one unit.
const UNIT: usize = 64 * 1024;
/// Units for all frames together.
const TOTAL: usize = 1024;
/// Units of [`TOTAL`] only known senders may take.
const KEPT_FOR_KNOWN: usize = 256;
/// Units for the senders of one domain.
const PER_DOMAIN: usize = 128;
/// Units for one sender. More than the offline drain fetches at once.
const PER_SENDER: usize = 128;
/// Senders remembered as known, in all and of one domain.
const MAX_KNOWN: usize = 1024;
const MAX_KNOWN_PER_DOMAIN: usize = 128;
/// Senders with frames left queued that are remembered.
const MAX_REMEMBERED: usize = 4096;
/// Frames left queued that are remembered, for all senders together.
const MAX_LEFT: usize = 16 * 1024;
/// Room for copies of frames left queued.
const COPIES: Room = Room {
    frames: 256,
    bytes: 32 * 1024 * 1024,
    domain_frames: 64,
    domain_bytes: 8 * 1024 * 1024,
};
/// More room, for known senders.
const COPIES_FOR_KNOWN: Room = Room {
    frames: 64,
    bytes: 8 * 1024 * 1024,
    domain_frames: 16,
    domain_bytes: 2 * 1024 * 1024,
};
/// How long a copy is offered again. By default the mediator keeps a message for
/// this long, and a fetch that shows a frame gone from there drops its copy
/// earlier. While more frames wait than a fetch returns, no fetch shows that.
const COPY_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// A sender VID longer than this is kept as its digest.
const MAX_KEY_LEN: usize = 512;
/// How long a frame waits for the one before it from the same sender.
const ORDER_WAIT: Duration = Duration::from_secs(30);
/// Least time between two warnings that there is no room.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// The places, shared by a listener's live stream and its offline drain.
#[derive(Default)]
pub(crate) struct UnpackQueue {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// Orders frames and fetches among each other.
    clock: u64,
    used: usize,
    domains: HashMap<String, usize>,
    senders: HashMap<String, Sender>,
    /// The senders heard from under a relationship, with their domains.
    known: HashMap<String, Option<String>>,
    known_order: VecDeque<String>,
    /// The frames left queued, by sender, and how many they are.
    left: HashMap<String, Left>,
    left_count: usize,
    /// Copies of frames left queued, by mediator id.
    copies: HashMap<String, Copied>,
    warned: Option<Instant>,
}

/// A sender with frames in the queue.
struct Sender {
    frames: usize,
    used: usize,
    /// Resolves when its latest frame gives up its place.
    tail: oneshot::Receiver<()>,
}

/// The frames of one sender that were left queued, in the order they first
/// came: their mediator ids by the time they came.
type Left = BTreeMap<u64, String>;

/// Bounds for one part of the copies.
struct Room {
    frames: usize,
    bytes: usize,
    domain_frames: usize,
    domain_bytes: usize,
}

/// The copy of a frame that was left queued.
struct Copied {
    domain: Option<String>,
    /// In the room for known senders.
    for_known: bool,
    /// When the frame first came.
    at: u64,
    since: Instant,
    qb2: Arc<[u8]>,
}

/// A moment before a fetch of the queue; see [`UnpackQueue::fetch_begins`].
#[derive(Clone, Copy)]
pub(crate) struct Fetch(u64);

/// A frame's place. Dropping it frees the room and lets the sender's next
/// frame go ahead, also when the task that holds it panics or is aborted.
pub(crate) struct Place {
    queue: Arc<UnpackQueue>,
    sender: String,
    domain: Option<String>,
    units: usize,
    id: String,
    /// When the frame first came.
    at: u64,
    prev: Option<oneshot::Receiver<()>>,
    _done: oneshot::Sender<()>,
}

impl UnpackQueue {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Take the next place for the frame `id` from `sender`. `None`: there is no
    /// room, or an earlier frame of this sender is still to come. The frame is
    /// left queued then, with a copy if there is room for one.
    pub(crate) fn enter_frame(
        self: &Arc<Self>,
        sender: &str,
        id: &str,
        qb2: &Arc<[u8]>,
    ) -> Option<Place> {
        self.place(sender, id, qb2.len(), Some(qb2))
    }

    #[cfg(test)]
    fn enter(self: &Arc<Self>, sender: &str, id: &str, len: usize) -> Option<Place> {
        self.place(sender, id, len, None)
    }

    fn place(
        self: &Arc<Self>,
        sender: &str,
        id: &str,
        len: usize,
        copy: Option<&Arc<[u8]>>,
    ) -> Option<Place> {
        let domain = domain_of(sender);
        let sender = key(sender);
        let units = len.div_ceil(UNIT).clamp(1, PER_SENDER.min(PER_DOMAIN));
        let mut q = self.lock();
        let q = &mut *q;

        // Its place in the order: the one it had when it was left, or the next.
        let left = q.left.get(&sender);
        let came = left.and_then(|l| l.iter().find(|(_, i)| *i == id).map(|(at, _)| *at));
        let at = came.unwrap_or_else(|| {
            q.clock += 1;
            q.clock
        });
        if q.waits_for_earlier(&sender, at) {
            q.leave(&sender, &domain, at, id, copy);
            return None;
        }

        let total = if q.known.contains_key(&sender) {
            TOTAL
        } else {
            TOTAL - KEPT_FOR_KNOWN
        };
        let of_domain = domain
            .as_ref()
            .and_then(|h| q.domains.get(h))
            .copied()
            .unwrap_or(0);
        let of_sender = q.senders.get(&sender).map_or(0, |s| s.used);
        if q.used + units > total
            || (domain.is_some() && of_domain + units > PER_DOMAIN)
            || of_sender + units > PER_SENDER
        {
            if q.warned.is_none_or(|w| w.elapsed() >= WARN_EVERY) {
                q.warned = Some(Instant::now());
                warn!(
                    used = q.used,
                    of_domain,
                    of_sender,
                    "No room to unpack another TSP frame; leaving frames queued for a later sync"
                );
            }
            q.leave(&sender, &domain, at, id, copy);
            return None;
        }

        if came.is_some() {
            q.returned(&sender, at);
        }
        q.used += units;
        if let Some(domain) = &domain {
            *q.domains.entry(domain.clone()).or_default() += units;
        }
        let (done, tail) = oneshot::channel();
        let prev = match q.senders.get_mut(&sender) {
            Some(s) => {
                s.frames += 1;
                s.used += units;
                Some(std::mem::replace(&mut s.tail, tail))
            }
            None => {
                q.senders.insert(
                    sender.clone(),
                    Sender {
                        frames: 1,
                        used: units,
                        tail,
                    },
                );
                None
            }
        };
        Some(Place {
            queue: self.clone(),
            sender,
            domain,
            units,
            id: id.to_string(),
            at,
            prev,
            _done: done,
        })
    }

    /// Keep a copy of the frame `id` of `sender`, which was left queued, if
    /// there is room for it.
    pub(crate) fn keep(&self, sender: &str, id: &str, qb2: &Arc<[u8]>) {
        let domain = domain_of(sender);
        let sender = key(sender);
        let mut q = self.lock();
        let came = q
            .left
            .get(&sender)
            .and_then(|l| l.iter().find(|(_, i)| *i == id).map(|(at, _)| *at));
        let at = came.unwrap_or_else(|| {
            q.clock += 1;
            q.clock
        });
        q.copy(&sender, &domain, at, id, qb2);
    }

    /// The frame `id` is done with: its copy goes.
    pub(crate) fn drop_copy(&self, id: &str) {
        self.lock().copies.remove(id);
    }

    /// The copies, in the order the frames first came. Those older than
    /// [`COPY_AGE`] are dropped.
    pub(crate) fn copies(&self) -> Vec<(String, Arc<[u8]>)> {
        let mut q = self.lock();
        q.drop_copies_from(COPY_AGE);
        let mut all: Vec<_> = q.copies.iter().collect();
        all.sort_by_key(|(_, c)| c.at);
        all.into_iter()
            .map(|(id, c)| (id.clone(), c.qb2.clone()))
            .collect()
    }

    /// Call before asking the mediator for queued frames.
    pub(crate) fn fetch_begins(&self) -> Fetch {
        let mut q = self.lock();
        q.clock += 1;
        Fetch(q.clock)
    }

    /// `fetch` returned the whole queue, `ids`. A frame left before that and
    /// not among them is gone from the mediator, so nothing waits for it.
    pub(crate) fn saw_all(&self, fetch: Fetch, ids: &HashSet<String>) {
        let mut q = self.lock();
        q.left.retain(|_, left| {
            left.retain(|at, id| *at > fetch.0 || ids.contains(id));
            !left.is_empty()
        });
        q.left_count = q.left.values().map(BTreeMap::len).sum();
        q.copies
            .retain(|id, copy| copy.at > fetch.0 || ids.contains(id));
    }

    #[cfg(test)]
    pub(crate) fn frames(&self) -> usize {
        self.lock().senders.values().map(|s| s.frames).sum()
    }
}

impl Inner {
    /// Whether another copy of `len` bytes fits into `room`.
    fn has_room(&self, room: &Room, for_known: bool, domain: &Option<String>, len: usize) -> bool {
        let (mut frames, mut bytes, mut of_domain, mut domain_bytes) = (1, len, 1, len);
        for copy in self.copies.values().filter(|c| c.for_known == for_known) {
            frames += 1;
            bytes += copy.qb2.len();
            if copy.domain == *domain {
                of_domain += 1;
                domain_bytes += copy.qb2.len();
            }
        }
        frames <= room.frames
            && bytes <= room.bytes
            && of_domain <= room.domain_frames
            && domain_bytes <= room.domain_bytes
    }

    /// Remember `sender` as known. Past the bounds the one of its domain, or of
    /// all, that was not heard from longest is forgotten.
    fn know(&mut self, sender: &str, domain: &Option<String>) {
        if self.known.contains_key(sender) {
            self.known_order.retain(|s| s != sender);
            self.known_order.push_back(sender.to_string());
            return;
        }
        let of_domain = self.known.values().filter(|d| *d == domain).count();
        let oldest = if of_domain >= MAX_KNOWN_PER_DOMAIN {
            self.known_order
                .iter()
                .position(|s| self.known.get(s) == Some(domain))
        } else if self.known.len() >= MAX_KNOWN {
            Some(0)
        } else {
            None
        };
        if let Some(old) = oldest.and_then(|n| self.known_order.remove(n)) {
            self.known.remove(&old);
        }
        self.known.insert(sender.to_string(), domain.clone());
        self.known_order.push_back(sender.to_string());
    }

    /// Forget that `sender` is known.
    fn forget(&mut self, sender: &str) {
        if self.known.remove(sender).is_some() {
            self.known_order.retain(|s| s != sender);
        }
    }

    /// Drop the copies that are `age` old. Nothing waits for their frames. The
    /// copy of a frame that is being unpacked stays for now: left again, the
    /// frame would get a new one, with a new age.
    fn drop_copies_from(&mut self, age: Duration) {
        let left: HashSet<&String> = self.left.values().flat_map(BTreeMap::values).collect();
        let old: HashSet<String> = self
            .copies
            .extract_if(|id, copy| copy.since.elapsed() >= age && left.contains(id))
            .map(|(id, _)| id)
            .collect();
        if old.is_empty() {
            return;
        }
        self.left.retain(|_, left| {
            left.retain(|_, id| !old.contains(id));
            !left.is_empty()
        });
        self.left_count = self.left.values().map(BTreeMap::len).sum();
    }

    /// Whether the frame of `sender` that came at `at` must wait for an earlier
    /// one that was left queued. One without a copy may be out of reach for long
    /// and be forged, so it does not hold up a known sender. That sender has a
    /// relationship, so its payloads do not depend on an invite.
    fn waits_for_earlier(&self, sender: &str, at: u64) -> bool {
        let known = self.known.contains_key(sender);
        self.left.get(sender).is_some_and(|left| {
            left.range(..at)
                .any(|(_, id)| !known || self.copies.contains_key(id))
        })
    }

    /// Keep a copy of a frame that is left queued, if there is room for it.
    fn copy(&mut self, sender: &str, domain: &Option<String>, at: u64, id: &str, qb2: &Arc<[u8]>) {
        if self.copies.contains_key(id) {
            return;
        }
        let for_known = if self.has_room(&COPIES, false, domain, qb2.len()) {
            false
        } else if self.known.contains_key(sender)
            && self.has_room(&COPIES_FOR_KNOWN, true, domain, qb2.len())
        {
            true
        } else {
            return;
        };
        self.copies.insert(
            id.to_string(),
            Copied {
                domain: domain.clone(),
                for_known,
                at,
                since: Instant::now(),
                qb2: qb2.clone(),
            },
        );
    }

    /// Remember that the frame `id` of `sender`, which came at `at`, was left
    /// queued, and keep a copy of it if there is room.
    fn leave(
        &mut self,
        sender: &str,
        domain: &Option<String>,
        at: u64,
        id: &str,
        copy: Option<&Arc<[u8]>>,
    ) {
        if let Some(qb2) = copy {
            self.copy(sender, domain, at, id, qb2);
        }
        let known = self.left.get(sender).is_some_and(|l| l.contains_key(&at));
        // Past the bounds the sender whose frames wait longest is forgotten.
        // Its next frame may then overtake one that waits.
        if !known
            && (self.left_count >= MAX_LEFT
                || (self.left.len() >= MAX_REMEMBERED && !self.left.contains_key(sender)))
            && let Some(oldest) = self
                .left
                .iter()
                .min_by_key(|(_, l)| l.keys().next().copied())
                .map(|(s, _)| s.clone())
        {
            self.left_count -= self.left.remove(&oldest).map_or(0, |l| l.len());
        }
        let new = self
            .left
            .entry(sender.to_string())
            .or_default()
            .insert(at, id.to_string())
            .is_none();
        self.left_count += usize::from(new);
    }

    /// The frame of `sender` that came at `at` has a place again.
    fn returned(&mut self, sender: &str, at: u64) {
        if let Some(left) = self.left.get_mut(sender) {
            self.left_count -= usize::from(left.remove(&at).is_some());
            if left.is_empty() {
                self.left.remove(sender);
            }
        }
    }
}

impl Place {
    /// Wait for this frame's turn: the frame before it from the same sender is
    /// unpacked. `false` when that one was left queued or takes too long; then
    /// [`leave`](Self::leave) this one too.
    pub(crate) async fn turn(&mut self) -> bool {
        if let Some(prev) = self.prev.take()
            && tokio::time::timeout(ORDER_WAIT, prev).await.is_err()
        {
            return false;
        }
        !self.queue.lock().waits_for_earlier(&self.sender, self.at)
    }

    /// An application message opened: its signature is checked, and its sender
    /// is known from now on. With relationship gating on, the default, it came
    /// in under a relationship too; with gating off, any application message
    /// that opens makes its sender known. An invite alone never does.
    pub(crate) fn admitted(self) {
        self.queue.lock().know(&self.sender, &self.domain);
    }

    /// The sender cancelled its relationship: it is not known any more, so what
    /// it sends next waits for its new invite.
    pub(crate) fn cancelled(self) {
        self.queue.lock().forget(&self.sender);
    }

    /// The frame stays queued, with a copy if there is room for one.
    pub(crate) fn leave_frame(self, qb2: &Arc<[u8]>) {
        self.left(Some(qb2));
    }

    #[cfg(test)]
    fn leave(self) {
        self.left(None);
    }

    fn left(self, copy: Option<&Arc<[u8]>>) {
        self.queue
            .lock()
            .leave(&self.sender, &self.domain, self.at, &self.id, copy);
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut q = self.queue.lock();
        q.used -= self.units;
        if let Some(domain) = &self.domain
            && let Some(used) = q.domains.get_mut(domain)
        {
            *used -= self.units;
            if *used == 0 {
                q.domains.remove(domain);
            }
        }
        if let Some(s) = q.senders.get_mut(&self.sender) {
            s.frames -= 1;
            s.used -= self.units;
            if s.frames == 0 {
                q.senders.remove(&self.sender);
            }
        }
    }
}

/// What a sender is kept under.
fn key(sender: &str) -> String {
    if sender.len() > MAX_KEY_LEN {
        sha256::digest(sender)
    } else {
        sender.to_string()
    }
}

/// The domain of the host that resolving `did` asks: its last two labels, or
/// all of an IP address, so that one domain's many hosts share their room.
/// `None` for a DID that is resolved without a request, or a VID that is no DID.
/// A method that is not known here shares its room under the method's name.
fn domain_of(did: &str) -> Option<String> {
    let mut parts = did.split(':');
    if parts.next() != Some("did") {
        return None;
    }
    let method = parts.next()?;
    let host = match method {
        "key" | "peer" | "jwk" => return None,
        "web" | "webs" => parts.next(),
        "webvh" => parts.nth(1),
        _ => None,
    };
    let Some(host) = host else {
        return Some(key(&format!("did:{method}")));
    };
    let host = host.to_ascii_lowercase();
    let host = host.split("%3a").next().unwrap_or_default();
    let host = host.trim_end_matches('.');
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Some(key(host));
    }
    let domain = match host.rmatch_indices('.').nth(1) {
        Some((dot, _)) => &host[dot + 1..],
        None => host,
    };
    Some(key(domain))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue() -> Arc<UnpackQueue> {
        Arc::new(UnpackQueue::default())
    }

    #[tokio::test]
    async fn one_senders_frames_take_turns_and_another_sender_does_not_wait() {
        let q = queue();
        let mut a1 = q.enter("did:key:a", "f", 1).unwrap();
        let mut a2 = q.enter("did:key:a", "f", 1).unwrap();
        let mut b1 = q.enter("did:key:b", "f", 1).unwrap();
        assert!(a1.turn().await);
        assert!(b1.turn().await);
        {
            let turn = a2.turn();
            tokio::pin!(turn);
            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut turn)
                    .await
                    .is_err(),
                "waits while the first is being unpacked"
            );
            a1.admitted();
            assert!(turn.await);
        }
    }

    /// A payload never overtakes the invite before it, whichever path brings
    /// either of them again, and however long that takes.
    #[tokio::test]
    async fn frames_that_were_left_come_in_again_in_their_order() {
        let q = queue();
        let sender = "did:web:a.example";
        let invite = q.enter(sender, "invite", 1).unwrap();
        let mut payload = q.enter(sender, "payload", 1).unwrap();
        invite.leave();
        assert!(!payload.turn().await, "it would overtake the invite");
        payload.leave();
        assert!(q.enter(sender, "third", 1).is_none(), "behind both");
        assert!(q.enter(sender, "payload", 1).is_none(), "behind the invite");
        assert!(
            q.enter("did:web:b.example", "x", 1).is_some(),
            "only that sender waits"
        );

        let mut invite = q.enter(sender, "invite", 1).expect("the first one");
        assert!(q.enter(sender, "third", 1).is_none(), "the payload is next");
        let mut payload = q.enter(sender, "payload", 1).expect("the next one");
        let _third = q.enter(sender, "third", 1).expect("the last one");
        assert!(invite.turn().await);
        invite.admitted();
        assert!(payload.turn().await);
        payload.admitted();
        assert!(q.lock().left.is_empty() && q.lock().left_count == 0);
    }

    /// One that is left while a later one had no room keeps its place before it.
    #[tokio::test]
    async fn a_frame_left_late_still_comes_first() {
        let q = queue();
        let sender = "did:web:a.example";
        let first = q.enter(sender, "first", PER_SENDER * UNIT).unwrap();
        assert!(q.enter(sender, "second", 1).is_none(), "no room");
        first.leave();
        assert!(q.enter(sender, "second", 1).is_none(), "the first is next");
        assert!(q.enter(sender, "first", 1).is_some());
    }

    #[test]
    fn nothing_waits_for_a_frame_that_is_gone() {
        let q = queue();
        let sender = "did:web:a.example";
        q.enter(sender, "gone", 1).unwrap().leave();
        assert!(q.enter(sender, "next", 1).is_none());
        let fetch = q.fetch_begins();
        assert!(q.enter("did:web:b.example", "live", 1).is_some());
        q.enter("did:web:c.example", "after", 1).unwrap().leave();
        q.saw_all(fetch, &HashSet::from(["next".to_string()]));
        assert!(q.enter(sender, "next", 1).is_some());
        assert!(
            q.enter("did:web:c.example", "later", 1).is_none(),
            "left after the fetch began, so the fetch says nothing about it"
        );
    }

    #[test]
    fn one_domain_gets_its_share_only() {
        let q = queue();
        let held: Vec<_> = (0..PER_DOMAIN)
            .map(|n| {
                q.enter(
                    &format!("did:webvh:scid{n}:h{n}.Slow.example%3A{n}:u"),
                    "f",
                    1,
                )
                .unwrap()
            })
            .collect();
        assert!(q.enter("did:web:slow.example:v", "f", 1).is_none());
        assert!(q.enter("did:web:other.example", "f", 1).is_some());
        drop(held);
        assert!(q.enter("did:web:slow.example:w", "f", 1).is_some());
    }

    #[test]
    fn one_sender_gets_its_share_only() {
        let q = queue();
        let held: Vec<_> = (0..PER_SENDER)
            .map(|_| q.enter("did:key:a", "f", 1).unwrap())
            .collect();
        assert!(q.enter("did:key:a", "f", 1).is_none());
        assert!(q.enter("did:key:b", "f", 1).is_some());
        drop(held);
    }

    #[test]
    fn a_large_frame_takes_more_room_and_one_always_fits() {
        let q = queue();
        let large = q.enter("did:key:a", "f", 100 * UNIT).unwrap();
        assert!(q.enter("did:key:a", "f", 100 * UNIT).is_none());
        drop(large);
        assert!(q.enter("did:key:b", "f", usize::MAX).is_some());
    }

    #[test]
    fn strangers_at_many_hosts_leave_room_for_known_senders() {
        let q = queue();
        q.enter("did:web:friend.example", "f", 1)
            .unwrap()
            .admitted();
        let _held: Vec<_> = (0..TOTAL - KEPT_FOR_KNOWN)
            .map(|n| {
                q.enter(&format!("did:web:h{n}.example"), "f", 1)
                    .expect("room")
            })
            .collect();
        assert!(q.enter("did:web:one-more.example", "f", 1).is_none());
        assert!(q.enter("did:web:friend.example", "f", 1).is_some());
    }

    #[test]
    fn everything_kept_is_bounded_and_nothing_stays_behind() {
        let q = queue();
        for n in 0..MAX_REMEMBERED + 10 {
            q.enter(&format!("did:web:d{n}.example"), "f", 1)
                .unwrap()
                .admitted();
            q.enter(&format!("did:web:x{n}.example"), "f", 1)
                .unwrap()
                .leave();
        }
        let q = q.lock();
        assert_eq!(q.known.len(), MAX_KNOWN);
        assert_eq!(q.known_order.len(), MAX_KNOWN);
        assert_eq!(q.left.len(), MAX_REMEMBERED);
        assert_eq!(q.left_count, MAX_REMEMBERED);
        assert!(q.used == 0 && q.domains.is_empty() && q.senders.is_empty());
    }

    #[test]
    fn a_long_sender_is_kept_as_its_digest() {
        let q = queue();
        let long = format!("did:peer:2.{}", "x".repeat(8000));
        let _first = q.enter(&long, "f", 1).unwrap();
        let second = q.enter(&long, "f", 1).unwrap();
        assert!(second.prev.is_some(), "ordered like any other sender");
        assert!(second.sender.len() <= MAX_KEY_LEN);
    }

    #[test]
    fn the_domain_of_a_did() {
        assert_eq!(domain_of("did:key:z6Mk"), None);
        assert_eq!(domain_of("nobody"), None);
        assert_eq!(
            domain_of("did:web:A.example%3A8080:u").unwrap(),
            "a.example"
        );
        assert_eq!(
            domain_of("did:webvh:scid:a.example:u").unwrap(),
            "a.example"
        );
        assert_eq!(domain_of("did:webs:a.example:aid").unwrap(), "a.example");
        assert_eq!(domain_of("did:ethr:0x1").unwrap(), "did:ethr");
        assert_eq!(domain_of("did:web:x.y.a.example.").unwrap(), "a.example");
        assert_eq!(domain_of("did:web:localhost%3A80").unwrap(), "localhost");
        assert_eq!(domain_of("did:web:10.0.0.1").unwrap(), "10.0.0.1");
    }

    #[test]
    fn copies_are_bounded_and_known_senders_have_room_of_their_own() {
        let q = queue();
        let frame: Arc<[u8]> = vec![0; 1024].into();
        for n in 0..100 {
            q.keep(
                &format!("did:web:h{n}.one.example"),
                &format!("a{n}"),
                &frame,
            );
        }
        assert_eq!(q.copies().len(), COPIES.domain_frames, "one domain");
        for n in 0..300 {
            q.keep(&format!("did:web:d{n}.example"), &format!("b{n}"), &frame);
        }
        assert_eq!(q.copies().len(), COPIES.frames);
        q.keep("did:web:friend.example", "stranger", &frame);
        assert_eq!(q.copies().len(), COPIES.frames);

        for n in 0..20 {
            let friend = format!("did:web:h{n}.friend.example");
            q.enter(&friend, "f", 1).unwrap().admitted();
            q.keep(&friend, &format!("c{n}"), &frame);
        }
        let more = COPIES_FOR_KNOWN.domain_frames;
        assert_eq!(q.copies().len(), COPIES.frames + more);
        q.drop_copy("b0");
        q.keep("did:web:friend.example", "stranger", &frame);
        assert_eq!(q.copies().len(), COPIES.frames + more);
    }

    #[test]
    fn large_copies_are_bounded_by_their_size() {
        let q = queue();
        let frame: Arc<[u8]> = vec![0; 1024 * 1024].into();
        for n in 0..10 {
            q.keep(
                &format!("did:web:h{n}.one.example"),
                &format!("a{n}"),
                &frame,
            );
        }
        assert_eq!(q.copies().len(), 8);
        for n in 0..40 {
            q.keep(&format!("did:web:d{n}.example"), &format!("b{n}"), &frame);
        }
        assert_eq!(q.copies().len(), 32);
    }

    /// A payload that found no room was left before the invite failed. The
    /// invite is offered first all the same.
    #[test]
    fn copies_come_in_the_order_the_frames_came() {
        let q = queue();
        let sender = "did:web:a.example";
        let frame: Arc<[u8]> = vec![0; 8].into();
        let invite = q.enter(sender, "invite", PER_SENDER * UNIT).unwrap();
        assert!(q.enter(sender, "payload", 1).is_none());
        q.keep(sender, "payload", &frame);
        invite.leave();
        q.keep(sender, "invite", &frame);
        let ids: Vec<_> = q.copies().into_iter().map(|(id, _)| id).collect();
        assert_eq!(ids, ["invite", "payload"]);

        let fetch = q.fetch_begins();
        q.saw_all(fetch, &HashSet::from(["payload".to_string()]));
        assert_eq!(q.copies().len(), 1, "the other is gone from the mediator");
    }

    /// Both rooms for copies are full, and a frame that names `sender`, first
    /// come, is left without a copy.
    fn left_without_a_copy(sender: &str, known: bool) -> Arc<UnpackQueue> {
        let q = queue();
        let small: Arc<[u8]> = vec![0; 8].into();
        for n in 0..COPIES.frames {
            q.keep(&format!("did:web:d{n}.example"), &format!("a{n}"), &small);
        }
        for n in 0..COPIES_FOR_KNOWN.frames {
            let other = format!("did:web:k{n}.example");
            q.enter(&other, "f", 1).unwrap().admitted();
            q.keep(&other, &format!("b{n}"), &small);
        }
        if known {
            q.enter(sender, "before", 1).unwrap().admitted();
        }
        q.enter_frame(sender, "first", &small)
            .unwrap()
            .leave_frame(&small);
        assert!(!q.lock().copies.contains_key("first"));
        q
    }

    #[tokio::test]
    async fn a_frame_without_a_copy_does_not_hold_up_a_known_sender() {
        let sender = "did:web:s.test";
        let q = left_without_a_copy(sender, true);
        let mut later = q.enter(sender, "later", 1).expect("a place");
        assert!(later.turn().await);
        later.admitted();

        // Nor when it is left while the later one waits for its turn.
        let first = q.enter(sender, "second", 1).unwrap();
        let mut later = q.enter(sender, "third", 1).unwrap();
        first.leave();
        assert!(later.turn().await);
    }

    #[test]
    fn a_frame_without_a_copy_holds_up_a_new_sender() {
        let sender = "did:web:s.test";
        let q = left_without_a_copy(sender, false);
        assert!(q.enter(sender, "later", 1).is_none());
    }

    #[test]
    fn a_frame_with_a_copy_holds_up_a_known_sender_too() {
        let q = queue();
        let sender = "did:web:s.test";
        let frame: Arc<[u8]> = vec![0; 8].into();
        q.enter(sender, "before", 1).unwrap().admitted();
        q.enter_frame(sender, "first", &frame)
            .unwrap()
            .leave_frame(&frame);
        assert!(q.enter(sender, "later", 1).is_none());
        assert!(q.enter(sender, "first", 1).is_some());
    }

    /// Its payloads wait for its new invite again.
    #[test]
    fn a_sender_that_cancelled_is_not_known_any_more() {
        let q = queue();
        let sender = "did:web:s.test";
        q.enter(sender, "before", 1).unwrap().admitted();
        q.enter(sender, "cancel", 1).unwrap().cancelled();
        q.enter(sender, "invite", 1).unwrap().leave();
        assert!(q.enter(sender, "payload", 1).is_none());
        assert!(q.lock().known_order.is_empty());
    }

    #[test]
    fn one_domain_cannot_push_out_the_other_known_senders() {
        let q = queue();
        q.enter("did:web:friend.test", "f", 1).unwrap().admitted();
        for n in 0..MAX_KNOWN + 10 {
            q.enter(&format!("did:web:h{n}.one.example"), "f", 1)
                .unwrap()
                .admitted();
        }
        let q = q.lock();
        assert_eq!(q.known.len(), MAX_KNOWN_PER_DOMAIN + 1);
        assert_eq!(q.known_order.len(), MAX_KNOWN_PER_DOMAIN + 1);
        assert!(q.known.contains_key("did:web:friend.test"));
    }

    /// A frame that can never be read ends also when no fetch returns the whole
    /// queue.
    #[test]
    fn a_copy_is_not_offered_for_ever() {
        let q = queue();
        let sender = "did:web:a.example";
        let frame: Arc<[u8]> = Arc::from(&b"invite"[..]);
        q.enter_frame(sender, "invite", &frame)
            .unwrap()
            .leave_frame(&frame);
        q.lock().drop_copies_from(COPY_AGE);
        assert_eq!(q.copies().len(), 1);
        assert!(q.enter(sender, "later", 1).is_none());

        // Being unpacked, it keeps its copy, and so its age.
        let since = q.lock().copies["invite"].since;
        let place = q.enter_frame(sender, "invite", &frame).unwrap();
        q.lock().drop_copies_from(Duration::ZERO);
        place.leave_frame(&frame);
        assert_eq!(q.lock().copies["invite"].since, since);

        q.lock().drop_copies_from(Duration::ZERO);
        assert!(q.copies().is_empty());
        assert!(q.enter(sender, "later", 1).is_some());
    }
}
