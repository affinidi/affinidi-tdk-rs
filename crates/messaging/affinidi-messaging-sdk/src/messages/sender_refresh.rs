/*!
 * When a message whose sender key does not check out may have the sender's DID
 * document fetched again.
 *
 * A sender that rotated names a key the cached copy of its document does not
 * list, or lists with the replaced value, so the message looks undecryptable
 * or badly signed until the copy expires. The document is therefore fetched
 * once more before the failure stands. The sender id is read before anything
 * about the message is verified, so whoever writes it chooses which DID is
 * fetched. What bounds that:
 *
 * - at most one fetch per DID in [`PER_DID_LIMIT`];
 * - at most [`MAX_DIDS`] DIDs in that time, whoever they are;
 * - a message that fails against a document fetched since it first failed is
 *   judged on that document, so frames kept while a fetch was not allowed are
 *   all settled by the next one. A document from a cache server may be older
 *   than the fetch ([`SERVER_CACHE_AGE`]), and settles that much less.
 *
 * The TSP receive path has a limiter of its own for a peer it holds a
 * relationship with (`KeyStateTracker`); its refreshes are recorded here too.
 */

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

/// How often one DID may be fetched again.
const PER_DID_LIMIT: Duration = Duration::from_secs(60);

/// How many DIDs may be fetched again within [`PER_DID_LIMIT`].
const MAX_DIDS: usize = 256;

/// How old a cache server's answer may be. The server keeps documents for a
/// time of its own (five minutes by default), which this client cannot see.
pub(crate) const SERVER_CACHE_AGE: Duration = Duration::from_secs(15 * 60);

/// How long a frame is remembered as waiting for a fetch, and how many are.
/// A forgotten frame waits for one more fetch, which costs nothing else.
const WAITING_TTL: Duration = Duration::from_secs(6 * 3600);
const MAX_WAITING: usize = 4096;

/// What to do about a message whose sender key did not check out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Fetch the document, then call [`SenderRefreshes::finished`].
    Fetch,
    /// The document was fetched after this message first failed: the failure
    /// stands.
    Settled,
    /// No fetch is allowed now, or one is running: keep the message.
    Wait,
}

/// The last fetch of one DID.
#[derive(Debug, Clone, Copy)]
struct Fetch {
    started: Instant,
    /// Set once it returned a document: how old that may already have been.
    age: Option<Duration>,
}

impl Fetch {
    /// Whether it returned the document as it was at `at` or later.
    fn covers(&self, at: Instant) -> bool {
        self.age
            .is_some_and(|age| self.started >= at.checked_add(age).unwrap_or(self.started))
    }
}

#[derive(Debug, Default)]
struct Inner {
    fetches: HashMap<String, Fetch>,
    /// When each message kept for want of a fetch first failed.
    waiting: HashMap<String, Instant>,
}

/// The fetches made for messages that did not check out ([`self`]).
#[derive(Debug, Default)]
pub(crate) struct SenderRefreshes(Mutex<Inner>);

impl SenderRefreshes {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Decide for the message `frame` (its id) from `did`, which was being
    /// read since `arrived` and has failed by `now`.
    pub(crate) fn decide(
        &self,
        did: &str,
        frame: &str,
        arrived: Instant,
        now: Instant,
    ) -> Decision {
        let mut inner = self.lock();
        let first_failed = inner
            .waiting
            .get(frame)
            .map_or(arrived, |first| (*first).min(arrived));
        inner
            .fetches
            .retain(|_, f| now.saturating_duration_since(f.started) < PER_DID_LIMIT);
        let decision = match inner.fetches.get(did) {
            Some(fetch) if fetch.covers(first_failed) => Decision::Settled,
            Some(_) => Decision::Wait,
            None if inner.fetches.len() >= MAX_DIDS => Decision::Wait,
            None => {
                inner.fetches.insert(
                    did.to_string(),
                    Fetch {
                        started: now,
                        age: None,
                    },
                );
                Decision::Fetch
            }
        };
        if decision == Decision::Settled {
            inner.waiting.remove(frame);
        } else {
            inner.keep_waiting(frame, first_failed, now);
        }
        decision
    }

    /// Record a fetch of `did` made elsewhere, now starting.
    #[cfg(feature = "tsp")]
    pub(crate) fn started(&self, did: &str, now: Instant) {
        let mut inner = self.lock();
        if inner.fetches.contains_key(did) || inner.fetches.len() < MAX_DIDS {
            inner.fetches.insert(
                did.to_string(),
                Fetch {
                    started: now,
                    age: None,
                },
            );
        }
    }

    /// The fetch of `did`, made for `frame`, returned a document at most
    /// `age` old. A fetch that failed is not reported, and settles nothing.
    /// Returns whether it settles `frame`: a failure against this document
    /// stands.
    pub(crate) fn finished(&self, did: &str, frame: &str, age: Duration) -> bool {
        let mut inner = self.lock();
        let first_failed = inner.waiting.get(frame).copied();
        let Some(fetch) = inner.fetches.get_mut(did) else {
            return false;
        };
        fetch.age = Some(age);
        let settled = first_failed.is_none_or(|first| fetch.covers(first));
        if settled {
            inner.waiting.remove(frame);
        }
        settled
    }

    /// `frame` needs no fetch any more.
    pub(crate) fn forget(&self, frame: &str) {
        self.lock().waiting.remove(frame);
    }
}

impl Inner {
    fn keep_waiting(&mut self, frame: &str, first_failed: Instant, now: Instant) {
        if !self.waiting.contains_key(frame) && self.waiting.len() >= MAX_WAITING {
            self.waiting
                .retain(|_, first| now.saturating_duration_since(*first) < WAITING_TTL);
            if self.waiting.len() >= MAX_WAITING
                && let Some(oldest) = self
                    .waiting
                    .iter()
                    .min_by_key(|(_, first)| **first)
                    .map(|(frame, _)| frame.clone())
            {
                self.waiting.remove(&oldest);
            }
        }
        self.waiting.insert(frame.to_string(), first_failed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:web:peer.example";

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn a_did_is_fetched_once_and_a_failure_against_the_result_stands() {
        let refreshes = SenderRefreshes::default();
        let t = Instant::now();
        assert_eq!(refreshes.decide(DID, "a", t, t), Decision::Fetch);
        assert_eq!(refreshes.decide(DID, "b", t, t), Decision::Wait, "running");
        assert!(refreshes.finished(DID, "a", Duration::ZERO));
        assert_eq!(
            refreshes.decide(DID, "a", t, t + secs(1)),
            Decision::Settled
        );

        // "b" failed before the fetch started, and "c" after it.
        assert_eq!(
            refreshes.decide(DID, "b", t, t + secs(1)),
            Decision::Settled
        );
        let late = t + secs(2);
        assert_eq!(refreshes.decide(DID, "c", late, late), Decision::Wait);
        // The next fetch settles every message that waited.
        let next = t + secs(61);
        assert_eq!(refreshes.decide(DID, "d", next, next), Decision::Fetch);
        assert!(refreshes.finished(DID, "d", Duration::ZERO));
        assert_eq!(refreshes.decide(DID, "c", next, next), Decision::Settled);
    }

    #[test]
    fn a_fetch_that_failed_settles_nothing_and_still_counts() {
        let refreshes = SenderRefreshes::default();
        let t = Instant::now();
        assert_eq!(refreshes.decide(DID, "a", t, t), Decision::Fetch);
        let soon = t + secs(59);
        assert_eq!(refreshes.decide(DID, "a", soon, soon), Decision::Wait);
        let later = t + secs(60);
        assert_eq!(refreshes.decide(DID, "a", later, later), Decision::Fetch);
    }

    /// A cache server's document settles only what failed long enough before
    /// the server could still have been keeping an older one.
    #[test]
    fn a_cache_servers_answer_settles_what_it_can_be_newer_than() {
        let refreshes = SenderRefreshes::default();
        let t = Instant::now();
        assert_eq!(refreshes.decide(DID, "a", t, t), Decision::Fetch);
        assert!(!refreshes.finished(DID, "a", SERVER_CACHE_AGE));
        let soon = t + secs(30);
        assert_eq!(refreshes.decide(DID, "a", soon, soon), Decision::Wait);
        let later = t + SERVER_CACHE_AGE;
        assert_eq!(refreshes.decide(DID, "a", later, later), Decision::Fetch);
        assert!(refreshes.finished(DID, "a", SERVER_CACHE_AGE));
    }

    /// Invented senders cannot cause more fetches, or keep more state, than
    /// the bounds.
    #[test]
    fn fetches_and_memory_are_bounded_over_all_senders() {
        let refreshes = SenderRefreshes::default();
        let t = Instant::now();
        let fetched = (0..10_000)
            .filter(|n| {
                refreshes.decide(&format!("did:web:h{n}.example"), &format!("f{n}"), t, t)
                    == Decision::Fetch
            })
            .count();
        assert_eq!(fetched, MAX_DIDS);
        let inner = refreshes.lock();
        assert_eq!(inner.fetches.len(), MAX_DIDS);
        assert_eq!(inner.waiting.len(), MAX_WAITING);
    }
}
