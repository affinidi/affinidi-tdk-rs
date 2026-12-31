/*!
 * The DID documents of the senders of received messages.
 *
 * Reading a message may need the document of its sender, or of whoever signed
 * what is inside. A message that is still queued at the mediator
 * ([`Asker::Queued`]) does not wait for one. It is left there
 * ([`ATMError::NotYet`]), and offered again when the look-up it needs is done
 * ([`SenderDocuments::due`]). Messages are read one after another, and only
 * reading itself takes time.
 *
 * - **Look-ups** run by themselves, to their end or for [`LOOKUP_LIMIT`],
 *   whoever still waits: [`MAX_RUNNING`] at once, [`MAX_PER_DOMAIN`] to one
 *   domain. Senders already verified go ahead of others while their documents
 *   come quickly ([`QUICK`]), in no more than [`MAX_AHEAD`] of the places, and
 *   in [`MAX_AHEAD_PER_DOMAIN`] of their own to one domain. Among those who go
 *   ahead, and among all others, domains take turns, and the hosts of one domain
 *   do. One that failed is repeated after a pause, and only while a message
 *   needs it.
 * - **How long a new sender waits** when many hosts answer slowly or not at
 *   all: one round of the domains that wait, 20 seconds for each 16 of them. For
 *   200 that is about 5 minutes, with what was begun before. Each slow sender
 *   of its own domain that came before takes a round too: 10 of them beside 200
 *   domains make about 45 minutes. When [`MAX_DIDS`] are waiting, the last one
 *   of the domain with the most of them loses its place, so there a new sender
 *   can wait as long as the flood lasts. A sender whose domain nobody else uses
 *   is not affected by the last two.
 * - **Order.** While a message waits for a document not held here, later ones
 *   that need the same document are read after it. This goes by the documents
 *   reading asks for, not by what a message claims. One that did not check out
 *   against a document held here, and waits for a later version, holds up
 *   nobody. A message holds up others until it is read or dropped, or was not
 *   offered again for [`OFFERED_AGAIN_WITHIN`]. It waits only for one with an
 *   earlier place, and a place never changes, so no two wait for each other.
 * - **Judgement.** A message that fails against a document fetched since it
 *   first failed is judged by that document. A document is fetched again for
 *   that at most once in [`FETCH_AGAIN_AFTER`]. That it lists no usable key at
 *   all is believed only when two fetches, [`LACKING_FOR`] apart, say so: a
 *   host may lag behind, and a sender may not have published its keys yet.
 * - **Kept ready.** The documents of our mediators, whose own messages are not
 *   stored, and of verified senders still sending are fetched again before the
 *   resolver's copy expires ([`SenderDocuments::tend`]).
 *
 * A message read for an application that waits for the outcome
 * ([`Asker::Waiting`]) takes no part in this: its look-ups go straight to the
 * resolver, and are limited by [`super::sender_refresh`].
 */

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::Duration,
};

use affinidi_did_common::{DID, Document};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, ResolveResponse, errors::DIDCacheError};
use tokio::{sync::watch, task::JoinSet, time::Instant};

use super::sender_refresh::{Decision, SERVER_CACHE_AGE, SenderRefreshes};
use crate::errors::ATMError;

const MAX_RUNNING: usize = 32;
/// To one domain, beside [`MAX_AHEAD_PER_DOMAIN`].
const MAX_PER_DOMAIN: usize = 8;
const LOOKUP_LIMIT: Duration = Duration::from_secs(20);
/// How many of all places verified senders may have ahead of others, so that a
/// new sender always gets one.
const MAX_AHEAD: usize = MAX_RUNNING / 2;
/// Those to one domain come on top of [`MAX_PER_DOMAIN`]: were they a part of
/// it, others could always be in them when one of all places is free.
const MAX_AHEAD_PER_DOMAIN: usize = MAX_PER_DOMAIN / 2;
/// A verified sender whose last look-up took longer is not ahead of others.
const QUICK: Duration = Duration::from_secs(5);
/// How long after a failed look-up it may be repeated; longer with each failure.
const PAUSES: [Duration; 3] = [
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
];
/// How often a document held here may be fetched again.
const FETCH_AGAIN_AFTER: Duration = Duration::from_secs(60);
/// The same for one that is not held here any more.
const LOOK_UP_AGAIN_AFTER: Duration = Duration::from_secs(5);
#[cfg(feature = "tsp")]
const LACKING_FOR: Duration = Duration::from_secs(5 * 60);

/// How long a message that waits holds up later ones without being offered
/// again: it may have been taken off the queue by somebody else. The live
/// stream offers what it holds every 30 seconds.
const OFFERED_AGAIN_WITHIN: Duration = Duration::from_secs(90);

/// How long, and how much of, the documents that messages wait for are kept
/// beside the resolver's cache, which may be smaller than the number of
/// senders whose messages wait. Longer than it can take until a message without
/// a copy is redelivered, a minute after the last redelivery.
const STORED_FOR: Duration = Duration::from_secs(3 * 60);
const MAX_STORED_BYTES: usize = 8 * 1024 * 1024;

/// How many verified senders are remembered, and for how long after its last
/// message the document of one is kept ready.
const MAX_KNOWN: usize = 256;
const ACTIVE_FOR: Duration = Duration::from_secs(10 * 60);
/// How long a mediator is taken for ours after [`SenderDocuments::tend`].
const OWN_FOR: Duration = Duration::from_secs(60);
const LEAST_REFETCH: Duration = Duration::from_secs(30);

/// Bounds on what is remembered.
const MAX_DIDS: usize = 2048;
const MAX_MESSAGES: usize = 4096;
const MESSAGE_TTL: Duration = Duration::from_secs(6 * 3600);
/// How long the place of a message in the order outlives the message.
const SETTLED_TTL: Duration = Duration::from_secs(60);
/// How long after a message lost its place for want of room another may seem
/// to be the first of its sender because of that. Longer than the live stream
/// takes to have all messages offered again.
#[cfg(feature = "tsp")]
pub(crate) const FULL_FOR: Duration = Duration::from_secs(15 * 60);

/// Who needs a document, by the id of the message.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Asker<'a> {
    /// The message is still queued at the mediator, so it can be left there.
    Queued(&'a str),
    /// An application has it read, and waits for the outcome.
    Waiting(&'a str),
}

impl<'a> Asker<'a> {
    #[cfg(feature = "tsp")]
    pub(crate) fn id(self) -> &'a str {
        match self {
            Self::Queued(id) | Self::Waiting(id) => id,
        }
    }
}

/// A DID document.
#[derive(Debug, Clone)]
pub(crate) struct Found {
    pub(crate) doc: Document,
    mutable: bool,
    /// It may not be the latest there is.
    pub(crate) may_be_old: bool,
}

impl Found {
    fn new(resolver: &DIDCacheClient, response: ResolveResponse) -> Self {
        let mutable = response.method.is_mutable();
        let server = resolver.answered_by_cache_server(&response.did);
        Self {
            mutable,
            may_be_old: mutable && (response.cache_hit || server),
            doc: response.doc,
        }
    }
}

type Resolved = Result<Found, DIDCacheError>;

/// What a message that does not check out against the document held here is
/// worth ([`SenderDocuments::judge`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Judgement {
    /// The document is recent enough: the failure stands.
    Stands,
    /// A later one was fetched: try once more. A failure then stands if it
    /// `settles`.
    Again { settles: bool },
}

/// What a message waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum On {
    /// The document of `did`. `held`: one is held here, and a later one is
    /// waited for.
    Document { did: String, held: bool },
    /// The earlier message `id`, which needs the document of `did` too, or is
    /// also from it.
    Message { did: String, id: String },
}

impl On {
    fn document(did: &str, held: bool) -> Self {
        let did = did.to_string();
        Self::Document { did, held }
    }

    fn did(&self) -> &str {
        let (Self::Document { did, .. } | Self::Message { did, .. }) = self;
        did
    }
}

struct Message {
    /// Its place among all messages.
    order: u64,
    /// When it first needed something that was not there.
    first: Instant,
    /// Only a look-up started since then says anything new to it.
    since: Instant,
    offered: Instant,
    on: Option<On>,
    /// When a document was last read for it.
    read: Option<Instant>,
    /// When the look-up started that first showed its sender lists no key.
    #[cfg(feature = "tsp")]
    lacking: Option<Instant>,
    /// It was read or dropped; only its place is remembered.
    settled: bool,
}

impl Message {
    /// Whether later messages that need the document of `did` are read after
    /// this one.
    fn holds_up(&self, did: &str, now: Instant) -> bool {
        let waits = |on: &On| on.did() == did && !matches!(on, On::Document { held: true, .. });
        !self.settled
            && now < self.offered + OFFERED_AGAIN_WITHIN
            && self.on.as_ref().is_some_and(waits)
    }
}

struct Done {
    started: Instant,
    ended: Instant,
    result: Result<(), DIDCacheError>,
    /// The document found and its size, for messages that waited for it.
    stored: Option<(Found, usize)>,
}

impl Done {
    /// Whether this says anything new to a message that waits since `since`
    /// for a document, or for a later one than is `held`. That there is one
    /// does even when the look-up was under way already.
    fn is_news(&self, since: Instant, held: bool) -> bool {
        self.started >= since || (!held && self.result.is_ok() && self.ended >= since)
    }
}

/// Marks the turns of look-ups that go ahead of others, which take none from
/// theirs.
const AHEAD: &str = "ahead ";

struct Lookup {
    /// Its domain, and its host as `turns` tells it from a domain.
    domain: String,
    host: String,
    /// Its place in the queue.
    queued: Option<u64>,
    running: bool,
    /// It was begun ahead of those of others.
    ahead: bool,
    done: Option<Done>,
    failures: usize,
    /// When a message found no document.
    missed: Option<Instant>,
}

impl Lookup {
    fn new(did: &str) -> Self {
        let host = host_of(did);
        Self {
            domain: domain_of(&host),
            host: format!("host {host}"),
            queued: None,
            running: false,
            ahead: false,
            done: None,
            failures: 0,
            missed: None,
        }
    }

    fn is_idle(&self) -> bool {
        self.queued.is_none() && !self.running
    }

    /// Whether another may begin, when the document is `held` here or not.
    fn may_begin(&self, now: Instant, held: bool) -> bool {
        let Some(done) = &self.done else {
            return true;
        };
        match self.failures {
            0 if held => now >= done.started + FETCH_AGAIN_AFTER,
            0 => now >= done.started + LOOK_UP_AGAIN_AFTER,
            n => now >= done.ended + PAUSES[(n - 1).min(PAUSES.len() - 1)],
        }
    }

    /// Whether the last look-up, if there was one, took no longer than [`QUICK`].
    fn was_quick(&self) -> bool {
        let quick = |done: &Done| done.ended <= done.started + QUICK;
        self.done.as_ref().is_none_or(quick)
    }

    /// The names in `turns` of its domain and its host.
    fn takes_turns(&self, ahead: bool) -> [String; 2] {
        let of = if ahead { AHEAD } else { "" };
        [&self.domain, &self.host].map(|name| format!("{of}{name}"))
    }

    /// Whether a document was found by a look-up that began since `since`.
    fn found_since(&self, since: Instant) -> bool {
        self.done
            .as_ref()
            .is_some_and(|done| done.started >= since && done.result.is_ok())
    }

    /// The document kept here, and when its look-up started.
    fn stored(&self, now: Instant) -> Option<(&Found, Instant)> {
        let done = self.done.as_ref()?;
        let (found, _) = done.stored.as_ref()?;
        (now < done.ended + STORED_FOR).then_some((found, done.started))
    }
}

#[derive(Default)]
struct State {
    lookups: HashMap<String, Lookup>,
    /// When a domain, or a host of one, has its turn, counted in `begun`. That
    /// of one that is queued changes only when it was served.
    turns: HashMap<String, u64>,
    begun: u64,
    next_place: u64,
    tasks: JoinSet<()>,
    messages: HashMap<String, Message>,
    next_order: u64,
    /// When a message last lost its place for want of room.
    full_at: Option<Instant>,
    /// Verified senders, with when one last sent.
    known: HashMap<String, Instant>,
    /// Our mediators.
    own: HashMap<String, Instant>,
}

struct Shared {
    state: Mutex<State>,
    /// Counts the times a message may have become due.
    changed: watch::Sender<u64>,
}

/// See the [module](self) documentation.
pub(crate) struct SenderDocuments {
    shared: Arc<Shared>,
    /// For messages read for an application that waits.
    refreshes: SenderRefreshes,
}

impl Default for SenderDocuments {
    fn default() -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::default(),
                changed: watch::channel(0).0,
            }),
            refreshes: SenderRefreshes::default(),
        }
    }
}

/// Why a message is left for its sender's document.
fn no_document_yet() -> ATMError {
    ATMError::NotYet("a DID document it needs is being looked up".into())
}

fn not_fetched_again(e: &DIDCacheError) -> ATMError {
    ATMError::DIDError(format!(
        "couldn't fetch the sender's DID document again: {e}"
    ))
}

/// Whether the document of `did`, which could not be had because of `err`, may
/// be had later. Not when there is nobody to ask. Whatever a host answers may
/// change: it may be cut short, or an error page.
pub(crate) fn may_recover(did: &str, err: &DIDCacheError) -> bool {
    needs_lookup(did) && !matches!(err, DIDCacheError::UnsupportedMethod(_))
}

fn is_held(resolver: &DIDCacheClient, did: &str) -> bool {
    // The resolver keeps a did:scid document under the DID without its source.
    let did = affinidi_did_common::scid::strip_scid_src(did);
    resolver
        .get_cache()
        .contains_key(&DIDCacheClient::hash_did(&did))
}

/// Whether the document of `did` has to be asked for. One that is no DID never
/// is, so that it is refused at once.
fn needs_lookup(did: &str) -> bool {
    !did.starts_with("did:key:") && !did.starts_with("did:peer:") && did.parse::<DID>().is_ok()
}

/// How old a document of `did` just fetched may be.
fn age_of_a_fetch(resolver: &DIDCacheClient, did: &str) -> Duration {
    if resolver.answered_by_cache_server(did) {
        SERVER_CACHE_AGE
    } else {
        Duration::ZERO
    }
}

impl SenderDocuments {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.shared.lock()
    }

    /// The document of `did`. The outer error says it is not there yet: that
    /// proves nothing about the sender, and is no attempt to read the message.
    pub(crate) async fn document(
        &self,
        resolver: &DIDCacheClient,
        did: &str,
        asker: Asker<'_>,
    ) -> Result<Resolved, ATMError> {
        if let Asker::Queued(id) = asker
            && needs_lookup(did)
            && let Some(result) = self.document_now(resolver, did, id)?
        {
            return Ok(result);
        }
        let resolved = resolver.resolve(did).await;
        Ok(resolved.map(|response| Found::new(resolver, response)))
    }

    /// `Ok(None)`: read it from the resolver's cache.
    fn document_now(
        &self,
        resolver: &DIDCacheClient,
        did: &str,
        id: &str,
    ) -> Result<Option<Resolved>, ATMError> {
        let held = is_held(resolver, did);
        let now = Instant::now();
        let mut state = self.lock();
        let times = state.messages.get(id).map(|m| (m.first, m.since));
        let lookup = state.lookups.get(did);
        let stored = lookup
            .and_then(|l| l.stored(now))
            .map(|(found, started)| Found {
                may_be_old: found.may_be_old
                    || (found.mutable && times.is_none_or(|(first, _)| started < first)),
                ..found.clone()
            });
        if held || stored.is_some() {
            if let Some(earlier) = state.earlier(did, id, now) {
                return Err(state.wait_for(id, did, earlier, now));
            }
            if let Some(message) = state.messages.get_mut(id) {
                message.read = Some(now);
                if message.on.as_ref().is_some_and(|on| on.did() == did) {
                    message.on = None;
                }
            }
            return Ok(if held { None } else { stored.map(Ok) });
        }
        let ended = lookup
            .and_then(|l| l.done.as_ref())
            .zip(times)
            .filter(|(done, (_, since))| done.is_news(*since, false))
            .map(|(done, _)| done.result.clone());
        state.wait(id, On::document(did, false), now);
        if ended.is_some() {
            state.only_later(id, now);
        }
        if let Some(Err(e)) = ended {
            return Ok(Some(Err(e)));
        }
        self.begin(&mut state, resolver, did, now, false);
        if let Some(lookup) = state.lookups.get_mut(did) {
            lookup.missed.get_or_insert(now);
        }
        Err(no_document_yet())
    }

    /// The message does not check out against the document of `did` held here.
    /// An error leaves it: no later document could be had, or not yet.
    pub(crate) async fn judge(
        &self,
        resolver: &DIDCacheClient,
        did: &str,
        asker: Asker<'_>,
    ) -> Result<Judgement, ATMError> {
        let age = age_of_a_fetch(resolver, did);
        match asker {
            Asker::Queued(id) => self.judge_now(resolver, did, id, age),
            Asker::Waiting(id) => {
                let now = std::time::Instant::now();
                match self.refreshes.decide(did, id, now, now) {
                    Decision::Settled => return Ok(Judgement::Stands),
                    Decision::Wait => return Err(super::unpack::sender_key_not_known()),
                    Decision::Fetch => {}
                }
                match resolver.refresh(did).await {
                    Ok(_) => Ok(Judgement::Again {
                        settles: self.refreshes.finished(did, id, age),
                    }),
                    Err(e) => Err(not_fetched_again(&e)),
                }
            }
        }
    }

    /// Have the document of `did` fetched, for the queued message `id`. `Ok`
    /// when it was, since the message first needed it, or could not be:
    /// [`later_document`](Self::later_document) says which.
    #[cfg(feature = "tsp")]
    pub(crate) fn fetched(
        &self,
        resolver: &DIDCacheClient,
        did: &str,
        id: &str,
    ) -> Result<(), ATMError> {
        match self.judge_now(resolver, did, id, Duration::ZERO) {
            Err(e @ ATMError::NotYet(_)) => Err(e),
            _ => Ok(()),
        }
    }

    /// [`judge`](Self::judge) for a queued message.
    fn judge_now(
        &self,
        resolver: &DIDCacheClient,
        did: &str,
        id: &str,
        age: Duration,
    ) -> Result<Judgement, ATMError> {
        let now = Instant::now();
        let mut state = self.lock();
        let (first, since) = state.remember(id, now);
        let lookup = state.lookups.get(did);
        if let Some(lookup) = lookup
            && let Some(done) = &lookup.done
            && lookup.found_since(first + age)
        {
            // It may have come since the document was read for the message.
            let ended = done.ended;
            let read = state.messages.get(id).and_then(|m| m.read);
            if read.is_some_and(|read| read < ended) {
                return Ok(Judgement::Again { settles: true });
            }
            return Ok(Judgement::Stands);
        }
        let failure = lookup
            .and_then(|l| l.done.as_ref())
            .filter(|done| done.started >= since)
            .and_then(|done| done.result.as_ref().err())
            .map(not_fetched_again);
        state.wait(id, On::document(did, true), now);
        state.only_later(id, now);
        if let Some(e) = failure {
            return Err(e);
        }
        self.begin(&mut state, resolver, did, now, true);
        Err(no_document_yet())
    }

    /// Fetch the document of `did` again now, for an application that waits.
    #[cfg(feature = "tsp")]
    pub(crate) async fn fetch(&self, resolver: &DIDCacheClient, did: &str, id: &str) -> Resolved {
        self.refreshes.started(did, std::time::Instant::now());
        let found = Found::new(resolver, resolver.refresh(did).await?);
        let age = age_of_a_fetch(resolver, did);
        self.refreshes.finished(did, id, age);
        Ok(found)
    }

    /// A document of `did` fetched since the queued message `id` first needed
    /// one.
    #[cfg(feature = "tsp")]
    pub(crate) async fn later_document(
        &self,
        resolver: &DIDCacheClient,
        did: &str,
        id: &str,
    ) -> Option<Found> {
        {
            let state = self.lock();
            let first = state.messages.get(id)?.first;
            let lookup = state.lookups.get(did)?;
            if !lookup.found_since(first) {
                return None;
            }
            if let Some((found, _)) = lookup.stored(Instant::now()) {
                return Some(found.clone());
            }
        }
        if !is_held(resolver, did) {
            return None;
        }
        let response = resolver.resolve(did).await.ok()?;
        Some(Found::new(resolver, response))
    }

    /// The document of `did` lists no key the message could be checked with,
    /// and is the latest there is. Whether that is final.
    #[cfg(feature = "tsp")]
    pub(crate) fn lacks_keys(
        &self,
        resolver: &DIDCacheClient,
        did: &str,
        asker: Asker<'_>,
    ) -> bool {
        if !needs_lookup(did) {
            return true;
        }
        let age = age_of_a_fetch(resolver, did);
        let id = match asker {
            Asker::Queued(id) => id,
            Asker::Waiting(id) => return self.refreshes.absent(did, id, age),
        };
        let now = Instant::now();
        let mut state = self.lock();
        state.remember(id, now);
        let done = state.lookups.get(did).and_then(|l| l.done.as_ref());
        let looked_up = done.filter(|d| d.result.is_ok()).map(|d| d.started);
        let Some(message) = state.messages.get_mut(id) else {
            return false;
        };
        let first = *message.lacking.get_or_insert(looked_up.unwrap_or(now));
        let enough = first + LACKING_FOR + age;
        if looked_up.is_some_and(|at| at >= enough) {
            return true;
        }
        state.wait(id, On::document(did, true), now);
        state.only_later(id, enough.max(now));
        if now >= enough {
            self.begin(&mut state, resolver, did, now, true);
        }
        false
    }

    /// Have `did` looked up, unless that is under way or it is too soon after
    /// the last time. `held`: its document is there.
    fn begin(
        &self,
        state: &mut State,
        resolver: &DIDCacheClient,
        did: &str,
        now: Instant,
        held: bool,
    ) {
        state.make_room(did, now);
        let lookup = state
            .lookups
            .entry(did.to_string())
            .or_insert_with(|| Lookup::new(did));
        if lookup.is_idle() && lookup.may_begin(now, held) {
            state.queue(did);
            self.shared.start_queued(state, resolver);
        }
    }

    /// Fetch the documents of `mediator`, which is ours, and of active senders
    /// again before they expire. To be called every few seconds.
    pub(crate) fn tend(&self, resolver: &DIDCacheClient, mediator: Option<&str>) {
        let now = Instant::now();
        let refetch = (resolver.cache_ttl() * 4 / 5).max(LEAST_REFETCH);
        let mut state = self.lock();
        state.own.retain(|_, at| now < *at + OWN_FOR);
        if let Some(did) = mediator.filter(|did| needs_lookup(did)) {
            state.own.insert(did.to_string(), now);
        }
        for done in state.lookups.values_mut().filter_map(|l| l.done.as_mut()) {
            if now >= done.ended + STORED_FOR {
                done.stored = None;
            }
        }
        let active = state
            .known
            .iter()
            .filter(|(_, at)| now < **at + ACTIVE_FOR)
            .map(|(did, _)| did);
        let wanted: Vec<String> = active
            .chain(state.own.keys())
            .filter(|did| {
                let lookup = state.lookups.get(*did);
                lookup.is_none_or(|lookup| {
                    // The last document found is about to expire.
                    let due = |done: &Done| done.result.is_err() || now >= done.started + refetch;
                    lookup.is_idle() && lookup.done.as_ref().is_none_or(due)
                })
            })
            .cloned()
            .collect();
        for did in wanted {
            self.begin(&mut state, resolver, &did, now, true);
        }
        // One of a mediator may have been queued before it was known as ours.
        self.shared.start_queued(&mut state, resolver);
    }

    /// A queued message was verified as `did`'s.
    pub(crate) fn verified(&self, did: &str) {
        if needs_lookup(did) {
            self.lock().know(did, Instant::now());
        }
    }

    /// The document of `did` is there again, after a message found none. Says
    /// so once.
    pub(crate) fn returned(&self, did: &str) -> bool {
        self.lock().lookups.get_mut(did).is_some_and(|lookup| {
            let since = lookup.missed;
            let there = |done: &Done| since.is_some_and(|at| done.is_news(at, false));
            let returned = lookup
                .done
                .as_ref()
                .is_some_and(|done| done.result.is_ok() && there(done));
            if returned {
                lookup.missed = None;
            }
            returned
        })
    }

    /// The message `id`, which is `did`'s, waits for its earlier message
    /// `earlier`, and is left.
    #[cfg(feature = "tsp")]
    pub(crate) fn wait_for_message(&self, id: &str, did: &str, earlier: String) -> ATMError {
        self.lock().wait_for(id, did, earlier, Instant::now())
    }

    /// Whether a message may have lost its place for want of room a while ago.
    #[cfg(feature = "tsp")]
    pub(crate) fn was_full(&self) -> bool {
        let full = |at: Instant| Instant::now() < at + FULL_FOR;
        self.lock().full_at.is_some_and(full)
    }

    /// The message `id` was read or dropped.
    pub(crate) fn settle(&self, id: &str) {
        let mut state = self.lock();
        let Some(message) = state.messages.get_mut(id) else {
            return;
        };
        message.on = None;
        message.settled = true;
        message.offered = Instant::now();
        let waits = |on: &On| matches!(on, On::Message { id: earlier, .. } if earlier == id);
        let mut others = state.messages.values();
        let awaited = others.any(|other| other.on.as_ref().is_some_and(waits));
        drop(state);
        if awaited {
            self.shared.changed.send_modify(|n| *n += 1);
        }
    }

    /// The place of the message `id` in the order they came.
    pub(crate) fn order(&self, id: &str) -> u64 {
        let state = self.lock();
        let next = state.next_order;
        state.messages.get(id).map_or(next, |m| m.order)
    }

    /// The message `id`, offered now, could not be read. Gives it its place, if
    /// it has none.
    pub(crate) fn offered(&self, id: &str) {
        self.lock().remember(id, Instant::now());
    }

    /// Changes when a message may have become [`due`](Self::due).
    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.shared.changed.subscribe()
    }

    /// Whether what the message `id` waits for is there, or could not be had.
    pub(crate) fn due(&self, id: &str) -> bool {
        self.lock().due(id, false)
    }

    /// Whether anything is under way that may let the message `id` be read.
    pub(crate) fn is_coming(&self, id: &str) -> bool {
        self.lock().is_coming(id)
    }

    /// Whether what the message `id` waits for is there.
    pub(crate) fn ready(&self, id: &str) -> bool {
        self.lock().due(id, true)
    }
}

/// The domain that occurs most often.
fn largest_domain<T: std::hash::Hash + Eq>(domains: impl Iterator<Item = T>) -> Option<T> {
    let mut counts: HashMap<T, usize> = HashMap::new();
    for domain in domains {
        *counts.entry(domain).or_default() += 1;
    }
    let largest = counts.into_iter().max_by_key(|(_, n)| *n);
    largest.map(|(domain, _)| domain)
}

impl State {
    /// The first message before `id` that needs the document of `did` and
    /// still waits: `id` is read after it.
    fn earlier(&self, did: &str, id: &str, now: Instant) -> Option<String> {
        let order = self.messages.get(id).map_or(self.next_order, |m| m.order);
        self.messages
            .iter()
            .filter(|(_, other)| other.order < order && other.holds_up(did, now))
            .min_by_key(|(_, other)| other.order)
            .map(|(id, _)| id.clone())
    }

    fn due(&self, id: &str, succeeded: bool) -> bool {
        let Some(message) = self.messages.get(id) else {
            return false;
        };
        match &message.on {
            None => false,
            Some(On::Message { did, id }) => {
                let now = Instant::now();
                let holds_up = |earlier: &Message| earlier.holds_up(did, now);
                !self.messages.get(id).is_some_and(holds_up)
            }
            Some(On::Document { did, held }) => {
                let done = self.lookups.get(did).and_then(|l| l.done.as_ref());
                done.is_some_and(|done| {
                    done.is_news(message.since, *held) && (done.result.is_ok() || !succeeded)
                })
            }
        }
    }

    fn is_coming(&self, id: &str) -> bool {
        let mut id = id;
        // Each waits for one with an earlier place, so this ends.
        loop {
            match self.messages.get(id).and_then(|m| m.on.as_ref()) {
                None => return false,
                Some(On::Message { id: earlier, .. }) => id = earlier,
                Some(On::Document { did, .. }) => {
                    return self.lookups.get(did).is_some_and(|l| !l.is_idle());
                }
            }
        }
    }

    /// Give the message `id` a place, if it has none. Returns when it first
    /// needed something, and since when a look-up says anything new to it.
    fn remember(&mut self, id: &str, now: Instant) -> (Instant, Instant) {
        if let Some(message) = self.messages.get_mut(id) {
            message.offered = now;
            return (message.first, message.since);
        }
        if self.messages.len() >= MAX_MESSAGES {
            self.messages.retain(|_, m| {
                let ttl = if m.settled { SETTLED_TTL } else { MESSAGE_TTL };
                now < m.offered + ttl
            });
        }
        if self.messages.len() >= MAX_MESSAGES {
            let domain = |m: &Message| {
                let did = m.on.as_ref().map(On::did);
                did.map_or(String::new(), |did| domain_of(&host_of(did)))
            };
            let largest = largest_domain(self.messages.values().map(domain));
            let last = self
                .messages
                .iter()
                .filter(|(_, m)| Some(domain(m)) == largest)
                .max_by_key(|(_, m)| m.order)
                .map(|(id, _)| id.clone());
            if let Some(last) = last {
                self.messages.remove(&last);
            }
            self.full_at = Some(now);
        }
        let message = Message {
            order: self.next_order,
            first: now,
            since: now,
            offered: now,
            on: None,
            read: None,
            #[cfg(feature = "tsp")]
            lacking: None,
            settled: false,
        };
        self.next_order += 1;
        self.messages.insert(id.to_string(), message);
        (now, now)
    }

    fn wait(&mut self, id: &str, on: On, now: Instant) {
        self.remember(id, now);
        if let Some(message) = self.messages.get_mut(id) {
            message.settled = false;
            if message.on.as_ref() != Some(&on) {
                message.on = Some(on);
                message.since = now;
            }
        }
    }

    fn wait_for(&mut self, id: &str, did: &str, earlier: String, now: Instant) -> ATMError {
        let did = did.to_string();
        self.wait(id, On::Message { did, id: earlier }, now);
        ATMError::NotYet("an earlier message from its sender is not read yet".into())
    }

    /// Only a look-up started from `now` on is worth offering `id` again for.
    fn only_later(&mut self, id: &str, now: Instant) {
        if let Some(message) = self.messages.get_mut(id) {
            message.since = now;
        }
    }

    /// Make room for a look-up of `did`.
    fn make_room(&mut self, did: &str, now: Instant) {
        while self.tasks.try_join_next().is_some() {}
        if self.lookups.len() < MAX_DIDS || self.lookups.contains_key(did) {
            return;
        }
        let waited_for = self.messages.values().filter_map(|m| m.on.as_ref());
        let needed: HashSet<&str> = waited_for.map(On::did).collect();
        self.lookups.retain(|did, lookup| {
            let recent = |done: &Done| now < done.ended + FETCH_AGAIN_AFTER;
            !lookup.is_idle()
                || needed.contains(did.as_str())
                || lookup.done.as_ref().is_some_and(recent)
        });
        if self.lookups.len() < MAX_DIDS {
            return;
        }
        let waiting = || self.lookups.iter().filter(|(_, l)| !l.running);
        let largest = largest_domain(waiting().map(|(_, l)| &l.domain));
        let last = waiting()
            .filter(|(_, l)| Some(&l.domain) == largest)
            .max_by_key(|(_, l)| l.queued)
            .map(|(did, _)| did.clone());
        if let Some(last) = last {
            self.lookups.remove(&last);
        }
    }

    /// Remember `did` as a verified sender.
    fn know(&mut self, did: &str, now: Instant) {
        if !self.known.contains_key(did) && self.known.len() >= MAX_KNOWN {
            let domain = |did: &String| domain_of(&host_of(did));
            let largest = largest_domain(self.known.keys().map(domain));
            let oldest = self
                .known
                .iter()
                .filter(|(did, _)| Some(domain(did)) == largest)
                .min_by_key(|(_, at)| **at)
                .map(|(did, _)| did.clone());
            if let Some(oldest) = oldest {
                self.known.remove(&oldest);
            }
        }
        self.known.insert(did.to_string(), now);
    }

    /// Queue the look-up of `did`.
    fn queue(&mut self, did: &str) {
        let Some(lookup) = self.lookups.get(did) else {
            return;
        };
        let ahead = self.goes_ahead(did, lookup);
        let [domain, host] = lookup.takes_turns(ahead);
        let queued = || {
            let queued = self.lookups.iter().filter(|(_, l)| l.queued.is_some());
            queued.filter(|(did, l)| self.goes_ahead(did, l) == ahead)
        };
        let first_of_domain = !queued().any(|(_, l)| l.domain == lookup.domain);
        let first_of_host = !queued().any(|(_, l)| l.host == lookup.host);
        for (of, first) in [(domain, first_of_domain), (host, first_of_host)] {
            let turn = self.turns.entry(of).or_default();
            if first {
                *turn = (*turn).max(self.begun);
            }
        }
        self.next_place += 1;
        let place = self.next_place;
        if let Some(lookup) = self.lookups.get_mut(did) {
            lookup.queued = Some(place);
        }
    }

    /// Whether the look-up of `did` goes ahead of those of others.
    fn goes_ahead(&self, did: &str, lookup: &Lookup) -> bool {
        self.known.contains_key(did) && lookup.was_quick()
    }

    /// The next DID to look up, if there is a place for one.
    fn next_queued(&mut self) -> Option<String> {
        let queued = || {
            self.lookups
                .iter()
                .filter_map(|(did, l)| Some((did, l, l.queued?)))
        };
        // Our mediators have places of their own.
        let own = queued().find(|(did, _, _)| self.own.contains_key(*did));
        if let Some((did, _, _)) = own {
            return Some(did.clone());
        }
        // To each domain: those begun in turn, and those begun ahead of others.
        let mut running: HashMap<&str, [usize; 2]> = HashMap::new();
        for (did, lookup) in &self.lookups {
            if lookup.running && !self.own.contains_key(did) {
                running.entry(&lookup.domain).or_default()[usize::from(lookup.ahead)] += 1;
            }
        }
        let all_ahead = running.values().map(|[_, ahead]| ahead).sum::<usize>();
        let all = running.values().flatten().sum::<usize>();
        if all >= MAX_RUNNING {
            return None;
        }
        let has_place = |l: &Lookup, goes_ahead: bool| {
            let [others, ahead] = running.get(l.domain.as_str()).copied().unwrap_or_default();
            if goes_ahead {
                all_ahead < MAX_AHEAD && ahead < MAX_AHEAD_PER_DOMAIN
            } else {
                others < MAX_PER_DOMAIN
            }
        };
        let turn = |of: &str| self.turns.get(of).copied().unwrap_or_default();
        let (first, ahead) = queued()
            .map(|(did, l, place)| (l, self.goes_ahead(did, l), place))
            .filter(|(l, ahead, _)| has_place(l, *ahead))
            .min_by_key(|(l, ahead, place)| (!ahead, turn(&l.takes_turns(*ahead)[0]), *place))
            .map(|(l, ahead, _)| (l, ahead))?;
        let alike = || queued().filter(|(did, l, _)| self.goes_ahead(did, l) == ahead);
        let of_domain = || alike().filter(|(_, l, _)| l.domain == first.domain);
        let (did, lookup, _) =
            of_domain().min_by_key(|(_, l, place)| (turn(&l.takes_turns(ahead)[1]), *place))?;
        let (did, [domain, host]) = (did.clone(), lookup.takes_turns(ahead));
        // The next turn comes after one of everybody alike who waits now.
        let domains: HashSet<&str> = alike().map(|(_, l, _)| l.domain.as_str()).collect();
        let hosts: HashSet<&str> = of_domain().map(|(_, l, _)| l.host.as_str()).collect();
        let steps = [(domain, domains.len()), (host, hosts.len())];
        self.begun += 1;
        for (of, step) in steps {
            let turn = self.turns.entry(of).or_default();
            *turn = (*turn).max(self.begun) + step as u64;
        }
        if let Some(lookup) = self.lookups.get_mut(&did) {
            lookup.ahead = ahead;
        }
        Some(did)
    }

    /// Forget the turns that have passed.
    fn forget_turns(&mut self) {
        if self.turns.len() < 2 * MAX_DIDS {
            return;
        }
        let queued = self.lookups.values().filter(|l| l.queued.is_some());
        let queued: HashSet<&str> = queued.flat_map(|l| [&*l.domain, &*l.host]).collect();
        let begun = self.begun;
        self.turns.retain(|of, turn| {
            *turn > begun || queued.contains(of.strip_prefix(AHEAD).unwrap_or(of))
        });
    }

    /// Keep `found` for the messages that wait for the document of `did`.
    fn store(&self, did: &str, found: Found) -> Option<(Found, usize)> {
        let waits = |m: &Message| m.on.as_ref().is_some_and(|on| on.did() == did);
        if !self.messages.values().any(waits) {
            return None;
        }
        let stored = |l: &Lookup| Some(l.done.as_ref()?.stored.as_ref()?.1);
        let bytes: usize = self.lookups.values().filter_map(stored).sum();
        let size = serde_json::to_vec(&found.doc).ok()?.len();
        (bytes + size <= MAX_STORED_BYTES).then_some((found, size))
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Start as many queued look-ups as there are places. The tasks end with
    /// `self`.
    fn start_queued(self: &Arc<Self>, state: &mut State, resolver: &DIDCacheClient) {
        // The last look-ups may end because the runtime does.
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        while let Some(did) = state.next_queued() {
            if let Some(lookup) = state.lookups.get_mut(&did) {
                lookup.queued = None;
                lookup.running = true;
            }
            let (shared, resolver) = (Arc::downgrade(self), resolver.clone());
            state.tasks.spawn(async move {
                // Ends the look-up whatever happens to it.
                let mut ending = Ending {
                    shared,
                    resolver,
                    did,
                    started: Instant::now(),
                    result: Err(DIDCacheError::NetworkTimeout),
                };
                // Kept in the cache in place of the document held, if any, which
                // stays when this fails.
                let look_up = ending.resolver.refresh(&ending.did);
                if let Ok(result) = tokio::time::timeout(LOOKUP_LIMIT, look_up).await {
                    ending.result = result.map(|found| Found::new(&ending.resolver, found));
                }
            });
        }
        state.forget_turns();
    }
}

/// Records the result of a look-up when dropped.
struct Ending {
    shared: Weak<Shared>,
    resolver: DIDCacheClient,
    did: String,
    started: Instant,
    result: Resolved,
}

impl Drop for Ending {
    fn drop(&mut self) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let mut state = shared.lock();
        let result = std::mem::replace(&mut self.result, Err(DIDCacheError::NetworkTimeout));
        let (result, stored) = match result {
            Ok(found) => (Ok(()), state.store(&self.did, found)),
            Err(e) => {
                state.known.remove(&self.did);
                (Err(e), None)
            }
        };
        if let Some(lookup) = state.lookups.get_mut(&self.did) {
            lookup.running = false;
            lookup.failures = if result.is_ok() {
                0
            } else {
                lookup.failures + 1
            };
            lookup.done = Some(Done {
                started: self.started,
                ended: Instant::now(),
                result,
                stored,
            });
        }
        shared.start_queued(&mut state, &self.resolver);
        drop(state);
        shared.changed.send_modify(|n| *n += 1);
    }
}

/// The host that is asked for the document of `did`, or the method where the
/// DID names none.
fn host_of(did: &str) -> String {
    let mut parts = did.split(['?', '#']).next().unwrap_or(did).split(':');
    let method = parts.nth(1).unwrap_or_default();
    let host = match method {
        "web" | "webs" => parts.next(),
        "webvh" => parts.nth(1),
        "scid" => did.split_once("src=").map(|(_, src)| src),
        _ => None,
    };
    let Some(host) = host else {
        return method.to_string();
    };
    let host = host.to_ascii_lowercase().replace("%3a", ":");
    let host = host.split_once("://").map_or(&*host, |(_, rest)| rest);
    let name = host.split([':', '/', '&']).next().unwrap_or(host);
    name.trim_end_matches('.').to_string()
}

/// The last two labels of `host`, or an IP address as it is.
fn domain_of(host: &str) -> String {
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return host.to_string();
    }
    let last: Vec<&str> = host.rsplitn(3, '.').take(2).collect();
    last.into_iter().rev().collect::<Vec<_>>().join(".")
}

#[cfg(test)]
pub(crate) mod tests;
