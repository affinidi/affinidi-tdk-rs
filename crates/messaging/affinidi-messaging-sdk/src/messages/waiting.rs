/*!
 * Received messages that wait for a DID document.
 *
 * Reading a message may need the document of its sender, or of whoever signed
 * what is inside. A receive loop that reads one message after another does not
 * wait for one: it reads within a [`Reading`], which only takes documents that
 * are held here, and names the one that is missing. The loop then puts the
 * message into its [`Waiting`], goes on with the next, and reads it again when
 * [`Waiting::next`] hands it back. Nothing is acknowledged meanwhile: the
 * mediator still holds the message.
 *
 * - **Look-ups:** [`RUNNING`] at once and [`PER_DOMAIN`] to one domain, with
 *   places of their own for senders verified before whose documents come
 *   quickly. Domains take turns. One that failed is repeated after a pause,
 *   while a message waits for it.
 * - **Order:** messages that need the same document are read in the order they
 *   came.
 * - **Limits:** [`ROOMS`] and [`HOLD_LIMIT`]. A message only claims whose it
 *   is, so each room has a limit, that for our mediator too. A message beyond
 *   them is left at the mediator, which offers it again on a later connection.
 */

use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use affinidi_did_common::{DID, Document, scid::strip_scid_src};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, errors::DIDCacheError};
use futures_util::{
    FutureExt,
    future::{BoxFuture, Shared as SharedFuture},
};
use tokio::{
    task::{AbortHandle, JoinSet},
    time::Instant,
};

/// How long one look-up may take.
const LOOKUP_LIMIT: Duration = Duration::from_secs(20);
/// A document that took longer than this did not come quickly.
const QUICK: Duration = Duration::from_secs(2);
/// Look-ups at once: for senders verified before, and for all others.
const RUNNING: [usize; 2] = [8, 16];
/// The same, to one domain.
const PER_DOMAIN: [usize; 2] = [2, 4];

/// Messages and bytes held.
#[derive(Clone, Copy, Default)]
struct Size {
    frames: usize,
    bytes: usize,
}

impl Size {
    const fn new(frames: usize, mib: usize) -> Self {
        Self {
            frames,
            bytes: mib * 1024 * 1024,
        }
    }

    fn has_room(self, limit: Self, bytes: usize) -> bool {
        self.frames < limit.frames && self.bytes + bytes <= limit.bytes
    }
}

/// How much is held, and how much of it waits for documents from one domain:
/// for all, and beside that for senders verified before and for our mediator.
const ROOMS: [[Size; 2]; 3] = [
    [Size::new(256, 32), Size::new(64, 8)],
    [Size::new(64, 8), Size::new(16, 2)],
    [Size::new(64, 8), Size::new(64, 8)],
];
const FOR_ALL: usize = 0;
const FOR_KNOWN: usize = 1;
const FOR_MEDIATOR: usize = 2;
/// How long a message is held.
const HOLD_LIMIT: Duration = Duration::from_secs(600);
/// The pause after a failed look-up, doubled each time up to the second.
const PAUSE: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(60)];
/// How often one message is held.
const MAX_ROUNDS: u32 = 8;
/// Senders remembered as verified before.
const MAX_KNOWN: usize = 1024;
/// Those of one domain.
const MAX_KNOWN_PER_DOMAIN: usize = 128;
/// For how long after a fetch failed for the first time the document held here
/// is kept in its place, so that one failure after another does not keep it for
/// ever.
const KEEP_FOR: Duration = Duration::from_secs(600);
/// DIDs of which that time is remembered, and for how long.
const MAX_FAILED: usize = 1024;
const FAILED_TTL: Duration = Duration::from_secs(3600);
/// For how long after a failed fetch no other message asks for one by itself.
#[cfg(feature = "tsp")]
const FAILED_LATELY: Duration = Duration::from_secs(60);

/// What a look-up brought.
pub(crate) type Found = Result<Document, DIDCacheError>;

/// Whether the document of `did`, which could not be had because of `err`, may
/// be had later. Whatever a host answers may change.
pub(crate) fn may_recover(did: &str, err: &DIDCacheError) -> bool {
    needs_lookup(did) && !matches!(err, DIDCacheError::UnsupportedMethod(_))
}

/// Whether the document of `did` has to be asked for.
fn needs_lookup(did: &str) -> bool {
    !["did:key:", "did:peer:", "did:example:"]
        .iter()
        .any(|method| did.starts_with(method))
        && did.parse::<DID>().is_ok()
}

fn cache_key(did: &str) -> [u64; 2] {
    // The resolver keeps a did:scid document under the DID without its source.
    DIDCacheClient::hash_did(&strip_scid_src(did))
}

/// The documents that are fetched again. One for each [`ATM`](crate::ATM), so
/// that all its receive loops share one fetch.
#[derive(Default)]
pub(crate) struct Refetches {
    running: Mutex<HashMap<String, Fetch>>,
    /// Those that failed.
    failed: Mutex<HashMap<[u64; 2], Failed>>,
}

struct Fetch {
    found: SharedFuture<BoxFuture<'static, Found>>,
    task: AbortHandle,
}

struct Failed {
    first: Instant,
    last: Instant,
}

impl Refetches {
    /// Fetch the document of `did` again, or share the fetch that is running.
    /// It goes on when the caller is dropped.
    pub(crate) async fn fetch(self: &Arc<Self>, resolver: &DIDCacheClient, did: &str) -> Found {
        let fetch = {
            let mut running = lock(&self.running);
            // One that ended without being removed went with its runtime.
            if running.get(did).is_some_and(|f| f.task.is_finished()) {
                running.remove(did);
            }
            let begin = || {
                let (this, resolver, did) = (self.clone(), resolver.clone(), did.to_string());
                let task = tokio::spawn(async move {
                    // One that panics must end too: others wait for it.
                    let found = AssertUnwindSafe(this.fetch_now(&resolver, &did))
                        .catch_unwind()
                        .await
                        .unwrap_or(Err(DIDCacheError::NetworkTimeout));
                    lock(&this.running).remove(&did);
                    found
                });
                Fetch {
                    task: task.abort_handle(),
                    found: task
                        .map(|found| found.unwrap_or(Err(DIDCacheError::NetworkTimeout)))
                        .boxed()
                        .shared(),
                }
            };
            running
                .entry(did.to_string())
                .or_insert_with(begin)
                .found
                .clone()
        };
        fetch.await
    }

    /// The document held here stays when the host could not be reached, for
    /// [`KEEP_FOR`].
    ///
    /// Never answers with a document from the cache: another one who fetches it
    /// may have put the old one back there.
    async fn fetch_now(&self, resolver: &DIDCacheClient, did: &str) -> Found {
        let mut held = None;
        let mut failure = DIDCacheError::NetworkTimeout;
        for _ in 0..3 {
            held = resolver.remove(did).await.or(held);
            match look_up(resolver, did).await {
                Ok((document, true)) => {
                    self.succeeded(did);
                    return Ok(document);
                }
                Ok((_, false)) => {}
                Err(e) => {
                    failure = e;
                    break;
                }
            }
        }
        let key = cache_key(did);
        let unreachable = matches!(
            failure,
            DIDCacheError::NetworkFetch(_)
                | DIDCacheError::TransportError(_)
                | DIDCacheError::NetworkTimeout
        );
        let may_keep = self.failed(key);
        if let Some(held) = held
            && unreachable
            && may_keep
        {
            // Not in the place of one that came meanwhile.
            resolver.get_cache().entry(key).or_insert(held).await;
        }
        Err(failure)
    }

    fn succeeded(&self, did: &str) {
        lock(&self.failed).remove(&cache_key(did));
    }

    #[cfg(feature = "tsp")]
    fn failed_lately(&self, did: &str) -> bool {
        lock(&self.failed)
            .get(&cache_key(did))
            .is_some_and(|failed| failed.last.elapsed() < FAILED_LATELY)
    }

    /// A fetch failed. Whether the document held here may stay.
    fn failed(&self, key: [u64; 2]) -> bool {
        let now = Instant::now();
        let mut failed = lock(&self.failed);
        if failed.len() >= MAX_FAILED {
            failed.retain(|_, failed| failed.first.elapsed() < FAILED_TTL);
        }
        if failed.len() >= MAX_FAILED && !failed.contains_key(&key) {
            return false;
        }
        let failed = failed.entry(key).or_insert(Failed {
            first: now,
            last: now,
        });
        if failed.first.elapsed() >= FAILED_TTL {
            failed.first = now;
        }
        failed.last = now;
        failed.first.elapsed() < KEEP_FOR
    }
}

/// The document of `did`, and whether it was fetched now. One from the cache
/// says nothing about whether it is still the latest.
async fn look_up(resolver: &DIDCacheClient, did: &str) -> Result<(Document, bool), DIDCacheError> {
    match tokio::time::timeout(LOOKUP_LIMIT, resolver.resolve(did)).await {
        Ok(result) => result.map(|response| (response.doc, !response.cache_hit)),
        Err(_) => Err(DIDCacheError::NetworkTimeout),
    }
}

/// A document that a message needs and that is not held here.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Missing {
    pub(crate) did: String,
    /// One is held, but a later one is needed.
    pub(crate) later: bool,
}

/// What reading may use besides the resolver's cache.
#[derive(Default)]
struct Shared {
    /// DIDs that messages wait for. A later message that needs one waits too.
    awaited: HashSet<String>,
    /// Documents that are being fetched again.
    earlier: HashMap<String, Document>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What was looked up for a message.
pub(crate) struct Given {
    did: String,
    found: Found,
    /// It was fetched since the message came, and did not come from the cache.
    #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
    fetched: bool,
}

/// One attempt at reading a message without waiting for a document.
#[derive(Clone)]
pub(crate) struct Reading {
    shared: Arc<Mutex<Shared>>,
    given: Option<Arc<Given>>,
    missing: Arc<Mutex<Option<Missing>>>,
}

tokio::task_local! {
    static READING: Reading;
}

impl Reading {
    /// Run `read` within this attempt.
    pub(crate) async fn run<F: Future>(&self, read: F) -> F::Output {
        READING.scope(self.clone(), read).await
    }

    /// The document that was missing. Whatever reading made of the message is
    /// then not to be used.
    pub(crate) fn missing(&self) -> Option<Missing> {
        lock(&self.missing).clone()
    }

    fn miss(&self, did: &str, later: bool) -> DIDCacheError {
        lock(&self.missing).get_or_insert_with(|| Missing {
            did: did.to_string(),
            later,
        });
        DIDCacheError::TransportError(format!("the document of {did} is being looked up"))
    }

    fn given(&self, did: &str) -> Option<&Given> {
        self.given.as_deref().filter(|given| given.did == did)
    }

    /// What was looked up as a later document of `did` than the one held here.
    /// One that came from the cache says nothing about that.
    #[cfg(feature = "tsp")]
    fn given_later(&self, did: &str) -> Option<&Given> {
        self.given(did)
            .filter(|given| given.fetched || given.found.is_err())
    }

    async fn document(&self, resolver: &DIDCacheClient, did: &str) -> Found {
        if !needs_lookup(did) {
            return resolver.resolve(did).await.map(|response| response.doc);
        }
        if let Some(given) = self.given(did) {
            return given.found.clone();
        }
        let earlier = {
            let shared = lock(&self.shared);
            if shared.awaited.contains(did) {
                return Err(self.miss(did, false));
            }
            shared.earlier.get(did).cloned()
        };
        // Read from the cache alone, so that it cannot turn into a look-up.
        match resolver.get_cache().get(&cache_key(did)).await {
            Some(held) => Ok(held),
            None => earlier.ok_or_else(|| self.miss(did, false)),
        }
    }
}

/// Whether the attempt that is running has a document missing.
#[cfg(feature = "tsp")]
pub(crate) fn is_missing() -> bool {
    READING
        .try_with(|reading| lock(&reading.missing).is_some())
        .unwrap_or(false)
}

/// Whether reading runs within a [`Reading`].
#[cfg(feature = "tsp")]
pub(crate) fn is_reading() -> bool {
    READING.try_with(|_| ()).is_ok()
}

/// Let the message being read wait for a later document of `did`: another one
/// has asked for it, perhaps in another receive loop, which shares the fetch.
/// Not after a fetch that failed lately.
#[cfg(feature = "tsp")]
pub(crate) fn wait_for_later(refetches: &Refetches, did: &str) {
    let _ = READING.try_with(|reading| {
        if needs_lookup(did) && reading.given_later(did).is_none() && !refetches.failed_lately(did)
        {
            reading.miss(did, true);
        }
    });
}

/// Whether the document of `did` was fetched for the message being read.
#[cfg(feature = "tsp")]
pub(crate) fn just_fetched(did: &str) -> bool {
    let fetched = |given: &Given| given.fetched && given.found.is_ok();
    READING
        .try_with(|reading| reading.given(did).is_some_and(fetched))
        .unwrap_or(false)
}

/// The document of `did`, for reading a message. Within a [`Reading`], only
/// one that is held here.
pub(crate) async fn document(resolver: &DIDCacheClient, did: &str) -> Found {
    match READING.try_with(Clone::clone) {
        Ok(reading) => reading.document(resolver, did).await,
        Err(_) => resolver.resolve(did).await.map(|response| response.doc),
    }
}

/// A document of `did` later than the one held here.
#[cfg(feature = "tsp")]
pub(crate) async fn later_document(
    resolver: &DIDCacheClient,
    refetches: &Arc<Refetches>,
    did: &str,
) -> Found {
    match READING.try_with(Clone::clone) {
        Ok(reading) if needs_lookup(did) => match reading.given_later(did) {
            Some(given) => given.found.clone(),
            None => Err(reading.miss(did, true)),
        },
        _ => refetches.fetch(resolver, did).await,
    }
}

/// A message as it came, still held by the mediator.
#[derive(Debug)]
pub(crate) struct Frame {
    /// The mediator's id for it.
    pub(crate) id: String,
    pub(crate) text: String,
    /// The sender whose later messages must not be read before this one.
    #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
    pub(crate) sender: Option<String>,
    since: Instant,
    rounds: u32,
    /// The one of [`ROOMS`] it takes.
    room: usize,
}

impl Frame {
    pub(crate) fn new(text: String) -> Self {
        Self {
            id: sha256::digest(&text),
            text,
            sender: None,
            since: Instant::now(),
            rounds: 0,
            room: FOR_ALL,
        }
    }
}

/// Messages to read again, in this order, before any other.
pub(crate) struct Ready {
    pub(crate) frames: VecDeque<Frame>,
    pub(crate) given: Arc<Given>,
}

struct Entry {
    domain: String,
    frames: VecDeque<Frame>,
    /// The kind of place its look-up has, while one runs.
    running: Option<usize>,
    due: Instant,
    tries: u32,
    came: u64,
}

struct Done {
    missing: Missing,
    found: Result<(Document, bool), DIDCacheError>,
    took: Duration,
}

struct Known {
    domain: String,
    at: Instant,
    slow: bool,
}

/// The messages of one receive loop that wait for a document.
pub(crate) struct Waiting {
    resolver: DIDCacheClient,
    refetches: Arc<Refetches>,
    shared: Arc<Mutex<Shared>>,
    entries: HashMap<Missing, Entry>,
    ids: HashSet<String>,
    came: u64,
    running: JoinSet<Done>,
    known: HashMap<String, Known>,
    /// Our mediator. What it answers on this connection it does not store, so
    /// its messages have room of their own, and its document always a place.
    mediator: Option<String>,
}

impl Waiting {
    pub(crate) fn new(
        resolver: DIDCacheClient,
        refetches: Arc<Refetches>,
        mediator: Option<String>,
    ) -> Self {
        Self {
            mediator,
            resolver,
            refetches,
            shared: Arc::default(),
            entries: HashMap::new(),
            ids: HashSet::new(),
            came: 0,
            running: JoinSet::new(),
            known: HashMap::new(),
        }
    }

    /// An attempt at reading a message, with what was looked up for it.
    pub(crate) fn reading(&self, given: Option<Arc<Given>>) -> Reading {
        Reading {
            shared: self.shared.clone(),
            given,
            missing: Arc::default(),
        }
    }

    /// A message of `did` checked out.
    pub(crate) fn verified(&mut self, did: &str) {
        if !needs_lookup(did) {
            return;
        }
        let at = Instant::now();
        if let Some(known) = self.known.get_mut(did) {
            known.at = at;
            return;
        }
        // One domain does not push out the senders of others.
        let domain = domain_of(&host_of(did));
        let of_domain = |known: &&Known| known.domain == domain;
        let domain_is_full = self.known.values().filter(of_domain).count() >= MAX_KNOWN_PER_DOMAIN;
        if domain_is_full || self.known.len() >= MAX_KNOWN {
            let oldest = self
                .known
                .iter()
                .filter(|(_, known)| !domain_is_full || known.domain == domain)
                .min_by_key(|(_, known)| known.at)
                .map(|(did, _)| did.clone());
            if let Some(oldest) = oldest {
                self.known.remove(&oldest);
            }
        }
        let slow = false;
        self.known
            .insert(did.to_string(), Known { domain, at, slow });
    }

    /// The document that an earlier message of `sender` waits for.
    #[cfg(feature = "tsp")]
    pub(crate) fn awaited_by(&self, sender: &str) -> Option<Missing> {
        let (missing, _) = self.entries.iter().find(|(_, entry)| {
            entry
                .frames
                .iter()
                .any(|f| f.sender.as_deref() == Some(sender))
        })?;
        Some(missing.clone())
    }

    fn is_mediator(&self, did: &str) -> bool {
        self.mediator.as_deref() == Some(did)
    }

    fn is_known(&self, did: &str) -> bool {
        self.known.get(did).is_some_and(|known| !known.slow)
    }

    /// Hold `frame` until `missing` was looked up. `false`: it was not taken,
    /// and stays at the mediator.
    pub(crate) fn hold(&mut self, missing: Missing, mut frame: Frame) -> bool {
        if self.ids.contains(&frame.id) {
            // Offered again while it is held.
            return true;
        }
        frame.rounds += 1;
        let domain = domain_of(&host_of(&missing.did));
        let own = if self.is_mediator(&missing.did) {
            Some(FOR_MEDIATOR)
        } else {
            self.is_known(&missing.did).then_some(FOR_KNOWN)
        };
        let room = [Some(FOR_ALL), own]
            .into_iter()
            .flatten()
            .find(|room| self.has_room(*room, &domain, frame.text.len()));
        let Some(room) = room else {
            return false;
        };
        if frame.rounds > MAX_ROUNDS || frame.since.elapsed() > HOLD_LIMIT {
            return false;
        }
        frame.room = room;
        self.ids.insert(frame.id.clone());
        if !missing.later {
            lock(&self.shared).awaited.insert(missing.did.clone());
        }
        self.came += 1;
        let came = self.came;
        self.entries
            .entry(missing)
            .or_insert_with(|| Entry {
                domain,
                frames: VecDeque::new(),
                running: None,
                due: Instant::now(),
                tries: 0,
                came,
            })
            .frames
            .push_back(frame);
        self.start();
        true
    }

    fn has_room(&self, room: usize, domain: &str, bytes: usize) -> bool {
        let mut held = [Size::default(); 2];
        for entry in self.entries.values() {
            for frame in entry.frames.iter().filter(|frame| frame.room == room) {
                let of_domain = entry.domain == domain;
                for size in &mut held[..1 + usize::from(of_domain)] {
                    size.frames += 1;
                    size.bytes += frame.text.len();
                }
            }
        }
        let limits = ROOMS[room];
        held.into_iter()
            .zip(limits)
            .all(|(held, limit)| held.has_room(limit, bytes))
    }

    /// The next messages to read again. Can be dropped at any point.
    pub(crate) async fn next(&mut self) -> Ready {
        loop {
            self.start();
            let now = Instant::now();
            let due = self
                .entries
                .values()
                .filter(|entry| entry.running.is_none() && entry.due > now)
                .map(|entry| entry.due)
                .min();
            tokio::select! {
                Some(done) = self.running.join_next() => {
                    if let Ok(done) = done
                        && let Some(ready) = self.done(done)
                    {
                        return ready;
                    }
                }
                _ = tokio::time::sleep_until(due.unwrap_or(now)), if due.is_some() => {}
                else => std::future::pending().await,
            }
        }
    }

    fn done(&mut self, done: Done) -> Option<Ready> {
        let Done {
            missing,
            found,
            took,
        } = done;
        if let Some(known) = self.known.get_mut(&missing.did) {
            known.slow = found.is_err() || took > QUICK;
        }
        let again = !missing.later && found.as_ref().is_err_and(|e| may_recover(&missing.did, e));
        let entry = self.entries.get_mut(&missing)?;
        let mut frames = VecDeque::new();
        if again {
            entry.running = None;
            let pause = PAUSE[0] * 2u32.pow(entry.tries.min(4));
            entry.due = Instant::now() + pause.min(PAUSE[1]);
            entry.tries += 1;
            // Those that waited long enough are read once more, with the failure.
            while entry
                .frames
                .front()
                .is_some_and(|frame| frame.since.elapsed() > HOLD_LIMIT)
            {
                frames.extend(entry.frames.pop_front());
            }
        } else {
            std::mem::swap(&mut frames, &mut entry.frames);
        }
        if entry.frames.is_empty() {
            self.entries.remove(&missing);
            if !missing.later {
                lock(&self.shared).awaited.remove(&missing.did);
            }
        }
        for frame in &frames {
            self.ids.remove(&frame.id);
        }
        let fetched = matches!(found, Ok((_, true)));
        (!frames.is_empty()).then(|| Ready {
            frames,
            given: Arc::new(Given {
                did: missing.did,
                found: found.map(|(document, _)| document),
                fetched,
            }),
        })
    }

    /// Begin the look-ups that have a place.
    fn start(&mut self) {
        let now = Instant::now();
        for kind in 0..RUNNING.len() {
            while let Some(missing) = self.choose(kind, now) {
                if let Some(entry) = self.entries.get_mut(&missing) {
                    entry.running = Some(kind);
                }
                let (resolver, shared) = (self.resolver.clone(), self.shared.clone());
                let refetches = self.refetches.clone();
                self.running.spawn(async move {
                    let began = Instant::now();
                    let did = &missing.did;
                    let look_up = async {
                        if !missing.later {
                            let found = look_up(&resolver, did).await;
                            if matches!(found, Ok((_, true))) {
                                refetches.succeeded(did);
                            }
                            return found;
                        }
                        if let Some(held) = resolver.get_cache().get(&cache_key(did)).await {
                            lock(&shared).earlier.insert(did.clone(), held);
                        }
                        let found = refetches.fetch(&resolver, did).await;
                        found.map(|document| (document, true))
                    };
                    // One that panics must end too: messages wait for it.
                    let found = AssertUnwindSafe(look_up)
                        .catch_unwind()
                        .await
                        .unwrap_or(Err(DIDCacheError::NetworkTimeout));
                    if missing.later {
                        lock(&shared).earlier.remove(did);
                    }
                    Done {
                        missing,
                        found,
                        took: began.elapsed(),
                    }
                });
            }
        }
    }

    /// The look-up to begin next in a place of `kind`.
    fn choose(&self, kind: usize, now: Instant) -> Option<Missing> {
        let mediator = self.entries.iter().find(|(missing, entry)| {
            self.is_mediator(&missing.did) && entry.running.is_none() && entry.due <= now
        });
        if let Some((missing, _)) = mediator {
            return Some(missing.clone());
        }
        let running = || self.entries.iter().filter(|(_, e)| e.running.is_some());
        if running().filter(|(_, e)| e.running == Some(kind)).count() >= RUNNING[kind] {
            return None;
        }
        self.entries
            .iter()
            .filter(|(missing, entry)| {
                entry.running.is_none()
                    && entry.due <= now
                    && self.is_known(&missing.did) == (kind == 0)
                    // The resolver would join look-ups of one did:scid through
                    // different sources: each has its own turn.
                    && !running().any(|(m, _)| strip_scid_src(&m.did) == strip_scid_src(&missing.did))
            })
            .map(|(missing, entry)| {
                let beside = running()
                    .filter(|(_, e)| e.running == Some(kind) && e.domain == entry.domain)
                    .count();
                (beside, entry.tries, entry.came, missing)
            })
            .filter(|(beside, ..)| *beside < PER_DOMAIN[kind])
            .min_by_key(|(beside, tries, came, _)| (*beside, *tries, *came))
            .map(|(.., missing)| missing.clone())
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
