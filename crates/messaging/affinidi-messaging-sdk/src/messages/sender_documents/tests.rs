use std::{future::Future, pin::Pin};

use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
use affinidi_did_common::{PeerCreateKey, PeerKeyPurpose};
use affinidi_did_resolver_cache_sdk::{
    AsyncResolver, MethodName, Resolution, ResolverError, config::DIDCacheConfigBuilder,
};
use affinidi_messaging_didcomm::jwe::encrypt::authcrypt;
use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};
use rand::{RngExt, SeedableRng, rngs::StdRng, seq::IndexedRandom};
use serde_json::{Value, json};
use tokio::time::{advance, sleep};

use super::*;
use crate::{ATM, config::ATMConfig, profiles::ATMProfile};

/// What a host answers for a DID, and how long that takes.
#[derive(Clone)]
pub(crate) enum Answer {
    Document(Value),
    Failure,
    Deactivated,
    /// Nothing, ever.
    None,
}

/// Stands in for all hosts of did:web and did:scid documents. One it does not know gives no answer.
#[derive(Clone, Default)]
pub(crate) struct Hosts {
    answers: Arc<Mutex<HashMap<String, (Duration, Answer)>>>,
    /// Which DIDs were asked for, and when.
    asked: Arc<Mutex<Vec<(String, Instant)>>>,
}

impl Hosts {
    pub(crate) fn answer(&self, did: &str, after: Duration, answer: Answer) {
        let mut answers = self.answers.lock().unwrap();
        answers.insert(did.to_string(), (after, answer));
    }

    /// `sender`'s document is there to ask for.
    pub(crate) fn publish(&self, sender: &Sender, after: Duration) {
        self.answer(&sender.did, after, Answer::Document(sender.document()));
    }

    /// `did` has a document, without keys.
    fn publish_empty(&self, did: &str, after: Duration) {
        self.answer(did, after, Answer::Document(json!({ "id": did })));
    }

    pub(crate) fn asked_for(&self, did: &str) -> Vec<Instant> {
        let asked = self.asked.lock().unwrap();
        let of_did = asked.iter().filter(|(asked, _)| asked == did);
        of_did.map(|(_, at)| *at).collect()
    }

    fn all_asked(&self) -> Vec<String> {
        let asked = self.asked.lock().unwrap();
        asked.iter().map(|(did, _)| did.clone()).collect()
    }

    /// A client that asks these.
    pub(crate) async fn client(&self) -> DIDCacheClient {
        let config = DIDCacheConfigBuilder::default().build();
        let mut client = DIDCacheClient::new(config).await.unwrap();
        client.set_resolver(MethodName::Web, Box::new(self.clone()));
        client.set_resolver(MethodName::Scid, Box::new(self.clone()));
        client
    }
}

impl AsyncResolver for Hosts {
    fn name(&self) -> &str {
        "Hosts"
    }

    fn resolve<'a>(
        &'a self,
        did: &'a DID,
    ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
        Box::pin(async move {
            let did = did.to_string();
            let now = Instant::now();
            self.asked.lock().unwrap().push((did.clone(), now));
            let answer = self.answers.lock().unwrap().get(&did).cloned();
            let (after, answer) = answer.unwrap_or((Duration::ZERO, Answer::None));
            sleep(after).await;
            Some(match answer {
                Answer::Document(doc) => Ok(serde_json::from_value(doc).unwrap()),
                Answer::Failure => Err(ResolverError::ResolutionFailed("an error page".into())),
                Answer::Deactivated => Err(ResolverError::Deactivated("deactivated".into())),
                Answer::None => std::future::pending().await,
            })
        })
    }
}

/// A sender with a did:web and the keys its document lists.
pub(crate) struct Sender {
    pub(crate) did: String,
    pub(crate) ed: Secret,
    pub(crate) x: Secret,
}

impl Sender {
    pub(crate) fn new(did: &str) -> Self {
        Self {
            did: did.to_string(),
            ed: Secret::generate_ed25519(None, None),
            x: Secret::generate_x25519(None, None).unwrap(),
        }
    }

    pub(crate) fn document(&self) -> Value {
        let did = &self.did;
        let method = |name: &str, key: &Secret| {
            json!({
                "id": format!("{did}#{name}"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": key.get_public_keymultibase().unwrap(),
            })
        };
        json!({
            "id": did,
            "@context": ["https://www.w3.org/ns/did/v1"],
            "verificationMethod": [method("ed", &self.ed), method("x", &self.x)],
            "authentication": [format!("{did}#ed")],
            "keyAgreement": [format!("{did}#x")],
        })
    }

    /// A DIDComm message `id` to `to`, encrypted by this sender.
    pub(crate) fn didcomm(&self, to: &Receiver, id: &str) -> String {
        let message = json!({
            "id": id, "type": "example/v1", "from": self.did, "to": [to.did], "body": {}
        });
        let private = self.x.get_private_bytes();
        let private = PrivateKeyAgreement::from_raw_bytes(Curve::X25519, private).unwrap();
        authcrypt(
            message.to_string().as_bytes(),
            &format!("{}#x", self.did),
            &private,
            &[(to.x.id.as_str(), &to.public())],
        )
        .unwrap()
    }

    /// A TSP message to `to`, as the mediator stores it.
    #[cfg(feature = "tsp")]
    pub(crate) fn tsp(
        &self,
        to: &Receiver,
        kind: affinidi_tsp::MessageType,
        payload: &[u8],
    ) -> String {
        let private = self.ed.get_private_bytes().try_into().unwrap();
        let public = to.x.get_public_bytes().try_into().unwrap();
        let direct = affinidi_tsp::message::direct::pack;
        let packed = direct(payload, kind, &self.did, &to.did, &private, &public);
        to.atm.tsp().encode(&packed.unwrap().bytes)
    }
}

/// An application with a did:peer, in whose queue messages wait.
pub(crate) struct Receiver {
    pub(crate) atm: ATM,
    pub(crate) profile: Arc<ATMProfile>,
    pub(crate) did: String,
    pub(crate) x: Secret,
}

/// The mediator of a [`Receiver`].
pub(crate) const MEDIATOR: &str = "did:web:mediator.example";

pub(crate) async fn receiver(hosts: &Hosts) -> Receiver {
    let mut ed = Secret::generate_ed25519(None, None);
    let mut x = Secret::generate_x25519(None, None).unwrap();
    let key = |purpose, key: &Secret| {
        PeerCreateKey::from_multibase(purpose, key.get_public_keymultibase().unwrap())
    };
    let keys = [
        key(PeerKeyPurpose::Verification, &ed),
        key(PeerKeyPurpose::Encryption, &x),
    ];
    let did = DID::generate_peer(&keys, None).unwrap().0.to_string();
    ed.id = format!("{did}#key-1");
    x.id = format!("{did}#key-2");
    let config = TDKConfig::builder()
        .with_load_environment(false)
        .with_did_resolver(hosts.client().await)
        .build()
        .unwrap();
    let tdk = Arc::new(TDKSharedState::new(config).await.unwrap());
    tdk.secrets_resolver().insert(ed).await;
    tdk.secrets_resolver().insert(x.clone()).await;
    let atm = ATM::new(ATMConfig::builder().build().unwrap(), tdk)
        .await
        .unwrap();
    // Read once, to learn where it is.
    hosts.answer(
        MEDIATOR,
        Duration::ZERO,
        Answer::Document(json!({
            "id": MEDIATOR,
            "service": [{
                "id": format!("{MEDIATOR}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": [
                    { "uri": "https://mediator.example", "accept": ["didcomm/v2"] },
                    { "uri": "wss://mediator.example/ws", "accept": ["didcomm/v2"] },
                ],
            }],
        })),
    );
    let profile = ATMProfile::new(&atm, None, did.clone(), Some(MEDIATOR.to_string()))
        .await
        .unwrap();
    Receiver {
        profile: Arc::new(profile),
        atm,
        did,
        x,
    }
}

impl Receiver {
    pub(crate) fn public(&self) -> PublicKeyAgreement {
        PublicKeyAgreement::from_raw_bytes(Curve::X25519, self.x.get_public_bytes()).unwrap()
    }

    /// Fill all places with look-ups that take their full time.
    #[cfg(feature = "tsp")]
    pub(crate) async fn use_all_places(&self) {
        let documents = &self.atm.inner.kept.documents;
        let resolver = self.atm.inner.tdk_common.did_resolver();
        for n in 0..MAX_RUNNING {
            let did = format!("did:web:h{n}.busy{}.example", n / MAX_PER_DOMAIN);
            let asker = Asker::Queued(&did);
            assert!(documents.document(resolver, &did, asker).await.is_err());
        }
    }
}

const SECOND: Duration = Duration::from_secs(1);

struct World {
    hosts: Hosts,
    resolver: DIDCacheClient,
    documents: SenderDocuments,
}

async fn world() -> World {
    let hosts = Hosts::default();
    World {
        resolver: hosts.client().await,
        hosts,
        documents: SenderDocuments::default(),
    }
}

#[derive(Debug, PartialEq)]
enum Read {
    There,
    /// Left, which is no attempt to read it.
    Left,
    /// A look-up failed for it.
    Failed,
}

impl World {
    /// Offer the queued message `id`, which needs the document of `did`.
    async fn offer(&self, id: &str, did: &str) -> Read {
        let asker = Asker::Queued(id);
        match self.documents.document(&self.resolver, did, asker).await {
            Ok(Ok(_)) => Read::There,
            Ok(Err(_)) => Read::Failed,
            Err(ATMError::NotYet(_)) => Read::Left,
            Err(e) => panic!("{e}"),
        }
    }

    async fn judge(&self, id: &str, did: &str) -> Result<Judgement, ATMError> {
        let asker = Asker::Queued(id);
        self.documents.judge(&self.resolver, did, asker).await
    }

    fn running(&self) -> usize {
        let state = self.documents.lock();
        state.lookups.values().filter(|l| l.running).count()
    }

    fn holds(&self, did: &str) -> bool {
        is_held(&self.resolver, did)
    }

    /// `did`'s document, held but not looked up here.
    async fn hold(&self, did: &str) {
        let doc = serde_json::from_value(json!({ "id": did })).unwrap();
        self.resolver.clone().add_did_document(did, doc).await;
    }

    /// Fill all places with look-ups that take their full time.
    async fn fill(&self) {
        for n in 0..MAX_RUNNING {
            let did = format!("did:web:h{n}.busy{}.example", n / MAX_PER_DOMAIN);
            assert_eq!(self.offer(&did, &did).await, Read::Left);
        }
        assert_eq!(self.running(), MAX_RUNNING);
        sleep(Duration::from_millis(1)).await;
    }
}

#[test]
fn a_domain_is_the_last_two_labels_of_the_host() {
    for (did, domain) in [
        ("did:web:example.com", "example.com"),
        ("did:web:a.b.Example.com:user:1", "example.com"),
        ("did:web:example.com%3A8443:x", "example.com"),
        ("did:web:example.com%3a8443", "example.com"),
        ("did:web:example.com.", "example.com"),
        ("did:webs:www.example.com:EABC", "example.com"),
        ("did:webvh:Qm123:www.example.com%3A443:x", "example.com"),
        (
            "did:scid:vh:1:Qm123?src=https://a.example.com:1/x",
            "example.com",
        ),
        ("did:web:localhost%3A8080", "localhost"),
        ("did:web:192.0.2.7%3A8080", "192.0.2.7"),
        ("did:ethr:0x1234", "ethr"),
    ] {
        assert_eq!(domain_of(&host_of(did)), domain, "{did}");
    }
}

#[tokio::test(start_paused = true)]
async fn look_ups_are_limited_and_a_new_sender_gets_its_turn() {
    let w = world().await;
    for n in 0..100 {
        let did = format!("did:web:h{n}.one.example");
        // The same domain for all of them.
        assert_eq!(w.offer(&did, &did).await, Read::Left);
    }
    assert_eq!(w.running(), MAX_PER_DOMAIN, "one domain");
    let good = "did:web:good.org";
    w.hosts.publish_empty(good, SECOND);
    w.offer("good", good).await;
    sleep(2 * SECOND).await;
    assert_eq!(w.offer("good", good).await, Read::There, "another domain");

    w.fill().await;
    let late = "did:web:late.net";
    w.hosts.publish_empty(late, SECOND);
    let began = Instant::now();
    w.offer("late", late).await;
    let mut changed = w.documents.subscribe();
    while !w.documents.due("late") {
        changed.changed().await.unwrap();
        assert!(w.running() <= MAX_RUNNING);
    }
    assert!(
        began.elapsed() <= LOOKUP_LIMIT + SECOND,
        "{:?}",
        began.elapsed()
    );
    assert_eq!(w.offer("late", late).await, Read::There);
}

/// However many look-ups one domain or one host has waiting, the next place
/// goes to another.
#[tokio::test(start_paused = true)]
async fn domains_take_turns_and_so_do_the_hosts_of_one() {
    let w = world().await;
    w.fill().await;
    let queue = |prefix: &str, host: &str, count: usize| {
        let did = |n| format!("did:web:{host}:{prefix}{n}");
        (0..count).map(did).collect::<Vec<_>>()
    };
    let many = queue("m", "many.example", 60);
    let mut few = queue("f", "few.org", 3);
    few.extend(queue("g", "other.many.example", 3));
    for did in many.iter().chain(&few) {
        w.hosts.publish_empty(did, SECOND);
        w.offer(did, did).await;
    }
    let before = w.hosts.all_asked().len();
    sleep(LOOKUP_LIMIT + 5 * SECOND).await;
    let asked = &w.hosts.all_asked()[before..];
    let place = |did: &String| asked.iter().position(|asked| asked == did).unwrap();
    for did in &few {
        assert!(place(did) < 14, "{did} at {}", place(did));
    }
}

/// Also when the others are enough to use all places.
#[tokio::test(start_paused = true)]
async fn a_domain_that_comes_last_does_not_wait_for_all_look_ups_of_others() {
    let w = world().await;
    w.fill().await;
    let others = (0..96).map(|n| format!("did:web:d{}.org:{n}", n / 12));
    let last = "did:web:last.net".to_string();
    for did in others.chain([last.clone()]) {
        w.hosts.publish_empty(&did, SECOND);
        w.offer(&did, &did).await;
    }
    let before = w.hosts.all_asked().len();
    sleep(LOOKUP_LIMIT + 10 * SECOND).await;
    let asked = &w.hosts.all_asked()[before..];
    let place = asked.iter().position(|asked| *asked == last).unwrap();
    assert!(place < 10, "at {place}");
}

#[tokio::test(start_paused = true)]
async fn known_senders_and_our_mediator_do_not_wait_for_a_place() {
    let w = world().await;
    let (known, mediator) = ("did:web:known.example", "did:web:mediator.example");
    w.hosts.publish_empty(known, SECOND);
    w.hosts.publish_empty(mediator, SECOND);
    w.documents.verified(known);
    w.fill().await;
    for n in 0..200 {
        let did = format!("did:web:x{n}.net");
        w.offer(&did, &did).await;
    }
    w.offer("k", known).await;
    w.documents.tend(&w.resolver, Some(mediator));
    sleep(2 * SECOND).await;
    assert!(w.holds(mediator), "has a place of its own");
    sleep(LOOKUP_LIMIT).await;
    assert_eq!(w.offer("k", known).await, Read::There, "went first");

    // One whose look-up fails is not known any more.
    w.resolver.remove(known).await;
    w.hosts.answer(known, SECOND, Answer::Failure);
    w.documents.settle("k");
    sleep(STORED_FOR).await;
    w.offer("k2", known).await;
    sleep(2 * LOOKUP_LIMIT).await;
    assert!(!w.documents.lock().known.contains_key(known));
}

/// Verified senders, each of whom needs a later document all the time.
struct Busy {
    dids: Vec<String>,
    sent: Vec<usize>,
}

impl Busy {
    async fn new(w: &World, domains: usize, count: usize, after: Duration) -> Self {
        let did = |n: usize| format!("did:web:h{n}.many{}.org", n % domains);
        let dids: Vec<String> = (0..count).map(did).collect();
        for did in &dids {
            w.hosts.publish_empty(did, after);
            w.hold(did).await;
            w.documents.verified(did);
        }
        let sent = vec![0; count];
        Self { dids, sent }
    }

    async fn go_on(&mut self, w: &World) {
        for (did, sent) in self.dids.iter().zip(&mut self.sent) {
            let id = format!("{did} {sent}");
            if w.judge(&id, did).await.is_ok() {
                w.documents.settle(&id);
                *sent += 1;
            }
            w.documents.verified(did);
        }
    }

    /// Until each of `dids` is read, for ten minutes at most: how many seconds
    /// that took.
    async fn beside(&mut self, w: &World, dids: &[&str]) -> Vec<u64> {
        let mut there = vec![u64::MAX; dids.len()];
        for second in 0..600 {
            if second % 5 == 0 {
                self.go_on(w).await;
            }
            for (did, there) in dids.iter().zip(&mut there) {
                if *there == u64::MAX && w.offer(did, did).await == Read::There {
                    *there = second;
                }
            }
            if there.iter().all(|second| *second != u64::MAX) {
                break;
            }
            sleep(SECOND).await;
        }
        there
    }
}

/// Verified senders whose documents are fetched again all the time leave places
/// to others, whether their hosts are quick or not.
#[tokio::test(start_paused = true)]
async fn verified_senders_leave_places_to_new_ones() {
    for (domains, count, after) in [
        (4, 128, 19 * SECOND),
        (16, 250, 19 * SECOND),
        (4, 128, 5 * SECOND),
        (16, 250, 5 * SECOND),
        // The domain of the new sender only.
        (1, 128, 5 * SECOND),
    ] {
        let w = world().await;
        let mut busy = Busy::new(&w, domains, count, after).await;
        for _ in 0..24 {
            busy.go_on(&w).await;
            sleep(5 * SECOND).await;
        }
        let (new, known) = ("did:web:new.many0.org", "did:web:known.example");
        w.hosts.publish_empty(new, SECOND);
        w.hosts.publish_empty(known, SECOND);
        w.documents.verified(known);
        let took = busy.beside(&w, &[new, known]).await;
        assert!(took[0] <= 60, "{domains} {count} {after:?}: {took:?}");
        assert!(took[1] <= 40, "{domains} {count} {after:?}: {took:?}");
    }
}

/// How long a new sender waits when 200 others, each from a domain of its own
/// and without an answer, came first and verified senders use all they may.
#[tokio::test(start_paused = true)]
async fn a_new_sender_waits_for_one_turn_of_each_other_domain() {
    for count in [0, 250] {
        let w = world().await;
        let mut busy = Busy::new(&w, 16, count, 5 * SECOND).await;
        busy.go_on(&w).await;
        for n in 0..200 {
            let did = format!("did:web:d{n}.net");
            w.offer(&did, &did).await;
        }
        let new = "did:web:new.example";
        w.hosts.publish_empty(new, SECOND);
        let took = busy.beside(&w, &[new]).await[0];
        let places = MAX_RUNNING - if count == 0 { 0 } else { MAX_AHEAD };
        let rounds = 200_usize.div_ceil(places) as u64;
        assert!(
            took <= (rounds + 1) * LOOKUP_LIMIT.as_secs(),
            "{count}: {took} s"
        );
    }
}

/// What verified senders of its domain have looked up ahead of others does not
/// cost a new sender its turn.
#[tokio::test(start_paused = true)]
async fn verified_senders_take_no_turns_from_new_ones_of_their_domain() {
    let w = world().await;
    let mut busy = Busy::new(&w, 1, 128, 5 * SECOND).await;
    for second in 0..120 {
        if second % 5 == 0 {
            busy.go_on(&w).await;
        }
        // Others of 40 domains, whose hosts give no answer.
        for n in 0..5 {
            let did = format!("did:web:h{second}-{n}.d{}.net", (5 * second + n) % 40);
            w.offer(&did, &did).await;
        }
        sleep(SECOND).await;
    }
    let new = "did:web:new.many0.org";
    w.hosts.publish_empty(new, SECOND);
    let took = busy.beside(&w, &[new]).await[0];
    // One turn of each domain, by half of the places.
    assert!(took <= (41 / 16 + 2) * LOOKUP_LIMIT.as_secs(), "{took} s");
}

/// One whose document came slowly takes turns with all others.
#[tokio::test(start_paused = true)]
async fn a_verified_sender_goes_ahead_while_its_document_comes_quickly() {
    let w = world().await;
    let did = "did:web:known.example";
    for (after, ahead) in [
        (QUICK, true),
        (QUICK + SECOND, false),
        (SECOND, true),
        (LOOKUP_LIMIT + SECOND, false),
    ] {
        w.hosts.publish_empty(did, after);
        w.documents.settle("k");
        sleep(PAUSES[2] + STORED_FOR).await;
        w.resolver.remove(did).await;
        w.offer("k", did).await;
        sleep(LOOKUP_LIMIT + SECOND).await;
        w.documents.verified(did);
        let state = w.documents.lock();
        let goes_ahead = state.goes_ahead(did, &state.lookups[did]);
        assert_eq!(goes_ahead, ahead, "{after:?}");
    }
}

/// The document of a did:scid is there whichever source the DID names.
#[tokio::test(start_paused = true)]
async fn a_did_scid_with_a_source_is_held() {
    let w = world().await;
    let did = "did:scid:vh:1:Qm123?src=https://example.com/x";
    w.hold(did).await;
    assert!(w.holds(did));
    assert!(w.holds("did:scid:vh:1:Qm123"));
}

/// A source without an answer holds up nobody who names another.
#[tokio::test(start_paused = true)]
async fn each_source_of_a_did_scid_is_looked_up_by_itself() {
    let w = world().await;
    let [silent, good] =
        ["one", "two"].map(|source| format!("did:scid:vh:1:Qm123?src=https://{source}.org/x"));
    w.hosts.answer(
        &good,
        SECOND,
        Answer::Document(json!({ "id": "did:scid:vh:1:Qm123" })),
    );
    w.offer("a", &silent).await;
    w.offer("b", &good).await;
    sleep(2 * SECOND).await;
    assert_eq!(w.offer("b", &good).await, Read::There);
    assert_eq!(
        w.offer("a", &silent).await,
        Read::There,
        "the same document"
    );
}

/// A domain with many senders pushes out only its own.
#[tokio::test(start_paused = true)]
async fn the_domain_with_the_most_known_senders_loses_one_first() {
    let w = world().await;
    let known = "did:web:known.example";
    w.documents.verified(known);
    for n in 0..2 * MAX_KNOWN {
        advance(Duration::from_millis(1)).await;
        w.documents.verified(&format!("did:web:h{n}.many.org"));
    }
    let state = w.documents.lock();
    assert_eq!(state.known.len(), MAX_KNOWN);
    assert!(state.known.contains_key(known));
    let newest = format!("did:web:h{}.many.org", 2 * MAX_KNOWN - 1);
    assert!(state.known.contains_key(&newest), "the least recent went");
}

#[tokio::test(start_paused = true)]
async fn documents_of_active_senders_are_fetched_before_they_expire() {
    let w = world().await;
    let (known, mediator) = ("did:web:known.example", "did:web:mediator.example");
    w.hosts.publish_empty(known, SECOND);
    w.hosts.publish_empty(mediator, SECOND);
    w.documents.verified(known);
    let ttl = w.resolver.cache_ttl();
    for _ in 0..(3 * ttl.as_secs() / 5) {
        w.documents.tend(&w.resolver, Some(mediator));
        sleep(5 * SECOND).await;
    }
    for did in [known, mediator] {
        let asked = w.hosts.asked_for(did);
        assert!(asked.len() >= 3, "{did}: {}", asked.len());
        for pair in asked.windows(2) {
            assert!(pair[1] - pair[0] < ttl - 30 * SECOND, "{did}");
        }
    }
    // Nothing from it for ten minutes.
    let asked = w.hosts.asked_for(known).len();
    sleep(ACTIVE_FOR).await;
    w.documents.tend(&w.resolver, Some(mediator));
    sleep(2 * SECOND).await;
    assert_eq!(w.hosts.asked_for(known).len(), asked);
}

#[tokio::test(start_paused = true)]
async fn later_messages_that_need_the_same_document_are_read_after_the_first() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hosts.publish_empty(did, SECOND);
    assert_eq!(w.offer("1", did).await, Read::Left);
    sleep(2 * SECOND).await;
    assert_eq!(w.offer("2", did).await, Read::Left, "the first is not read");
    assert!(!w.documents.due("2"));
    assert!(w.documents.due("1"));
    assert_eq!(w.offer("1", did).await, Read::There);
    w.documents.settle("1");
    assert!(w.documents.due("2"));
    assert_eq!(w.offer("2", did).await, Read::There);
}

/// One whose own look-up began before a message came is good for that too.
#[tokio::test(start_paused = true)]
async fn a_look_up_under_way_serves_who_comes_later() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hosts.publish_empty(did, 3 * SECOND);
    w.offer("1", did).await;
    sleep(SECOND).await;
    w.offer("2", did).await;
    sleep(3 * SECOND).await;
    assert!(w.documents.due("1") && w.documents.due("2"));
    assert_eq!(w.hosts.asked_for(did).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_message_nobody_offers_again_stops_holding_up_others() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hosts.publish_empty(did, SECOND);
    w.offer("1", did).await;
    sleep(2 * SECOND).await;
    assert_eq!(w.offer("2", did).await, Read::Left);
    sleep(OFFERED_AGAIN_WITHIN).await;
    assert!(w.documents.due("2"));
    assert_eq!(w.offer("2", did).await, Read::There);
}

#[tokio::test(start_paused = true)]
async fn waiting_for_a_later_version_holds_up_nobody() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hold(did).await;
    w.hosts.publish_empty(did, SECOND);
    assert_eq!(w.offer("bad", did).await, Read::There);
    let left = w.judge("bad", did).await;
    assert!(matches!(left, Err(ATMError::NotYet(_))), "{left:?}");
    assert!(w.holds(did), "kept while a later one is fetched");
    assert_eq!(w.offer("good", did).await, Read::There);
    sleep(2 * SECOND).await;
    assert!(w.documents.due("bad"));
    assert_eq!(w.offer("bad", did).await, Read::There);
    assert_eq!(w.judge("bad", did).await.unwrap(), Judgement::Stands);

    // Another one so soon after does not fetch it again.
    w.offer("bad 2", did).await;
    assert!(w.judge("bad 2", did).await.is_err());
    sleep(5 * SECOND).await;
    assert_eq!(w.hosts.asked_for(did).len(), 1);
    sleep(FETCH_AGAIN_AFTER).await;
    w.offer("bad 2", did).await;
    let left = w.judge("bad 2", did).await;
    assert!(matches!(left, Err(ATMError::NotYet(_))), "{left:?}");
    sleep(2 * SECOND).await;
    assert_eq!(w.hosts.asked_for(did).len(), 2);
}

/// A document that arrives after the message was read against the one before
/// does not make that failure stand.
#[tokio::test(start_paused = true)]
async fn a_failure_is_not_blamed_on_a_document_that_came_meanwhile() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hold(did).await;
    w.hosts.publish_empty(did, SECOND);
    w.offer("m", did).await;
    w.judge("m", did).await.unwrap_err();
    w.offer("m", did).await;
    sleep(2 * SECOND).await;
    let again = Judgement::Again { settles: true };
    assert_eq!(w.judge("m", did).await.unwrap(), again);
    w.offer("m", did).await;
    assert_eq!(w.judge("m", did).await.unwrap(), Judgement::Stands);
}

/// Only a look-up that began after the message needed it, and failed, is an
/// attempt. Waiting for a place, or for a pause to end, is none.
#[tokio::test(start_paused = true)]
async fn only_a_failed_look_up_is_an_attempt() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.fill().await;
    w.hosts.answer(did, SECOND, Answer::Failure);
    for _ in 0..5 {
        assert_eq!(w.offer("m", did).await, Read::Left, "no place");
        sleep(3 * SECOND).await;
    }
    sleep(10 * SECOND).await;
    assert!(w.documents.due("m") && !w.documents.ready("m"));
    assert_eq!(w.offer("m", did).await, Read::Failed);
    for _ in 0..5 {
        assert_eq!(w.offer("m", did).await, Read::Left, "pausing");
        assert!(!w.documents.is_coming("m"));
        sleep(SECOND).await;
    }
    assert_eq!(w.hosts.asked_for(did).len(), 1);
    // The same for a held document that a later one is wanted of.
    let held = "did:web:held.example";
    w.hold(held).await;
    w.hosts.answer(held, SECOND, Answer::Failure);
    let left = w.judge("n", held).await.unwrap_err();
    assert!(matches!(left, ATMError::NotYet(_)));
    sleep(2 * SECOND).await;
    let failed = w.judge("n", held).await.unwrap_err();
    assert!(matches!(failed, ATMError::DIDError(_)), "{failed}");
    let left = w.judge("n", held).await.unwrap_err();
    assert!(matches!(left, ATMError::NotYet(_)));
    assert!(w.holds(held));
}

#[tokio::test(start_paused = true)]
async fn the_pause_after_a_failure_grows() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hosts.answer(did, Duration::ZERO, Answer::Failure);
    for _ in 0..600 {
        w.offer("m", did).await;
        sleep(SECOND).await;
    }
    let asked = w.hosts.asked_for(did);
    let pauses: Vec<_> = asked.windows(2).map(|p| (p[1] - p[0]).as_secs()).collect();
    assert_eq!(&pauses[..5], [30, 60, 120, 120, 120], "{pauses:?}");
}

/// Whoever asked does not have to stay for a look-up to go on, nor to be
/// polled: it does not hold up another who resolves the DID.
#[tokio::test(start_paused = true)]
async fn a_look_up_goes_on_by_itself() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hosts.publish_empty(did, 3 * SECOND);
    let offer = w.offer("m", did);
    let cut_off = tokio::time::timeout(Duration::from_millis(100), offer).await;
    assert_eq!(cut_off, Ok(Read::Left), "at once");
    let began = Instant::now();
    w.resolver.resolve(did).await.unwrap();
    assert!(began.elapsed() < 7 * SECOND);
    assert_eq!(w.offer("m", did).await, Read::There);
}

#[tokio::test(start_paused = true)]
async fn a_deactivated_senders_document_is_not_used_again() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hold(did).await;
    w.hosts.answer(did, SECOND, Answer::Deactivated);
    w.judge("m", did).await.unwrap_err();
    sleep(2 * SECOND).await;
    assert!(!w.holds(did));
    assert_eq!(w.offer("m", did).await, Read::Failed);
    assert_eq!(w.offer("other", did).await, Read::Left);
}

/// The resolver's cache may lose a document before all are read that wait for
/// it.
#[tokio::test(start_paused = true)]
async fn a_document_that_is_waited_for_outlives_the_cache() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hosts.publish_empty(did, SECOND);
    w.offer("m", did).await;
    sleep(2 * SECOND).await;
    w.resolver.remove(did).await;
    assert_eq!(w.offer("m", did).await, Read::There);
    assert_eq!(w.hosts.asked_for(did).len(), 1);
    // Lost altogether, it is looked up again, which is no attempt.
    w.documents.settle("m");
    w.offer("n", did).await;
    sleep(STORED_FOR + SECOND).await;
    w.documents.tend(&w.resolver, None);
    assert_eq!(w.offer("n", did).await, Read::Left);
    sleep(2 * SECOND).await;
    assert_eq!(w.offer("n", did).await, Read::There);
}

/// A DID that cannot change, or is none, is never left for later.
#[tokio::test(start_paused = true)]
async fn what_needs_no_host_is_answered_at_once() {
    let w = world().await;
    w.fill().await;
    let key = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
    assert_eq!(w.offer("m", key).await, Read::There);
    for did in ["did:key:nonsense", "no did", "did:peer:2.x"] {
        assert_eq!(w.offer("m", did).await, Read::Failed, "{did}");
        assert!(!may_recover(did, &DIDCacheError::DIDError("x".into())));
    }
}

/// However much there is to remember, that is bounded, and what is lost is
/// what came last from the domain with the most.
#[tokio::test(start_paused = true)]
async fn what_is_remembered_is_bounded() {
    let w = world().await;
    let first = "did:web:first.org";
    w.offer("first", first).await;
    for n in 0..MAX_MESSAGES + 200 {
        let did = format!("did:web:h{n}.many.example");
        w.offer(&did, &did).await;
    }
    let state = w.documents.lock();
    assert!(state.messages.len() <= MAX_MESSAGES);
    assert!(state.lookups.len() <= MAX_DIDS);
    assert!(state.messages.contains_key("first") && state.lookups.contains_key(first));
    assert!(state.full_at.is_some());
}

#[cfg(feature = "tsp")]
#[tokio::test(start_paused = true)]
async fn that_a_document_lists_no_key_is_believed_the_second_time() {
    let w = world().await;
    let did = "did:web:sender.example";
    w.hosts.publish_empty(did, SECOND);
    w.offer("m", did).await;
    let began = Instant::now();
    loop {
        sleep(30 * SECOND).await;
        if w.offer("m", did).await == Read::There
            && w.documents.lacks_keys(&w.resolver, did, Asker::Queued("m"))
        {
            break;
        }
    }
    assert!(began.elapsed() >= LACKING_FOR);
    assert!(
        began.elapsed() < LACKING_FOR + 90 * SECOND,
        "{:?}",
        began.elapsed()
    );
    assert_eq!(w.hosts.asked_for(did).len(), 2);
}

/// Whatever messages need, in whatever order they are offered, none waits for
/// ever, and those of one sender are read in the order they came.
#[tokio::test(start_paused = true)]
async fn nothing_waits_for_ever() {
    for seed in 0..40 {
        let mut rng = StdRng::seed_from_u64(seed);
        let w = world().await;
        let dids: Vec<String> = (0..12)
            .map(|n| format!("did:web:h{n}.d{}.example", n % 5))
            .collect();
        for did in &dids {
            w.hosts.publish_empty(did, SECOND * rng.random_range(0..15));
            match rng.random_range(0..4) {
                0 => w.hold(did).await,
                1 => w.hosts.answer(did, 5 * SECOND, Answer::Failure),
                _ => {}
            }
        }
        // Up to three documents each: its sender's first.
        let needs: Vec<Vec<&String>> = (0..60)
            .map(|_| {
                let count = rng.random_range(1..=3);
                dids.sample(&mut rng, count).collect()
            })
            .collect();
        let mut waiting: Vec<usize> = Vec::new();
        let mut read: Vec<usize> = Vec::new();
        let mut arriving = 0..needs.len();
        for round in 0.. {
            assert!(round < 1200, "seed {seed}: {waiting:?} still wait");
            if round == 100 {
                // Every host recovers in the end.
                for did in &dids {
                    w.hosts.publish_empty(did, SECOND);
                }
            }
            waiting.extend(arriving.by_ref().take(rng.random_range(0..6)));
            if waiting.is_empty() && arriving.is_empty() {
                break;
            }
            // Those that are due, and all others now and then.
            let all = round % 30 == 0;
            let mut left = Vec::new();
            for n in std::mem::take(&mut waiting) {
                let id = n.to_string();
                let is_new = !w.documents.lock().messages.contains_key(&id);
                let mut done = is_new || all || w.documents.due(&id);
                for did in &needs[n] {
                    done = done && w.offer(&id, did).await == Read::There;
                }
                if done {
                    w.documents.settle(&id);
                    read.push(n);
                } else {
                    left.push(n);
                }
            }
            waiting = left;
            if rng.random_range(0..10) == 0 {
                w.resolver.remove(dids.choose(&mut rng).unwrap()).await;
            }
            sleep(SECOND).await;
        }
        assert_eq!(read.len(), needs.len());
    }
}

/// Senders, hosts and floods as `seed` has them, before honest senders come.
#[derive(Clone, Debug)]
struct Mixture {
    /// Of strangers: domains, what their hosts answer, how many come at once
    /// and how many each second.
    domains: usize,
    answer: Option<Duration>,
    burst: usize,
    rate: usize,
    /// Of verified senders who need a later document all the time: domains, how
    /// many senders, how long their hosts take, and whether that changes.
    verified: Vec<(usize, usize, Duration, bool)>,
    /// The first group does not use the domain of honest senders after all.
    elsewhere: bool,
    /// How many seconds all that goes on before honest senders come.
    before: u64,
}

/// An honest sender among others.
#[derive(Debug)]
struct Honest {
    who: &'static str,
    did: &'static str,
    verified: bool,
    /// How many others on its domain have their turns before it.
    others: usize,
    /// How many seconds it waited, if it was read.
    waited: Option<u64>,
}

impl Mixture {
    fn new(seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut of = |values: &[usize]| *values.choose(&mut rng).unwrap();
        let mut left = MAX_KNOWN - 6;
        let verified = (0..of(&[0, 1, 2, 3]))
            .map(|_| {
                let count = of(&[1, 20, 60, 120, 180]).min(left);
                left -= count;
                let after = SECOND * of(&[1, 10, 50, 190]) as u32 / 10;
                (of(&[1, 3, 16]), count, after, of(&[0, 0, 1]) == 1)
            })
            .collect();
        Self {
            domains: of(&[1, 5, 20, 60, 200]),
            answer: [None, Some(19), Some(5), Some(1)][of(&[0, 0, 1, 2, 3])].map(|n| SECOND * n),
            burst: of(&[0, 50, 200, 1000]),
            rate: of(&[0, 1, 2, 4]),
            verified,
            elsewhere: false,
            before: of(&[0, 0, 60, 60, 300, 300, 300, 1800]) as u64,
        }
    }

    /// How long, in seconds, a sender may wait on whose domain `others` have
    /// their turns before it: a round of all domains for each of them and
    /// itself, and what was begun before.
    fn limit(&self, others: usize) -> u64 {
        let verified = self
            .verified
            .iter()
            .map(|(domains, count, ..)| domains.min(count));
        let domains = self.domains + verified.sum::<usize>();
        let round = LOOKUP_LIMIT.as_secs() as usize * domains / (MAX_RUNNING - MAX_AHEAD);
        ((others + 1) * round.max(5) + 60) as u64
    }

    /// How honest senders fare, each followed for `most` seconds.
    async fn honest(&self, most: u64) -> Vec<Honest> {
        let w = world().await;
        let mut busy = Busy::new(&w, 1, 0, SECOND).await;
        let mut changing = Vec::new();
        for (group, (domains, count, after, changes)) in self.verified.iter().enumerate() {
            let group = if self.elsewhere { group + 10 } else { group };
            for n in 0..*count {
                let did = format!("did:web:h{n}.v{group}x{}.org", n % domains);
                w.hosts.publish_empty(&did, *after);
                w.hold(&did).await;
                w.documents.verified(&did);
                if *changes {
                    changing.push((did.clone(), *after));
                }
                busy.dids.push(did);
                busy.sent.push(0);
            }
        }
        let mut strangers = 0;
        let mut come = async |count: usize| {
            for _ in 0..count {
                let did = format!("did:web:h{strangers}.s{}.net", strangers % self.domains);
                strangers += 1;
                if let Some(after) = self.answer {
                    w.hosts.publish_empty(&did, after);
                }
                w.offer(&did, &did).await;
            }
        };
        come(self.burst).await;
        // Who shares a domain with the first group, and with the strangers.
        // Verified ones all count as quick until they were slow once, so those
        // on the domain of another verified sender have a turn before it.
        let first = self.verified.first().filter(|_| !self.elsewhere);
        let (near, slow) = first.map_or((0, 0), |(domains, count, after, changes)| {
            let near = count.div_ceil(*domains);
            (near, if *after > QUICK || *changes { near } else { 0 })
        });
        let came = self.burst + self.rate * (self.before + 1) as usize;
        let strange = came.div_ceil(self.domains);
        let mut honest = [
            ("new", "did:web:new.example", false, 0),
            ("new, near verified", "did:web:new.v0x0.org", false, slow),
            ("new, near strangers", "did:web:new.s0.net", false, strange),
            ("verified", "did:web:known.example", true, 0),
            (
                "verified, near verified",
                "did:web:known.v0x0.org",
                true,
                near,
            ),
            ("verified, near strangers", "did:web:known.s0.net", true, 0),
        ]
        .map(|(who, did, verified, others)| Honest {
            who,
            did,
            verified,
            others,
            waited: None,
        });
        let mut full = false;
        for second in 0..=self.before + most {
            if second % 5 == 0 {
                busy.go_on(&w).await;
            }
            if second % 60 == 0 {
                for (did, after) in &changing {
                    let quick = (second / 60) % 2 == 0;
                    let after = if quick { SECOND } else { *after };
                    w.hosts.publish_empty(did, after);
                }
            }
            come(self.rate).await;
            full |= w.documents.lock().lookups.len() >= MAX_DIDS;
            if let Some(waited) = second.checked_sub(self.before) {
                for one in &mut honest {
                    if waited == 0 {
                        w.hosts.publish_empty(one.did, SECOND);
                        if one.verified {
                            w.documents.verified(one.did);
                        }
                    }
                    if one.waited.is_none() && w.offer(one.did, one.did).await == Read::There {
                        one.waited = Some(waited);
                    }
                }
                if honest.iter().all(|one| one.waited.is_some()) {
                    break;
                }
            }
            sleep(SECOND).await;
        }
        // There is no limit where the table is full of others of the domain.
        let limited = |one: &Honest| !full || one.others == 0;
        honest.into_iter().filter(limited).collect()
    }

    /// [`honest`](Self::honest) with a clock of its own.
    fn run(&self, most: u64) -> Vec<Honest> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(self.honest(most))
    }
}

/// Whatever is mixed, no honest sender waits longer than it may. A few mixtures
/// each time; after a change to the order of look-ups run it with `SEEDS=300`,
/// which takes about 15 minutes.
#[test]
fn nobody_waits_longer_than_the_limit() {
    /// Whether one keeps to a longer limit is not measured.
    const MOST: u64 = 400;
    let next = std::sync::atomic::AtomicU64::new(0);
    let seeds = std::env::var("SEEDS").map_or(8, |seeds| seeds.parse().unwrap());
    let (late, measured) = (Mutex::new(Vec::new()), Mutex::new(HashMap::new()));
    let try_all = || {
        loop {
            let seed = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if seed >= seeds {
                break;
            }
            let mixture = Mixture::new(seed);
            for one in mixture.run(MOST) {
                let limit = mixture.limit(one.others);
                if limit > MOST {
                    continue;
                }
                let waited = one.waited.unwrap_or(u64::MAX);
                let mut measured = measured.lock().unwrap();
                let (count, longest) = measured.entry(one.who).or_insert((0, 0));
                (*count, *longest) = (*count + 1, waited.max(*longest));
                if waited > limit {
                    let line = format!("seed {seed}: {one:?} > {limit}: {mixture:?}");
                    late.lock().unwrap().push(line);
                }
            }
        }
    };
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(8)
        {
            scope.spawn(try_all);
        }
    });
    println!("measured, and the longest: {:?}", measured.lock().unwrap());
    let late = late.into_inner().unwrap();
    assert!(late.is_empty(), "{} late:\n{}", late.len(), late.join("\n"));
}

/// A new sender waits as long whether the busy verified senders with quick
/// hosts are on its domain or on others.
#[test]
fn quick_verified_senders_of_its_domain_cost_a_new_sender_nothing() {
    let quick = |domains, count, millis| (domains, count, Duration::from_millis(millis), false);
    let mixture = |domains, rate, before, verified| Mixture {
        domains,
        answer: None,
        burst: 200,
        rate,
        verified,
        elsewhere: false,
        before,
    };
    for near in [
        mixture(20, 1, 300, vec![quick(3, 180, 5000)]),
        mixture(60, 2, 300, vec![quick(3, 120, 5000)]),
    ] {
        let elsewhere = Mixture {
            elsewhere: true,
            ..near.clone()
        };
        let [beside, alone] = [&near, &elsewhere].map(|mixture| {
            let honest = mixture.run(600);
            let new = honest.iter().find(|one| one.who == "new, near verified");
            new.unwrap().waited.unwrap_or(u64::MAX)
        });
        println!("{beside} s beside them, {alone} s without");
        assert!(
            beside <= alone + 30,
            "{beside} s, {alone} s without: {near:?}"
        );
    }
}

/// A verified sender goes ahead also when strangers use all places its domain
/// has for them, and verified senders of other domains all that they may.
#[test]
fn strangers_of_its_domain_do_not_hold_up_a_verified_sender() {
    let after = 5 * SECOND;
    let mixture = Mixture {
        domains: 1,
        answer: Some(after),
        burst: 1000,
        rate: 0,
        verified: vec![(3, 180, after, false), (1, 70, after, false)],
        elsewhere: false,
        before: 0,
    };
    let honest = mixture.run(600);
    let one = honest
        .iter()
        .find(|one| one.who == "verified, near strangers");
    let waited = one.unwrap().waited.unwrap_or(u64::MAX);
    assert!(waited <= mixture.limit(0), "{waited} s");
}
