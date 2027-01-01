use super::*;
use crate::{ATM, config::ATMConfig, profiles::ATMProfile};
use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
use affinidi_did_common::{PeerCreateKey, PeerKeyPurpose};
use affinidi_did_resolver_cache_sdk::{
    AsyncResolver, MethodName, Resolution, config::DIDCacheConfigBuilder, errors::NetworkFetchError,
};
use affinidi_messaging_didcomm::jwe::encrypt::authcrypt;
use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};
use serde_json::{Value, json};
use std::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
};

/// Answers for a did:web or did:scid by the name of its host: `slow…` never,
/// `down…` with as many failures as [`Self::down`] says, each after
/// [`Self::fails_after`] milliseconds, `panic…` with a panic, all others at once
/// or as [`Self::publish`] said.
#[derive(Clone, Default)]
pub(crate) struct Hosts {
    asked: Arc<Mutex<Vec<String>>>,
    pub(crate) down: Arc<AtomicUsize>,
    pub(crate) fails_after: Arc<AtomicUsize>,
    documents: Arc<Mutex<HashMap<String, (Duration, Value)>>>,
}

impl Hosts {
    fn answer(&self, did: &str, after: Duration, document: Value) {
        lock(&self.documents).insert(did.to_string(), (after, document));
    }

    /// How many documents were asked for.
    #[cfg(feature = "tsp")]
    pub(crate) fn asked(&self) -> usize {
        lock(&self.asked).len()
    }

    /// `sender`'s document can be had, which takes this long.
    pub(crate) fn publish(&self, sender: &Sender, after: Duration) {
        self.answer(&sender.did, after, sender.document());
    }

    async fn client(&self) -> DIDCacheClient {
        let config = DIDCacheConfigBuilder::default().build();
        let mut client = DIDCacheClient::new(config).await.unwrap();
        client.set_resolver(MethodName::Web, Box::new(self.clone()));
        client.set_resolver(MethodName::Scid, Box::new(self.clone()));
        client
    }
}

impl AsyncResolver for Hosts {
    fn name(&self) -> &str {
        "hosts"
    }

    fn resolve<'a>(
        &'a self,
        did: &'a DID,
    ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
        Box::pin(async move {
            let did = did.to_string();
            let host = host_of(&did);
            lock(&self.asked).push(did.clone());
            if host.starts_with("slow") {
                std::future::pending::<()>().await;
            }
            if host.starts_with("down") && self.down.load(Ordering::SeqCst) > 0 {
                self.down.fetch_sub(1, Ordering::SeqCst);
                let after = self.fails_after.load(Ordering::SeqCst) as u64;
                tokio::time::sleep(Duration::from_millis(after)).await;
                return Some(Err(NetworkFetchError::new("refused").into()));
            }
            assert!(!host.starts_with("panic"), "a host this test makes panic");
            let published = lock(&self.documents).get(&did).cloned();
            Some(Ok(match published {
                Some((after, document)) => {
                    tokio::time::sleep(after).await;
                    serde_json::from_value(document).unwrap()
                }
                None => document_of(&strip_scid_src(&did)),
            }))
        })
    }
}

fn document_of(did: &str) -> Document {
    Document::new(did).unwrap()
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

/// Goes with the runtime's.
#[derive(Debug)]
struct PausedClock(Instant);

impl affinidi_messaging_mediator_types::clock::Clock for PausedClock {
    fn unix_secs(&self) -> u64 {
        (self.unix_millis() / 1000) as u64
    }

    fn unix_millis(&self) -> u128 {
        1_900_000_000_000 + self.0.elapsed().as_millis()
    }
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
    let clock = Arc::new(PausedClock(Instant::now()));
    let config = ATMConfig::builder().with_clock(clock).build().unwrap();
    let atm = ATM::new(config, tdk).await.unwrap();
    // Read once, to learn where it is.
    hosts.answer(
        MEDIATOR,
        Duration::ZERO,
        json!({
            "id": MEDIATOR,
            "service": [{
                "id": format!("{MEDIATOR}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": [
                    { "uri": "https://mediator.example", "accept": ["didcomm/v2"] },
                    { "uri": "wss://mediator.example/ws", "accept": ["didcomm/v2"] },
                ],
            }],
        }),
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

/// Another profile of the same [`ATM`].
#[cfg(feature = "tsp")]
pub(crate) async fn another(of: &Receiver) -> Receiver {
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
    let secrets = of.atm.inner.tdk_common.secrets_resolver();
    secrets.insert(ed).await;
    secrets.insert(x.clone()).await;
    let atm = of.atm.clone();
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
}

async fn waiting() -> (Waiting, Hosts) {
    let hosts = Hosts::default();
    let waiting = Waiting::new(hosts.client().await, Arc::default(), None);
    (waiting, hosts)
}

fn missing(did: &str) -> Missing {
    Missing {
        did: did.into(),
        later: false,
    }
}

/// Read a message that needs `did` as a receive loop does.
async fn read(waiting: &mut Waiting, did: &str, frame: Frame) -> Option<Found> {
    let reading = waiting.reading(None);
    let found = reading.run(document(&waiting.resolver.clone(), did)).await;
    match reading.missing() {
        Some(missing) => {
            assert!(waiting.hold(missing, frame));
            None
        }
        None => Some(found),
    }
}

fn texts(ready: &Ready) -> Vec<&str> {
    ready.frames.iter().map(|f| f.text.as_str()).collect()
}

const LIMIT: Duration = Duration::from_millis(1);

#[tokio::test(start_paused = true)]
async fn a_message_does_not_wait_for_the_document_it_needs() {
    let (mut waiting, _) = waiting().await;
    let began = Instant::now();
    assert!(
        read(&mut waiting, "did:web:slow.example", Frame::new("a".into()))
            .await
            .is_none()
    );
    // One that can be had is there at once, and the message is read with it.
    let good = "did:web:good.example";
    assert!(
        read(&mut waiting, good, Frame::new("b".into()))
            .await
            .is_none()
    );
    let ready = tokio::time::timeout(LIMIT, waiting.next()).await.unwrap();
    assert_eq!(texts(&ready), ["b"]);
    assert_eq!(began.elapsed(), Duration::ZERO);
    let reading = waiting.reading(Some(ready.given));
    // Even when the cache did not take it.
    waiting.resolver.remove(good).await;
    let found = reading.run(document(&waiting.resolver.clone(), good)).await;
    assert_eq!(found.unwrap().id.as_str(), good);
    assert!(reading.missing().is_none());
}

#[tokio::test(start_paused = true)]
async fn messages_that_need_one_document_keep_their_order() {
    let (mut waiting, hosts) = waiting().await;
    hosts.down.store(1, Ordering::SeqCst);
    let did = "did:web:down.example";
    assert!(
        read(&mut waiting, did, Frame::new("1".into()))
            .await
            .is_none()
    );
    // The document can be had by now, but an earlier message waits for it.
    waiting
        .resolver
        .clone()
        .add_did_document(did, document_of(did))
        .await;
    assert!(
        read(&mut waiting, did, Frame::new("2".into()))
            .await
            .is_none()
    );
    // Offered again by the mediator: not held twice.
    assert!(
        read(&mut waiting, did, Frame::new("1".into()))
            .await
            .is_none()
    );
    let ready = waiting.next().await;
    assert_eq!(texts(&ready), ["1", "2"]);
    assert!(ready.given.found.is_ok());
    assert!(waiting.ids.is_empty());
    assert!(
        read(&mut waiting, did, Frame::new("3".into()))
            .await
            .unwrap()
            .is_ok()
    );
}

/// A host that is down for a while costs no message.
#[tokio::test(start_paused = true)]
async fn a_failed_look_up_is_repeated() {
    let (mut waiting, hosts) = waiting().await;
    hosts.down.store(3, Ordering::SeqCst);
    let began = Instant::now();
    assert!(
        read(&mut waiting, "did:web:down.example", Frame::new("a".into()))
            .await
            .is_none()
    );
    let ready = waiting.next().await;
    assert!(ready.given.found.is_ok());
    assert_eq!(began.elapsed(), Duration::from_secs(5 + 10 + 20));
}

#[tokio::test(start_paused = true)]
async fn a_message_is_given_up_after_a_while() {
    let (mut waiting, _) = waiting().await;
    let began = Instant::now();
    assert!(
        read(&mut waiting, "did:web:slow.example", Frame::new("a".into()))
            .await
            .is_none()
    );
    let ready = waiting.next().await;
    let error = ready.given.found.as_ref().unwrap_err();
    assert!(may_recover("did:web:slow.example", error), "{error}");
    assert!(began.elapsed() > HOLD_LIMIT && began.elapsed() < HOLD_LIMIT * 3 / 2);
    assert!(waiting.entries.is_empty() && waiting.ids.is_empty());
    assert!(lock(&waiting.shared).awaited.is_empty());
}

/// Many hosts that never answer: a sender verified before does not notice, and
/// a new one gets its turn.
#[tokio::test(start_paused = true)]
async fn hosts_that_never_answer_leave_room_for_others() {
    let (mut waiting, _) = waiting().await;
    let friend = "did:web:friend.example";
    waiting.verified(friend);
    for n in 0..90 {
        let did = format!("did:web:slow.domain{n}.example{n}");
        assert!(
            read(&mut waiting, &did, Frame::new(did.clone()))
                .await
                .is_none()
        );
    }
    let began = Instant::now();
    assert!(
        read(
            &mut waiting,
            "did:web:new.example",
            Frame::new("new".into())
        )
        .await
        .is_none()
    );
    assert!(
        read(&mut waiting, friend, Frame::new("friend".into()))
            .await
            .is_none()
    );
    let ready = waiting.next().await;
    assert_eq!(texts(&ready), ["friend"]);
    assert_eq!(began.elapsed(), Duration::ZERO);
    let ready = waiting.next().await;
    assert_eq!(texts(&ready), ["new"]);
    assert!(began.elapsed() <= LOOKUP_LIMIT * (90 / RUNNING[1] as u32 + 1));
}

#[tokio::test(start_paused = true)]
async fn one_domain_does_not_get_all_places() {
    let (mut waiting, hosts) = waiting().await;
    for n in 0..ROOMS[FOR_ALL][1].frames {
        let did = format!("did:web:slow{n}.example.com");
        assert!(
            read(&mut waiting, &did, Frame::new(did.clone()))
                .await
                .is_none()
        );
    }
    let more = Frame::new("more".into());
    assert!(!waiting.hold(missing("did:web:slow.example.com"), more));
    tokio::task::yield_now().await;
    assert_eq!(lock(&hosts.asked).len(), PER_DOMAIN[1]);
    assert!(
        read(
            &mut waiting,
            "did:web:new.example.org",
            Frame::new("new".into())
        )
        .await
        .is_none()
    );
    let ready = tokio::time::timeout(LIMIT, waiting.next()).await.unwrap();
    assert_eq!(texts(&ready), ["new"]);
}

#[tokio::test(start_paused = true)]
async fn what_is_held_is_limited() {
    let (mut waiting, _) = waiting().await;
    let hold = |waiting: &mut Waiting, n: usize, size: usize| {
        let did = format!("did:web:slow.domain{n}.example{n}");
        waiting.hold(
            missing(&did),
            Frame::new(format!("{n}{}", "x".repeat(size))),
        )
    };
    assert!(!hold(&mut waiting, 0, ROOMS[FOR_ALL][1].bytes));
    // Few large ones, then many small ones.
    let large = ROOMS[FOR_ALL][1].bytes - 16;
    for n in 0..3 {
        assert!(hold(&mut waiting, n, large));
    }
    let frames = ROOMS[FOR_ALL][0].frames;
    for n in 3..frames {
        assert!(hold(&mut waiting, n, 4));
    }
    assert!(!hold(&mut waiting, frames, 4));
    // Those verified before still find room.
    waiting.verified("did:web:friend.example");
    let friend = Frame::new("friend".into());
    assert!(waiting.hold(missing("did:web:friend.example"), friend));
}

/// A later document is fetched without losing the one held here, and without
/// holding up messages that need no later one.
#[cfg(feature = "tsp")]
#[tokio::test(start_paused = true)]
async fn the_document_held_here_stays_until_a_later_one_is_there() {
    let (mut waiting, hosts) = waiting().await;
    let refetches = waiting.refetches.clone();
    for did in ["did:web:down.example", "did:web:slow.example"] {
        hosts.down.store(1, Ordering::SeqCst);
        let resolver = waiting.resolver.clone();
        resolver
            .clone()
            .add_did_document(did, document_of(did))
            .await;
        let reading = waiting.reading(None);
        assert!(
            reading
                .run(later_document(&resolver, &refetches, did))
                .await
                .is_err()
        );
        let later = reading.missing().unwrap();
        assert!(later.later);
        assert!(waiting.hold(later, Frame::new("a".into())));
        for _ in 0..3 {
            tokio::task::yield_now().await;
            let found = read(&mut waiting, did, Frame::new("b".into())).await;
            assert!(found.unwrap().is_ok(), "read meanwhile");
        }
        let ready = waiting.next().await;
        assert!(ready.given.found.is_err());
        assert!(resolver.get_cache().contains_key(&cache_key(did)));
        assert!(lock(&waiting.shared).earlier.is_empty());
        // One from the cache is not the later one asked for.
        let given = |fetched| {
            let (did, found) = (did.to_string(), Ok(document_of(did)));
            Some(Arc::new(Given {
                did,
                found,
                fetched,
            }))
        };
        let reading = waiting.reading(given(false));
        let later = later_document(&resolver, &refetches, did);
        assert!(reading.run(later).await.is_err());
        assert!(!reading.run(async { just_fetched(did) }).await);
        assert!(reading.missing().unwrap().later);
        // One that a host answered is final for the message.
        let reading = waiting.reading(given(true));
        assert!(reading.run(async { just_fetched(did) }).await);
        assert!(
            reading
                .run(later_document(&resolver, &refetches, did))
                .await
                .is_ok()
        );
        assert!(reading.missing().is_none());
    }
}

/// The resolver joins look-ups of one did:scid whatever source each names. One
/// that joined would have no time left once the other has used up its own.
#[tokio::test(start_paused = true)]
async fn each_source_of_a_did_scid_has_its_own_turn() {
    let (mut waiting, hosts) = waiting().await;
    let one = "did:scid:vh:1:Qm123?src=slow.example";
    let two = "did:scid:vh:1:Qm123?src=good.example";
    let takes = Duration::from_secs(3);
    let document = document_of(&strip_scid_src(two));
    hosts.answer(two, takes, serde_json::to_value(document).unwrap());
    assert!(
        read(&mut waiting, one, Frame::new("1".into()))
            .await
            .is_none()
    );
    tokio::task::yield_now().await;
    assert!(
        read(&mut waiting, two, Frame::new("2".into()))
            .await
            .is_none()
    );
    let began = Instant::now();
    let ready = waiting.next().await;
    assert_eq!(texts(&ready), ["2"]);
    assert!(ready.given.found.is_ok());
    assert!(began.elapsed() <= LOOKUP_LIMIT + takes);
    assert_eq!(*lock(&hosts.asked), [one, two]);
}

/// Shows that the resolver does join them.
#[tokio::test(start_paused = true)]
async fn the_resolver_joins_the_sources_of_a_did_scid() {
    let (waiting, _) = waiting().await;
    let other = waiting.resolver.clone();
    tokio::spawn(async move { other.resolve("did:scid:vh:1:Qm123?src=slow.example").await });
    tokio::task::yield_now().await;
    let resolve = waiting
        .resolver
        .resolve("did:scid:vh:1:Qm123?src=good.example");
    assert!(tokio::time::timeout(HOLD_LIMIT, resolve).await.is_err());
}

/// What our mediator answers is not stored there. But a message only claims
/// whose it is.
#[tokio::test(start_paused = true)]
async fn our_mediator_has_room_of_its_own() {
    let (mut waiting, _) = waiting().await;
    waiting.mediator = Some(MEDIATOR.to_string());
    for n in 0..ROOMS[FOR_ALL][0].frames + ROOMS[FOR_KNOWN][0].frames {
        let did = format!("did:web:slow.domain{n}.example{n}");
        waiting.verified(&did);
        assert!(waiting.hold(missing(&did), Frame::new(did.clone())));
    }
    let answer = Frame::new("answer".into());
    assert!(waiting.hold(missing(MEDIATOR), answer));
    let ready = tokio::time::timeout(LIMIT, waiting.next()).await.unwrap();
    assert_eq!(texts(&ready), ["answer"]);
    let hold = |waiting: &mut Waiting, n: usize| {
        waiting.hold(missing(MEDIATOR), Frame::new(format!("claimed {n}")))
    };
    let room = ROOMS[FOR_MEDIATOR][0].frames;
    assert!((0..room).all(|n| hold(&mut waiting, n)));
    assert!(!hold(&mut waiting, room));
}

/// Messages that only name a sender verified before leave room for others who
/// were.
#[tokio::test(start_paused = true)]
async fn one_known_name_does_not_take_all_room() {
    let (mut waiting, _) = waiting().await;
    let (named, friend) = ("did:web:slow.example", "did:web:friend.example.org");
    waiting.verified(named);
    waiting.verified(friend);
    let large = "x".repeat(1024 * 1024);
    let mut held = 0;
    for n in 0..1000 {
        let text = if n < 100 { &large } else { "" };
        held += usize::from(waiting.hold(missing(named), Frame::new(format!("{n}{text}"))));
    }
    let of_domain = ROOMS[FOR_ALL][1].frames + ROOMS[FOR_KNOWN][1].frames;
    assert_eq!(held, of_domain);
    let bytes: usize = waiting.entries[&missing(named)]
        .frames
        .iter()
        .map(|frame| frame.text.len())
        .sum();
    assert!(bytes <= ROOMS[FOR_ALL][1].bytes + ROOMS[FOR_KNOWN][1].bytes);
    for n in 0..ROOMS[FOR_ALL][0].frames {
        let did = format!("did:web:slow.domain{n}.example{n}");
        waiting.hold(missing(&did), Frame::new(did.clone()));
    }
    assert!(waiting.hold(missing(friend), Frame::new("friend".into())));
}

#[tokio::test(start_paused = true)]
async fn one_domain_does_not_push_out_known_senders_of_others() {
    let (mut waiting, _) = waiting().await;
    let friend = "did:web:friend.example.org";
    waiting.verified(friend);
    tokio::time::advance(LIMIT).await;
    for n in 0..2 * MAX_KNOWN {
        waiting.verified(&format!("did:web:u{n}.example.com"));
    }
    assert!(waiting.is_known(friend));
    assert_eq!(waiting.known.len(), 1 + MAX_KNOWN_PER_DOMAIN);
    for n in 0..2 * MAX_KNOWN {
        waiting.verified(&format!("did:web:domain{n}.example{n}"));
    }
    assert_eq!(waiting.known.len(), MAX_KNOWN);
}

/// While its host is down, a document is not kept for ever.
#[tokio::test(start_paused = true)]
async fn a_document_is_put_back_for_a_while_only() {
    let (waiting, hosts) = waiting().await;
    let (resolver, refetches) = (waiting.resolver.clone(), waiting.refetches.clone());
    let did = "did:web:down.example";
    let is_held = || resolver.get_cache().contains_key(&cache_key(did));
    for _ in 0..2 {
        resolver
            .clone()
            .add_did_document(did, document_of(did))
            .await;
        hosts.down.store(usize::MAX, Ordering::SeqCst);
        let began = Instant::now();
        while began.elapsed() < KEEP_FOR {
            assert!(refetches.fetch(&resolver, did).await.is_err());
            assert!(is_held());
            tokio::time::advance(Duration::from_secs(50)).await;
        }
        assert!(refetches.fetch(&resolver, did).await.is_err());
        assert!(!is_held());
        // Once it was there again, the next failure is the first.
        hosts.down.store(0, Ordering::SeqCst);
        assert!(refetches.fetch(&resolver, did).await.is_ok());
    }
}

#[tokio::test(start_paused = true)]
async fn a_look_up_that_panics_is_one_that_failed() {
    let (mut waiting, _) = waiting().await;
    let did = "did:web:panic.example";
    assert!(
        read(&mut waiting, did, Frame::new("a".into()))
            .await
            .is_none()
    );
    let ready = tokio::time::timeout(HOLD_LIMIT * 2, waiting.next()).await;
    assert!(ready.expect("handed back").given.found.is_err());
    assert!(waiting.entries.is_empty());
}

/// Without a receive loop there is nobody to look it up meanwhile: reading
/// waits, and says whether another attempt may help.
#[tokio::test(start_paused = true)]
async fn an_outage_of_the_senders_host_is_no_failure_of_the_message() {
    let hosts = Hosts::default();
    let to = receiver(&hosts).await;
    let sender = Sender::new("did:web:down.example");
    hosts.publish(&sender, Duration::ZERO);
    hosts.down.store(1, Ordering::SeqCst);
    let message = sender.didcomm(&to, "a");
    let error = to.atm.unpack(&message).await.unwrap_err();
    assert!(error.is_transient_unpack_failure(), "{error}");
    assert_eq!(to.atm.unpack(&message).await.unwrap().0.id, "a");

    // No host can be asked about this one.
    let nobody = Sender::new("did:nomethod:a");
    let error = to.atm.unpack(&nobody.didcomm(&to, "b")).await.unwrap_err();
    assert!(!error.is_transient_unpack_failure(), "{error}");
}

/// The messages of one delivery do not wait for each other, and one whose
/// sender cannot be looked up is not taken for one that never can be read.
#[tokio::test(start_paused = true)]
async fn a_slow_sender_does_not_hold_up_a_delivery() {
    use affinidi_messaging_didcomm::message::{Attachment, Message};
    use base64::prelude::*;
    let hosts = Hosts::default();
    let to = receiver(&hosts).await;
    let attachment = |sender: &Sender, id: &str| {
        Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode(sender.didcomm(&to, id)))
            .id(id.to_string())
            .finalize()
    };
    let mut delivery = Message::build("d".to_string(), "delivery".to_string(), json!({}));
    for n in 0..20 {
        let slow = Sender::new(&format!("did:web:slow{n}.example"));
        delivery = delivery.attachment(attachment(&slow, &format!("slow{n}")));
    }
    let good = Sender::new("did:web:good.example");
    hosts.publish(&good, Duration::from_secs(1));
    let delivery = delivery.attachment(attachment(&good, "good")).finalize();
    let pickup = crate::protocols::message_pickup::MessagePickup {};
    let began = Instant::now();
    let read = pickup
        ._handle_delivery(&to.atm, &to.profile, &delivery)
        .await;
    let read: Vec<String> = read.unwrap().into_iter().map(|(m, _)| m.id).collect();
    assert_eq!(read, ["good"]);
    assert!(began.elapsed() <= Duration::from_secs(21));
    #[cfg(feature = "tsp")]
    {
        let frames = pickup._handle_delivery_frames(&to.atm, &delivery).await;
        let ids: Vec<String> = frames.unwrap().into_iter().map(|(_, id)| id).collect();
        assert_eq!(ids, ["good"], "none is to be acknowledged unread");
    }
}
