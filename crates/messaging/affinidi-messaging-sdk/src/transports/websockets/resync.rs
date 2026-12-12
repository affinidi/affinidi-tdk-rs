/*!
 * The mediator's **resync signal**, and the rules the websocket transport
 * follows when it gets one.
 *
 * A mediator (affinidi-messaging-mediator 0.52 onward) that cannot queue a live
 * push to a connected socket keeps the message in the recipient's inbox and
 * sends the socket an unsolicited Message Pickup 3.0 `status` from its own DID:
 * `{recipient_did, message_count, live_delivery}`, authcrypted, no `thid`, at
 * most one every 5 s. Nothing else ever pushes that message again: the
 * mediator redelivers the stored inbox only when live delivery turns *on*, and
 * a live-delivery `true` on a socket that is already live is ignored. Until
 * this module, the SDK only consumed statuses threaded to its own probes, so
 * the signal reached the application, which (almost always) dropped it, and
 * the missed message waited for the next reconnect.
 *
 * Kept free of the socket so the rules are unit-testable; the transport task
 * (`websocket.rs`) owns the state and acts on it.
 */

use std::time::Duration;

use affinidi_messaging_didcomm::message::Message;
use serde_json::Value;
use tokio::time::Instant;

use crate::messages::compat::UnpackMetadata;

/// The Message Pickup 3.0 `status` type.
pub(crate) const STATUS_TYPE: &str = "https://didcomm.org/messagepickup/3.0/status";

/// The least time between two redeliveries the transport asks for on the
/// resync signal.
///
/// A redelivery re-pushes the whole stored inbox, and the mediator raises the
/// signal again whenever a push (a redelivered one included) cannot be queued,
/// so on a congested socket the two could otherwise chase each other. Matches
/// the mediator's own floor between signals (`MIN_RESYNC_INTERVAL`).
pub(crate) const RESYNC_MIN_INTERVAL: Duration = Duration::from_secs(5);

/// Whether an unpacked inbound message is the mediator's resync signal.
///
/// Inbound messages are untrusted, so all of these must hold; anything else is
/// left alone (and reaches the application as before):
///
/// - the type is [`STATUS_TYPE`] and there is no `thid`. A threaded status
///   answers a request of ours (a probe, a status request, a live-delivery
///   change); acting on one would answer our own redelivery request with
///   another.
/// - the sender the transport **authenticated** is `mediator_did`, the
///   mediator this profile is connected to: authcrypt, with the encrypting key
///   one of the mediator's (compared as a DID, without the key fragment). The
///   plaintext `from` is not evidence. Anonymous, plaintext or signed-only
///   statuses, and statuses from anyone else, are not the mediator speaking.
/// - `message_count` is a number above zero.
/// - `recipient_did`, if present, is `own_did`. On a mux connection the
///   mediator reports members' inboxes to the principal as well; those say
///   nothing about this profile's own live stream.
///
/// Even then it is only a hint: the count is not trusted beyond "go and look",
/// and looking is a redelivery the mediator bounds and paces itself.
pub(crate) fn is_resync_signal(
    message: &Message,
    meta: &UnpackMetadata,
    own_did: &str,
    mediator_did: &str,
) -> bool {
    if message.typ != STATUS_TYPE || message.thid.is_some() {
        return false;
    }
    let from_mediator = meta.authenticated
        && meta
            .encrypted_from_kid
            .as_deref()
            .is_some_and(|kid| kid.split('#').next() == Some(mediator_did));
    if !from_mediator {
        return false;
    }
    let waiting = message
        .body
        .get("message_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if waiting == 0 {
        return false;
    }
    match message.body.get("recipient_did") {
        None | Some(Value::Null) => true,
        Some(Value::String(did)) => did == own_did,
        Some(_) => false,
    }
}

/// Redelivery owed on the resync signal: a flag, not a queue, so any number of
/// signals before the transport acts are one redelivery.
#[derive(Debug, Default)]
pub(crate) struct Resync {
    /// A signal arrived and has not been acted on yet.
    owed: bool,
    /// When the transport last asked for a redelivery on the signal.
    last: Option<Instant>,
}

impl Resync {
    /// Record a signal. Folded into any redelivery already owed.
    pub(crate) fn raise(&mut self) {
        self.owed = true;
    }

    /// Forget an owed redelivery: the socket it was for is gone, and the
    /// reconnect's own live-delivery change redelivers the inbox.
    pub(crate) fn clear(&mut self) {
        self.owed = false;
    }

    /// Whether a redelivery is owed.
    #[cfg(test)]
    pub(crate) fn is_owed(&self) -> bool {
        self.owed
    }

    /// When the owed redelivery may go: at once, or [`RESYNC_MIN_INTERVAL`]
    /// after the last one. `None` when nothing is owed.
    pub(crate) fn due_at(&self, now: Instant) -> Option<Instant> {
        if !self.owed {
            return None;
        }
        Some(match self.last {
            Some(last) => (last + RESYNC_MIN_INTERVAL).max(now),
            None => now,
        })
    }

    /// Take the owed redelivery if it is due at `now`, recording `now` as the
    /// last one. Signals that arrive after this are owed afresh.
    pub(crate) fn take(&mut self, now: Instant) -> bool {
        match self.due_at(now) {
            Some(due) if due <= now => {
                self.owed = false;
                self.last = Some(now);
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MEDIATOR: &str = "did:peer:2.mediator";
    const ME: &str = "did:peer:2.me";

    fn status(thid: Option<&str>, body: Value) -> Message {
        let mut msg = Message::build("s".to_string(), STATUS_TYPE.to_string(), body)
            .from(MEDIATOR.to_string())
            .to(ME.to_string());
        if let Some(thid) = thid {
            msg = msg.thid(thid.to_string());
        }
        msg.finalize()
    }

    fn authcrypted_by(kid: &str) -> UnpackMetadata {
        UnpackMetadata {
            encrypted: true,
            authenticated: true,
            encrypted_from_kid: Some(kid.to_string()),
            ..UnpackMetadata::default()
        }
    }

    fn mediator() -> UnpackMetadata {
        authcrypted_by(&format!("{MEDIATOR}#key-2"))
    }

    fn signal(msg: &Message, meta: &UnpackMetadata) -> bool {
        is_resync_signal(msg, meta, ME, MEDIATOR)
    }

    #[test]
    fn the_mediators_unsolicited_status_with_messages_waiting_is_a_signal() {
        // What mediator 0.52+ sends after a dropped live push.
        let msg = status(
            None,
            json!({"recipient_did": ME, "message_count": 1, "live_delivery": true}),
        );
        assert!(signal(&msg, &mediator()));
        assert!(
            signal(&msg, &authcrypted_by(MEDIATOR)),
            "a kid without a fragment is still the mediator's"
        );
        assert!(
            signal(&status(None, json!({"message_count": 3})), &mediator()),
            "a status that names no inbox is about this socket's own"
        );
        assert!(signal(
            &status(None, json!({"recipient_did": null, "message_count": 3})),
            &mediator()
        ));
    }

    #[test]
    fn only_a_status_the_mediator_authenticated_is_a_signal() {
        let msg = status(None, json!({"recipient_did": ME, "message_count": 1}));
        assert!(
            !signal(&msg, &UnpackMetadata::default()),
            "plaintext naming the mediator in `from`"
        );
        let anon = UnpackMetadata {
            encrypted: true,
            anonymous_sender: true,
            ..UnpackMetadata::default()
        };
        assert!(!signal(&msg, &anon), "anoncrypt");
        let mut unauthenticated = mediator();
        unauthenticated.authenticated = false;
        assert!(
            !signal(&msg, &unauthenticated),
            "a kid that was not authenticated"
        );
        assert!(
            !signal(&msg, &authcrypted_by("did:peer:2.someone#key-2")),
            "a peer"
        );
        assert!(
            !signal(&msg, &authcrypted_by("did:peer:2.mediatorx#key-2")),
            "a DID the mediator's is a prefix of"
        );
        assert!(
            !is_resync_signal(&msg, &mediator(), ME, "did:peer:2.other-mediator"),
            "a mediator this profile is not connected to"
        );
    }

    #[test]
    fn a_threaded_empty_or_foreign_status_is_not_a_signal() {
        assert!(
            !signal(
                &status(
                    Some("our-request"),
                    json!({"recipient_did": ME, "message_count": 1})
                ),
                &mediator()
            ),
            "an answer to a request of ours, a live-delivery change included"
        );
        for body in [
            json!({"recipient_did": ME, "message_count": 0}),
            json!({"recipient_did": ME}),
            json!({"recipient_did": ME, "message_count": "5"}),
            json!({"recipient_did": ME, "message_count": -1}),
            json!({"recipient_did": ME, "message_count": 1.5}),
            json!({"recipient_did": "did:peer:2.member", "message_count": 1}),
            json!({"recipient_did": 7, "message_count": 1}),
            json!([1]),
            json!(null),
        ] {
            assert!(!signal(&status(None, body.clone()), &mediator()), "{body}");
        }
        let mut other_type = status(None, json!({"message_count": 1}));
        other_type.typ = "https://didcomm.org/messagepickup/3.0/status-request".to_string();
        assert!(!signal(&other_type, &mediator()));
    }

    #[test]
    fn many_signals_are_one_redelivery() {
        let now = Instant::now();
        let mut resync = Resync::default();
        assert_eq!(resync.due_at(now), None, "nothing owed at first");
        assert!(!resync.take(now));
        for _ in 0..50 {
            resync.raise();
        }
        assert_eq!(resync.due_at(now), Some(now), "the first one goes at once");
        assert!(resync.take(now), "fifty signals are one redelivery");
        assert!(!resync.take(now));
        assert!(!resync.is_owed());
    }

    #[test]
    fn redeliveries_are_at_least_the_floor_apart() {
        let start = Instant::now();
        let mut resync = Resync::default();
        resync.raise();
        assert!(resync.take(start));

        let soon = start + Duration::from_secs(1);
        resync.raise();
        resync.raise();
        assert_eq!(resync.due_at(soon), Some(start + RESYNC_MIN_INTERVAL));
        assert!(!resync.take(soon), "not before the floor");
        assert!(resync.is_owed(), "and still owed, not lost");

        let later = start + RESYNC_MIN_INTERVAL;
        assert_eq!(resync.due_at(later), Some(later));
        assert!(resync.take(later));
        assert!(!resync.is_owed());

        // Long after the last, a new signal goes at once.
        let much_later = later + Duration::from_secs(60);
        resync.raise();
        assert_eq!(resync.due_at(much_later), Some(much_later));
    }

    #[test]
    fn clearing_forgets_an_owed_redelivery() {
        let now = Instant::now();
        let mut resync = Resync::default();
        resync.raise();
        resync.clear();
        assert_eq!(resync.due_at(now), None);
        assert!(!resync.take(now));
    }
}
