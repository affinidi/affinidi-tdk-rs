/*!
 * The request for live delivery on a socket, and when to repeat it.
 *
 * A mediator pushes messages to a socket only once live delivery is turned on
 * for it. The transport asks for that on connect, and the mediator answers with
 * a Message Pickup 3.0 `status` threaded to the request, or refuses with a
 * problem report. Neither used to be looked at: after a refusal the socket was
 * up, answered pings and never delivered anything.
 *
 * Only the `status` settles a request. A refusal needs no handling of its own:
 * it may not even name the request (the mediator could not open it), and to ask
 * again after a while is right for a refusal and for silence alike.
 *
 * Kept free of the socket so the rules are unit-testable; the transport task
 * (`websocket.rs`) owns the state and acts on it.
 */

use std::{collections::VecDeque, time::Duration};

use affinidi_messaging_didcomm::message::Message;
use serde_json::Value;
use tokio::time::Instant;

/// How long the first request waits for its answer before it is repeated.
/// Doubled for each further one, up to [`LONGEST_WAIT`].
pub(crate) const FIRST_WAIT: Duration = Duration::from_secs(2);

/// The longest time between two requests.
pub(crate) const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// How many of the latest requests an answer may name.
const REMEMBERED: usize = 8;

/// An unconfirmed request for live delivery, if there is one.
#[derive(Debug, Default)]
pub(crate) struct LiveRequest(Option<Open>);

#[derive(Debug)]
struct Open {
    /// Message ids of the latest requests. Each is random and was sealed to the
    /// mediator, so whoever threads a message to one has read it.
    ids: VecDeque<String>,
    /// How many requests were sent.
    asked: u32,
    /// The wait that ends at `due`.
    wait: Duration,
    /// When to ask again.
    due: Instant,
}

impl Open {
    fn back_off(&mut self, now: Instant) {
        self.wait = (self.wait * 2).min(LONGEST_WAIT);
        self.due = now + self.wait;
    }
}

impl LiveRequest {
    /// A first request went out: on a new socket, or after live delivery was
    /// turned off. Replaces whatever was open.
    pub(crate) fn sent(&mut self, id: String, now: Instant) {
        self.0 = Some(Open {
            ids: VecDeque::from([id]),
            asked: 1,
            wait: FIRST_WAIT,
            due: now + FIRST_WAIT,
        });
    }

    /// The open request was repeated, as message `id`.
    pub(crate) fn sent_again(&mut self, id: String, now: Instant) {
        if let Some(open) = &mut self.0 {
            open.ids.push_back(id);
            while open.ids.len() > REMEMBERED {
                open.ids.pop_front();
            }
            open.asked = open.asked.saturating_add(1);
            open.back_off(now);
        }
    }

    /// The open request was due, and could not be repeated.
    pub(crate) fn not_sent(&mut self, now: Instant) {
        if let Some(open) = &mut self.0 {
            open.back_off(now);
        }
    }

    /// Nothing is asked for any more.
    pub(crate) fn clear(&mut self) {
        self.0 = None;
    }

    /// When to ask again. `None` when no request is open.
    pub(crate) fn due_at(&self) -> Option<Instant> {
        self.0.as_ref().map(|open| open.due)
    }

    /// How many requests were sent for the open one.
    pub(crate) fn asked(&self) -> u32 {
        self.0.as_ref().map_or(0, |open| open.asked)
    }

    /// Settle the open request if `status` (a pickup `status`) answers it, and
    /// return how many requests that took. One that says live delivery is off
    /// settles nothing.
    pub(crate) fn answered(&mut self, status: &Message) -> Option<u32> {
        let open = self.0.as_ref()?;
        let thid = status.thid.as_ref()?;
        if !open.ids.contains(thid)
            || status.body.get("live_delivery").and_then(Value::as_bool) == Some(false)
        {
            return None;
        }
        self.0.take().map(|open| open.asked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transports::websockets::resync::STATUS_TYPE;
    use serde_json::json;

    fn status(thid: Option<&str>, body: Value) -> Message {
        let msg = Message::build("s", STATUS_TYPE, body);
        match thid {
            Some(thid) => msg.thid(thid.to_string()),
            None => msg,
        }
        .finalize()
    }

    #[test]
    fn an_unanswered_request_is_repeated_ever_more_slowly() {
        let start = Instant::now();
        let mut request = LiveRequest::default();
        assert_eq!(request.due_at(), None);
        request.sent("0".into(), start);
        let mut now = start;
        let mut waits = Vec::new();
        for n in 1..=8 {
            let due = request.due_at().unwrap();
            waits.push((due - now).as_secs());
            now = due;
            if n % 2 == 0 {
                request.sent_again(n.to_string(), now);
            } else {
                request.not_sent(now);
            }
        }
        assert_eq!(waits, [2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(request.asked(), 5, "what was not sent was not asked");
    }

    #[test]
    fn a_new_socket_starts_over() {
        let now = Instant::now();
        let mut request = LiveRequest::default();
        request.sent("old".into(), now);
        request.sent_again("older".into(), now);
        request.sent("new".into(), now);
        assert_eq!(request.due_at(), Some(now + FIRST_WAIT));
        assert_eq!(
            request.answered(&status(Some("old"), json!({"live_delivery": true}))),
            None,
            "an answer on the last socket says nothing about this one"
        );
    }

    #[test]
    fn only_a_status_threaded_to_a_request_settles_it() {
        let now = Instant::now();
        let mut request = LiveRequest::default();
        request.sent("a".into(), now);
        request.sent_again("b".into(), now);
        let on = json!({"live_delivery": true});
        for no in [
            status(None, on.clone()),
            status(Some("other"), on.clone()),
            status(Some("b"), json!({"live_delivery": false})),
        ] {
            assert_eq!(request.answered(&no), None);
            assert!(request.due_at().is_some());
        }
        // A late answer to the first request counts as much.
        assert_eq!(request.answered(&status(Some("a"), on.clone())), Some(2));
        assert_eq!(request.due_at(), None);
        assert_eq!(request.answered(&status(Some("b"), on)), None);
    }

    #[test]
    fn the_remembered_ids_are_bounded() {
        let now = Instant::now();
        let mut request = LiveRequest::default();
        request.sent("0".into(), now);
        for n in 1..100 {
            request.sent_again(n.to_string(), now);
        }
        assert_eq!(request.0.as_ref().unwrap().ids.len(), REMEMBERED);
    }
}
