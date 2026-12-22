use crate::{
    ATM,
    errors::{ATMError, check_response},
    messages::{GetMessagesRequest, known::MessageType},
    profiles::ATMProfile,
};
use affinidi_messaging_didcomm::message::Message;
use serde_json::Value;
use sha256::digest;
use std::{sync::Arc, time::Duration};
use tokio::sync::oneshot;
use tracing::debug;
use websockets::websocket::WebSocketCommands;

pub mod websockets;

/// WebSocketSendResponse is the response from sending a message over a WebSocket connection
/// message_digest is sha256 digest of the message sent
/// bytes_sent is the number of bytes sent
/// message_id is the id of the message sent
#[derive(Debug)]
pub struct WebSocketSendResponse {
    pub message_digest: String,
    pub bytes_sent: u32,
    pub message_id: String,
}

/// SendMessageResponse is the response from sending a message
/// Allows for returning the response from the API or the WebSocket
/// - RestAPI: The response from the API (JSON Value response)
/// - Message: The response from the WebSocket (DIDComm Message)
/// - EmptyResponse: No response was received or expected
#[derive(Debug)]
pub enum SendMessageResponse {
    RestAPI(Value),
    Message(Box<Message>),
    EmptyResponse,
}

/// The ids of the messages the mediator stored for `recipient` while
/// answering a REST send: the `Stored` list in the POST's answer.
fn stored_reply_ids(answer: &SendMessageResponse, recipient: &str) -> Vec<String> {
    let SendMessageResponse::RestAPI(body) = answer else {
        return Vec::new();
    };
    body.pointer("/data/Stored/messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let entry = entry.as_array()?;
            let to = entry.first()?.as_str()?;
            let id = entry.get(1)?.as_str()?;
            (to == recipient).then(|| id.to_string())
        })
        .collect()
}

/// How long [`ATM::send_message`] waits for the websocket transport to confirm
/// that a frame was written (or refused) before giving up with an error.
///
/// The transport bounds each write itself, but it runs one command at a time,
/// and a command can queue behind a connect attempt or an inbound unpack. This
/// keeps the caller from waiting on it without limit. A frame whose caller has
/// given up is not written afterwards: the transport checks before writing, so
/// a timed-out send was not transmitted (R1.1).
pub const SEND_CONFIRM_TIMEOUT: Duration = Duration::from_secs(30);

impl ATM {
    /// Send a message to a mediator based on a given profile
    /// - profile: The profile to connect to the mediator with
    /// - message: The message to send (already packed as a DIDComm message)
    /// - msg_id: The ID of the message (used for message response pickup)
    /// - wait_for_response: Whether to wait for a message response from the mediator
    /// - auto_delete: Whether to delete the message response after receiving it,
    ///   on both the websocket and the REST path.
    ///   NOTE: If set to false, then you must delete the message elsewhere
    ///
    /// Over the websocket the reply is waited for up to
    /// [`DEFAULT_RESPONSE_WAIT`](crate::protocols::message_pickup::DEFAULT_RESPONSE_WAIT);
    /// use [`send_message_with_timeout`](Self::send_message_with_timeout) to
    /// choose.
    ///
    /// Returns: If wait_for_response is true, `Ok(SendMessageResponse::Message)`
    ///          with the response message from the mediator.
    ///          Else, once the message is sent, `Ok(SendMessageResponse::EmptyResponse)`
    ///          over the websocket or `Ok(SendMessageResponse::RestAPI(body))` over REST.
    ///          Else Err - Error sending message. A websocket send is `Ok` only
    ///          once the frame was written to the socket.
    pub async fn send_message(
        &self,
        profile: &Arc<ATMProfile>,
        message: &str,
        msg_id: &str,
        wait_for_response: bool,
        auto_delete: bool,
    ) -> Result<SendMessageResponse, ATMError> {
        self.send_message_with_timeout(
            profile,
            message,
            msg_id,
            wait_for_response,
            auto_delete,
            crate::protocols::message_pickup::DEFAULT_RESPONSE_WAIT,
        )
        .await
    }

    /// [`send_message`](Self::send_message), waiting up to `wait` for the
    /// reply when it arrives over the websocket. Over REST the reply is
    /// fetched at once and the configured request timeout applies instead.
    pub async fn send_message_with_timeout(
        &self,
        profile: &Arc<ATMProfile>,
        message: &str,
        msg_id: &str,
        wait_for_response: bool,
        auto_delete: bool,
        wait: Duration,
    ) -> Result<SendMessageResponse, ATMError> {
        self.send_message_inner(
            profile,
            message,
            msg_id,
            wait_for_response,
            auto_delete,
            auto_delete,
            wait,
        )
        .await
    }

    /// [`send_message`](Self::send_message), choosing separately whether a
    /// reply is deleted when it arrives on the websocket (`ws_reply_delete`)
    /// and when it is fetched over REST (`auto_delete`). A reply the mediator
    /// never stores (the answer to `messaging/mux/ack`) must not be deleted on
    /// the websocket, or each ack would queue a delete for an id that was
    /// never there.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_message_inner(
        &self,
        profile: &Arc<ATMProfile>,
        message: &str,
        msg_id: &str,
        wait_for_response: bool,
        auto_delete: bool,
        ws_reply_delete: bool,
        wait: Duration,
    ) -> Result<SendMessageResponse, ATMError> {
        let Some(mediator) = &*profile.inner.mediator else {
            return Err(ATMError::ConfigError(
                "No Mediator is configured for this Profile".to_string(),
            ));
        };

        if let Some(channel) = mediator.ws_channel_tx.read().await.clone() {
            // Register interest in the reply BEFORE transmitting. The websocket
            // task offers each inbound message to a registered reply first and
            // to a pending `live_stream_next` only after, so registering first
            // closes the window in which a fast reply was handed to a concurrent
            // live-stream reader instead and this call timed out (R1.7).
            let pickup = crate::protocols::message_pickup::MessagePickup::default();
            let reply = if wait_for_response {
                Some(pickup.live_stream_register(profile, msg_id).await?)
            } else {
                None
            };

            // Send to the WS_Connection task for this profile
            debug!(
                "Profile ({}): Sending message to WebSocket Connection Handler",
                profile.inner.alias
            );

            // R1.1: await the ACTUAL write result. A frame dropped during a
            // reconnect (socket `None`) or a failed socket write now surfaces as
            // an error instead of a false `Ok(EmptyResponse)`. This is the
            // behaviour change every downstream "delivered" log was built on.
            //
            // Bounded: queueing the command and waiting for its confirmation
            // together take at most `SEND_CONFIRM_TIMEOUT`. When that runs out
            // the transport sees this side's receiver gone and does not write
            // the frame, so the error is truthful.
            let written = tokio::time::timeout(SEND_CONFIRM_TIMEOUT, async {
                let (reply_tx, reply_rx) = oneshot::channel();
                channel
                    .send(WebSocketCommands::SendMessage(message.to_owned(), reply_tx))
                    .await
                    .map_err(|err| {
                        ATMError::TransportError(format!(
                            "Could not send websocket message: {err:?}"
                        ))
                    })?;
                match reply_rx.await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(reason)) => Err(ATMError::TransportError(format!(
                        "WebSocket message not transmitted: {reason}"
                    ))),
                    Err(_) => Err(ATMError::TransportError(
                        "WebSocket task ended before confirming the send".to_string(),
                    )),
                }
            })
            .await
            .unwrap_or_else(|_| {
                Err(ATMError::TransportError(format!(
                    "WebSocket transport did not take the message within \
                     {SEND_CONFIRM_TIMEOUT:?}; not transmitted"
                )))
            });
            if let Err(e) = written {
                // Nothing was sent, so no reply will come: drop the registration.
                if reply.is_some() {
                    let _ = channel
                        .send(WebSocketCommands::CancelGetMessage(msg_id.to_string()))
                        .await;
                }
                return Err(e);
            }

            debug!(
                "Profile ({}): WebSocket message written to socket",
                profile.inner.alias
            );

            if let Some((ws_channel, rx)) = reply {
                let response = pickup
                    .live_stream_await(
                        self,
                        profile,
                        msg_id,
                        ws_channel,
                        rx,
                        Some(wait),
                        ws_reply_delete,
                    )
                    .await?;

                if let Some((message, _)) = response {
                    let type_ = message.typ.parse::<MessageType>()?;
                    if let MessageType::ProblemReport = type_ {
                        Err(ATMError::from_problem_report(&message))
                    } else {
                        Ok(SendMessageResponse::Message(Box::new(message)))
                    }
                } else {
                    Err(ATMError::MsgSendError("No response from API".into()))
                }
            } else {
                Ok(SendMessageResponse::EmptyResponse)
            }
        } else {
            debug!("Profile ({}): Sending message to API", profile.inner.alias);
            // Send HTTP message
            let a = self.send_didcomm_message(profile, message, true).await?;

            debug!("Response: {:#?}", a);

            if wait_for_response {
                // The mediator stores its reply and names it in the POST's
                // answer; fetch that. Only when the answer names none for
                // this profile is the request's own digest asked for, as
                // before.
                let (profile_did, _) = profile.dids()?;
                let mut message_ids = stored_reply_ids(&a, profile_did);
                if message_ids.is_empty() {
                    message_ids.push(digest(message));
                }
                let response = self
                    .get_messages(
                        profile,
                        &GetMessagesRequest {
                            message_ids,
                            delete: auto_delete,
                        },
                    )
                    .await?;

                if let Some(first) = response.success.first() {
                    if let Some(msg) = &first.msg {
                        let (unpacked, _) = self.unpack(msg).await?;
                        if let Ok(MessageType::ProblemReport) = unpacked.typ.parse::<MessageType>()
                        {
                            return Err(ATMError::from_problem_report(&unpacked));
                        }
                        Ok(SendMessageResponse::Message(Box::new(unpacked)))
                    } else {
                        Err(ATMError::MsgReceiveError(
                            "Received message response, but no actual message".into(),
                        ))
                    }
                } else {
                    Err(ATMError::MsgReceiveError(
                        "No Message retrieved from Mediator".into(),
                    ))
                }
            } else {
                Ok(a)
            }
        }
    }

    /// Takes a packed message, wraps it in a forward envelope and sends it to the target DID
    /// - profile: The profile to send the message from
    /// - anonymous: Whether to send the message anonymously
    /// - message: The packed message to send
    /// - msg_id: The ID of the message (used for message response pickup), if None, then the forwarded message ID is used
    /// - target_did: The DID of the target agent (this is where the message will be sent - typically a mediator)
    /// - next_did: The DID of the next agent to forward the message to
    /// - expires_time: The time at which the message expires if not delivered
    /// - delay_milli: The time to wait before delivering the message
    ///   NOTE: If negative, picks a random delay between 0 and the absolute value
    /// - wait_for_response: Whether to wait for a message response from the mediator
    ///
    /// When `next_did` is `target_did` itself, `message` is sent to it as is: a
    /// mediator refuses a forward whose next hop is its own DID. `expires_time`
    /// and `delay_milli` belong to the forward, so they do not apply then.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_and_send_message(
        &self,
        profile: &Arc<ATMProfile>,
        anonymous: bool,
        message: &str,
        msg_id: Option<&str>,
        target_did: &str,
        next_did: &str,
        expires_time: Option<u64>,
        delay_milli: Option<i64>,
        wait_for_response: bool,
    ) -> Result<SendMessageResponse, ATMError> {
        let (frame_id, frame) = self
            .forward_frame(
                profile,
                anonymous,
                message,
                target_did,
                next_did,
                expires_time,
                delay_milli,
            )
            .await?;
        let msg_id = msg_id.unwrap_or(&frame_id);

        self.send_message(profile, &frame, msg_id, wait_for_response, true)
            .await
    }

    /// The frame to hand `target_did`, and its id: `message` wrapped in a
    /// `forward` to `next_did`, or `message` itself when both are the same DID.
    #[allow(clippy::too_many_arguments)]
    async fn forward_frame(
        &self,
        profile: &Arc<ATMProfile>,
        anonymous: bool,
        message: &str,
        target_did: &str,
        next_did: &str,
        expires_time: Option<u64>,
        delay_milli: Option<i64>,
    ) -> Result<(String, String), ATMError> {
        if affinidi_did_common::scid::same_reference(next_did, target_did) {
            return Ok((uuid::Uuid::new_v4().to_string(), message.to_owned()));
        }
        self.routing()
            .forward_message(
                profile,
                anonymous,
                message,
                target_did,
                next_did,
                expires_time,
                delay_milli,
            )
            .await
    }

    /// Sends `packed`, already encrypted to `recipient`, by way of the
    /// profile's own mediator, without waiting for a reply.
    pub(crate) async fn send_via_own_mediator(
        &self,
        profile: &Arc<ATMProfile>,
        packed: String,
        msg_id: &str,
        recipient: &str,
    ) -> Result<SendMessageResponse, ATMError> {
        let (_, mediator_did) = profile.dids()?;
        self.forward_and_send_message(
            profile,
            false,
            &packed,
            Some(msg_id),
            mediator_did,
            recipient,
            None,
            None,
            false,
        )
        .await
    }

    /// send_didcomm_message
    /// - msg: Packed DIDComm message that we want to send
    /// - return_response: Whether to return the response from the API
    pub(crate) async fn send_didcomm_message(
        &self,
        profile: &Arc<ATMProfile>,
        message: &str,
        return_response: bool,
    ) -> Result<SendMessageResponse, ATMError> {
        let mediator_url = {
            let url = profile.get_mediator_rest_endpoint();
            if let Some(url) = url {
                url
            } else {
                return Err(ATMError::MsgSendError(
                    "Profile is missing a valid mediator URL".into(),
                ));
            }
        };

        let (profile_did, mediator_did) = profile.dids()?;
        // Check if authenticated
        let tokens = self
            .get_tdk()
            .authentication()
            .authenticate(profile_did.to_string(), mediator_did.to_string(), 3, None)
            .await?;

        let msg = message.to_owned();

        let res = self
            .rest_request(reqwest::Method::POST, [&mediator_url, "/inbound"].concat())
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", tokens.access_token))
            .body(msg)
            .send()
            .await
            .map_err(|e| ATMError::TransportError(format!("Could not send message: {e:?}")))?;

        debug!("API response: status({})", res.status());
        let body = check_response("send DIDComm message", res).await?;
        debug!("body =\n{}", body);
        let http_response: Value = if return_response {
            serde_json::from_str(&body)
                .map_err(|e| ATMError::TransportError(format!("Couldn't parse response: {e:?}")))?
        } else {
            Value::Null
        };

        Ok(SendMessageResponse::RestAPI(http_response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ATMConfig;
    use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose};
    use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
    use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};
    use serde_json::json;

    /// A did:peer with an X25519 key-agreement key, and that key's secret.
    fn peer() -> (String, Secret) {
        let mut key = Secret::generate_x25519(None, None).unwrap();
        let create = PeerCreateKey::from_multibase(
            PeerKeyPurpose::Encryption,
            key.get_public_keymultibase().unwrap(),
        );
        let did = DID::generate_peer(&[create], None).unwrap().0.to_string();
        key.id = format!("{did}#key-1");
        (did, key)
    }

    async fn atm_with(keys: Vec<Secret>, unpack_forwards: bool) -> ATM {
        let tdk = TDKSharedState::new(TDKConfig::headless().unwrap())
            .await
            .unwrap();
        for key in keys {
            tdk.secrets_resolver().insert(key).await;
        }
        let config = ATMConfig::builder()
            .with_unpack_forwards(unpack_forwards)
            .build()
            .unwrap();
        ATM::new(config, Arc::new(tdk)).await.unwrap()
    }

    /// A message for the profile's own mediator goes to it directly, as the
    /// mediator refuses a forward to itself; any other recipient is still
    /// reached through a forward (#1265).
    #[tokio::test]
    async fn only_a_message_for_another_recipient_is_forwarded() {
        let (me, my_key) = peer();
        let (mediator, mediator_key) = peer();
        let (other, _) = peer();
        // One ATM holds both keys, so it can open what the mediator receives.
        let atm = atm_with(vec![my_key, mediator_key], false).await;
        let profile = Arc::new(ATMProfile::new(&atm, None, me.clone(), None).await.unwrap());
        for (recipient, forwarded) in [(&mediator, false), (&other, true)] {
            let message = Message::build("m-1", "example/v1", json!({}))
                .from(me.clone())
                .to(recipient.clone())
                .finalize();
            let (packed, _) = atm
                .pack_encrypted(&message, recipient, Some(&me), None)
                .await
                .unwrap();
            let (_, frame) = atm
                .forward_frame(&profile, false, &packed, &mediator, recipient, None, None)
                .await
                .unwrap();
            let (received, _) = atm.unpack(&frame).await.unwrap();
            if forwarded {
                assert_eq!(received.typ, "https://didcomm.org/routing/2.0/forward");
                assert_eq!(received.body["next"], recipient.as_str());
            } else {
                assert_eq!(received.typ, "example/v1");
            }
        }
    }

    /// `unpack` opens a forward `forward_message` built, whatever the length of
    /// the message inside: its base64 is unpadded, so three consecutive
    /// lengths cover every padding.
    #[tokio::test]
    async fn a_forward_the_sdk_built_unpacks_at_every_length() {
        let (me, my_key) = peer();
        let atm = atm_with(vec![my_key], true).await;
        let profile = Arc::new(ATMProfile::new(&atm, None, me.clone(), None).await.unwrap());
        // Authcrypted base64url grows unevenly, so take one packed message and
        // pad its JSON with whitespace to reach each length.
        let message = Message::build("m-1", "example/v1", json!({}))
            .from(me.clone())
            .to(me.clone())
            .finalize();
        let (packed, _) = atm
            .pack_encrypted(&message, &me, Some(&me), None)
            .await
            .unwrap();
        for extra in 0..3 {
            let inner = format!("{packed}{}", " ".repeat(extra));
            let (_, forward) = atm
                .routing()
                .forward_message(&profile, false, &inner, &me, &me, None, None)
                .await
                .unwrap();
            let (received, _) = atm
                .unpack(&forward)
                .await
                .unwrap_or_else(|e| panic!("length {}: {e}", inner.len()));
            assert_eq!(received.id, "m-1");
        }
    }

    #[test]
    fn a_rest_reply_is_fetched_by_the_id_the_mediator_stored_it_under() {
        let answer = SendMessageResponse::RestAPI(json!({
            "data": { "Stored": {
                "errors": [],
                "messages": [["did:example:other", "1111"], ["did:example:me", "2222"]],
            }},
            "httpCode": 200,
        }));
        assert_eq!(stored_reply_ids(&answer, "did:example:me"), vec!["2222"]);
        assert!(stored_reply_ids(&answer, "did:example:nobody").is_empty());
        assert!(stored_reply_ids(&SendMessageResponse::EmptyResponse, "did:example:me").is_empty());
        let not_stored = SendMessageResponse::RestAPI(json!({ "data": { "Ephemeral": "x" } }));
        assert!(stored_reply_ids(&not_stored, "did:example:me").is_empty());
    }
}
