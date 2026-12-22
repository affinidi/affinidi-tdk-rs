use std::sync::Arc;

use affinidi_messaging_didcomm::Message;
use affinidi_messaging_sdk::ATM;
use affinidi_messaging_sdk::errors::ATMError;
use affinidi_messaging_sdk::profiles::ATMProfile;
use serde_json::Value;
use tracing::{trace, warn};

use crate::error::{DIDCommServiceError, TransportError};
use crate::handler::HandlerContext;
use crate::problem_report::{ProblemReport, ServiceProblemReport};
use crate::utils::new_message_id;

pub const PROBLEM_REPORT_TYPE: &str = "https://didcomm.org/report-problem/2.0/problem-report";

/// Whether `message_type` is a DIDComm problem report, of any
/// `report-problem` protocol version.
pub fn is_problem_report_type(message_type: &str) -> bool {
    message_type
        .strip_prefix("https://didcomm.org/report-problem/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, name)| name == "problem-report")
}

pub fn build_response(
    ctx: &HandlerContext,
    response_type: String,
    body: Value,
) -> Result<Message, DIDCommServiceError> {
    let sender = ctx
        .sender_did
        .as_deref()
        .ok_or(TransportError::MissingSenderDid)?;

    let mut builder = Message::build(new_message_id(), response_type, body)
        .from(ctx.profile.inner.did.clone())
        .to(sender.to_string())
        .thid(ctx.thread_id.clone());

    if let Some(ref parent_id) = ctx.parent_thread_id {
        builder = builder.header("pthid".into(), Value::String(parent_id.clone()));
    }

    Ok(builder.finalize())
}

/// Builds a problem report addressed to the message's sender.
///
/// Do not use this, or [`send_problem_report`], to answer a message that is
/// itself a problem report (see [`is_problem_report_type`]): two services
/// that do so can keep a pair of reports going. Replies returned from a
/// handler are checked for this by the listener; these functions are not,
/// because [`HandlerContext`] does not carry the inbound message type.
pub fn build_problem_report(
    ctx: &HandlerContext,
    report: &ProblemReport,
) -> Result<Message, DIDCommServiceError> {
    build_response(ctx, PROBLEM_REPORT_TYPE.to_string(), report.to_body())
}

pub async fn send_response(
    ctx: &HandlerContext,
    message: Message,
) -> Result<(), DIDCommServiceError> {
    let message_id = message.id.clone();
    let recipient = ctx
        .sender_did
        .as_deref()
        .ok_or(TransportError::MissingSenderDid)?;

    // Signed only when the listener asks (`ListenerConfig::sign_messages`).
    let sign_by = ctx.sign_messages.then_some(ctx.profile.inner.did.as_str());
    let (packed_msg, _) = ctx
        .atm
        .pack_encrypted(&message, recipient, Some(&ctx.profile.inner.did), sign_by)
        .await?;

    let mediator_did = ctx
        .profile
        .to_tdk_profile()
        .mediator
        .ok_or_else(|| DIDCommServiceError::MissingMediator(ctx.profile.inner.alias.clone()))?;

    let sending_result = send_via_mediator(
        &ctx.atm,
        &ctx.profile,
        &mediator_did,
        recipient,
        packed_msg,
        &message_id,
    )
    .await;

    if let Err(sending_error) = sending_result {
        warn!(profile = %ctx.profile.inner.alias, error = ?sending_error, "Failed to send response");
        return Err(TransportError::Send(sending_error).into());
    }

    trace!(profile = %ctx.profile.inner.alias, "Response sent successfully");
    Ok(())
}

/// Sends `packed`, already encrypted to `recipient`, over the profile's
/// connection to `mediator_did`.
async fn send_via_mediator(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    mediator_did: &str,
    recipient: &str,
    packed: String,
    message_id: &str,
) -> Result<(), ATMError> {
    let frame = mediator_frame(atm, profile, mediator_did, recipient, packed).await?;
    atm.send_message(profile, &frame, message_id, false, true)
        .await?;
    Ok(())
}

/// The frame to hand the profile's mediator: `packed` wrapped in a `forward`
/// to `recipient`, or `packed` itself when `recipient` is that mediator. A
/// mediator refuses a forward whose next hop is its own DID (#1265).
async fn mediator_frame(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    mediator_did: &str,
    recipient: &str,
    packed: String,
) -> Result<String, ATMError> {
    if affinidi_did_common::scid::same_reference(recipient, mediator_did) {
        return Ok(packed);
    }
    let (_, forward) = atm
        .routing()
        .forward_message(profile, false, &packed, mediator_did, recipient, None, None)
        .await?;
    Ok(forward)
}

/// Builds and sends a problem report to the message's sender. See
/// [`build_problem_report`]: not for answering a problem report.
pub async fn send_problem_report(
    ctx: &HandlerContext,
    report: &ProblemReport,
) -> Result<(), DIDCommServiceError> {
    let message = build_problem_report(ctx, report)?;
    send_response(ctx, message).await
}

/// Send a proactive (unsolicited) DIDComm message through an ATM connection.
///
/// Unlike [`send_response`] which derives the recipient from the handler
/// context, this takes an explicit recipient DID and uses the profile's DID
/// as the sender for encryption.
///
/// **Important:** The message is always encrypted using the profile's DID as
/// the sender, regardless of what `message.from` is set to. If `message.from`
/// differs from the profile's DID, recipients will see a mismatch between the
/// plaintext `from` header and the authenticated sender from the encryption
/// layer, and will likely reject the message. Callers should ensure
/// `message.from` matches the profile's DID (or is left unset).
pub(crate) async fn send_message(
    atm: &ATM,
    profile: &Arc<ATMProfile>,
    message: Message,
    recipient_did: &str,
    sign_messages: bool,
) -> Result<(), DIDCommServiceError> {
    let sender_did = &profile.inner.did;
    let message_id = message.id.clone();

    if let Some(ref from) = message.from
        && !affinidi_did_common::scid::same_reference(from, sender_did)
    {
        warn!(
            profile = %profile.inner.alias,
            message_from = %from,
            profile_did = %sender_did,
            "message.from does not match the profile DID — \
             the message will be encrypted as the profile DID \
             and recipients will likely reject it"
        );
    }

    let (packed_msg, _) = atm
        .pack_encrypted(
            &message,
            recipient_did,
            Some(sender_did),
            sign_messages.then_some(sender_did.as_str()),
        )
        .await?;

    let mediator_did = profile
        .to_tdk_profile()
        .mediator
        .ok_or_else(|| DIDCommServiceError::MissingMediator(profile.inner.alias.clone()))?;

    let sending_result = send_via_mediator(
        atm,
        profile,
        &mediator_did,
        recipient_did,
        packed_msg,
        &message_id,
    )
    .await;

    if let Err(sending_error) = sending_result {
        warn!(profile = %profile.inner.alias, error = ?sending_error, "Failed to send message");
        return Err(TransportError::Send(sending_error).into());
    }

    trace!(profile = %profile.inner.alias, "Message sent successfully");
    Ok(())
}

#[cfg(test)]
mod tests {
    use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose};
    use affinidi_messaging_sdk::config::ATMConfig;
    use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
    use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};

    use super::*;

    #[test]
    fn problem_report_types_are_recognised_by_protocol_and_name() {
        assert!(is_problem_report_type(PROBLEM_REPORT_TYPE));
        assert!(is_problem_report_type(
            "https://didcomm.org/report-problem/1.0/problem-report"
        ));
        assert!(!is_problem_report_type(
            "https://didcomm.org/report-problem/2.0/other"
        ));
        assert!(!is_problem_report_type(
            "https://example.com/report-problem/2.0/problem-report"
        ));
        assert!(!is_problem_report_type(
            "https://didcomm.org/trust-ping/2.0/ping"
        ));
    }

    // A did:peer with an Ed25519 signing key and an X25519 key-agreement
    // key; returns the DID and its key-agreement secret only.
    fn peer() -> (String, Secret) {
        let ed25519 = Secret::generate_ed25519(None, None);
        let mut x25519 = Secret::generate_x25519(None, None).unwrap();
        let keys = [
            PeerCreateKey::from_multibase(
                PeerKeyPurpose::Verification,
                ed25519.get_public_keymultibase().unwrap(),
            ),
            PeerCreateKey::from_multibase(
                PeerKeyPurpose::Encryption,
                x25519.get_public_keymultibase().unwrap(),
            ),
        ];
        let did = DID::generate_peer(&keys, None).unwrap().0.to_string();
        x25519.id = format!("{did}#key-2");
        (did, x25519)
    }

    /// `sign_messages` decides whether a reply is signed: off (the default),
    /// the reply is authcrypted only, so a profile with no signing secret
    /// packs it and fails later only for want of a mediator; on, the same
    /// profile fails at signing, before anything is sent.
    #[tokio::test]
    async fn sign_messages_decides_whether_a_reply_is_signed() {
        let (service, service_x25519) = peer();
        let (requester, _) = peer();
        let tdk = TDKSharedState::new(TDKConfig::headless().unwrap())
            .await
            .unwrap();
        tdk.secrets_resolver().insert(service_x25519).await;
        let atm = ATM::new(ATMConfig::builder().build().unwrap(), Arc::new(tdk))
            .await
            .unwrap();
        let profile = Arc::new(
            ATMProfile::new(&atm, None, service.clone(), None)
                .await
                .unwrap(),
        );
        let ctx = |sign_messages| HandlerContext {
            listener_id: "l".into(),
            atm: atm.clone(),
            profile: profile.clone(),
            sender_did: Some(requester.clone()),
            message_id: "m-1".into(),
            thread_id: "m-1".into(),
            parent_thread_id: None,
            sign_messages,
        };
        let reply = || {
            Message::build("r-1", "example/v1", serde_json::json!({}))
                .from(service.clone())
                .to(requester.clone())
                .finalize()
        };

        let unsigned = send_response(&ctx(false), reply()).await.unwrap_err();
        assert!(
            matches!(unsigned, DIDCommServiceError::MissingMediator(_)),
            "{unsigned:?}"
        );

        let signed = send_response(&ctx(true), reply()).await.unwrap_err();
        assert!(
            !matches!(signed, DIDCommServiceError::MissingMediator(_))
                && signed.to_string().contains("signing"),
            "{signed:?}"
        );
    }

    /// #1265: a message for the profile's own mediator goes to it directly, as
    /// the mediator refuses a forward to itself; any other recipient is still
    /// reached through a forward.
    #[tokio::test]
    async fn only_a_message_for_another_recipient_is_forwarded() {
        let (service, service_x25519) = peer();
        let (mediator, mediator_x25519) = peer();
        let (other, _) = peer();
        // One ATM holds both keys, so it can open what the mediator receives.
        let tdk = TDKSharedState::new(TDKConfig::headless().unwrap())
            .await
            .unwrap();
        tdk.secrets_resolver().insert(service_x25519).await;
        tdk.secrets_resolver().insert(mediator_x25519).await;
        let config = ATMConfig::builder()
            .with_unpack_forwards(false)
            .build()
            .unwrap();
        let atm = ATM::new(config, Arc::new(tdk)).await.unwrap();
        let profile = Arc::new(
            ATMProfile::new(&atm, None, service.clone(), None)
                .await
                .unwrap(),
        );

        for (recipient, forwarded) in [(&mediator, false), (&other, true)] {
            let reply = Message::build("r-1", "example/v1", serde_json::json!({}))
                .from(service.clone())
                .to(recipient.clone())
                .finalize();
            let (packed, _) = atm
                .pack_encrypted(&reply, recipient, Some(&service), None)
                .await
                .unwrap();
            let frame = mediator_frame(&atm, &profile, &mediator, recipient, packed)
                .await
                .unwrap();
            // Either way the outermost envelope is one the mediator can open.
            let (received, _) = atm.unpack(&frame).await.unwrap();
            if forwarded {
                assert_eq!(received.typ, "https://didcomm.org/routing/2.0/forward");
                assert_eq!(received.body["next"], recipient.as_str());
            } else {
                assert_eq!(received.typ, "example/v1");
                assert_eq!(received.id, "r-1");
            }
        }
    }
}
