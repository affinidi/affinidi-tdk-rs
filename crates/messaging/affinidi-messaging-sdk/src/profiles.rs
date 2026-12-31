/*!
 * Profiles modules contains the implementation of the Profile struct and its methods.
 *
 * For Profile network connections:
 * 1. REST based API is stateless
 * 2. WebSockets are managed via the WS_Handler task
 */

use crate::{
    ATM,
    errors::ATMError,
    transports::websockets::{
        ReceiveHealth,
        websocket::{WebSocketCommands, WebSocketTransport},
    },
};
use affinidi_did_common::{
    Document,
    service::{Endpoint, Service},
};
use affinidi_messaging_core::ConnState;
use affinidi_tdk_common::profiles::TDKProfile;
use ahash::AHashMap as HashMap;
use serde_json::Value;
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use tokio::{
    select,
    sync::{RwLock, mpsc, oneshot, watch},
};
use tracing::debug;

/// Wrapper for ATMProfileInner that lowers the cost of cloning the Profile
#[derive(Clone, Debug)]
pub struct ATMProfile {
    pub inner: Arc<ATMProfileInner>,
}

/// Working struct of a ATM Profile
/// This is used within ATM and contains everything to manage a Profile
#[derive(Debug)]
pub struct ATMProfileInner {
    pub did: String,
    pub alias: String,
    pub mediator: Arc<Option<Mediator>>,
}

impl ATMProfile {
    /// Creates a new ATM Profile
    /// If no alias is provided, the DID is used as the alias
    /// If a mediator DID is provided it is resolved now, and a failure to
    /// resolve it is returned as an error (`ATMError::DIDError`) rather than
    /// producing a profile with no mediator.
    /// If no mediator is provided, the mediator field is None, and anything
    /// that needs a mediator fails with a `ConfigError` saying so.
    pub async fn new(
        atm: &ATM,
        alias: Option<String>,
        did: String,
        mediator: Option<String>,
    ) -> Result<Self, ATMError> {
        let alias = if let Some(alias) = alias {
            alias.clone()
        } else {
            did.clone()
        };

        // A mediator that was asked for and cannot be resolved is an error
        // here, where its cause is known. Dropping it (this was `.ok()`) built
        // a profile that later failed elsewhere with "No Mediator is
        // configured", and could not recover: `mediator` is immutable.
        let mediator = if let Some(mediator) = mediator {
            Some(Mediator::new(atm, mediator).await?)
        } else {
            None
        };

        debug!("Mediator: {:?}", mediator);

        let profile = ATMProfile {
            inner: Arc::new(ATMProfileInner {
                did,
                alias,
                mediator: Arc::new(mediator),
            }),
        };

        Ok(profile)
    }

    /// Convert TDK Profile to an ATM Profile
    pub async fn from_tdk_profile(atm: &ATM, tdk_profile: &TDKProfile) -> Result<Self, ATMError> {
        ATMProfile::new(
            atm,
            Some(tdk_profile.alias.clone()),
            tdk_profile.did.clone(),
            tdk_profile.mediator.clone(),
        )
        .await
    }

    /// Converts an ATM Profile into a TDK Profile (without secrets).
    pub fn to_tdk_profile(&self) -> TDKProfile {
        TDKProfile::new(
            &self.inner.alias,
            &self.inner.did,
            self.inner
                .mediator
                .as_ref()
                .as_ref()
                .map(|m| m.did.as_str()),
            Vec::new(),
        )
    }

    /// Returns the DID for the Profile and Associated Mediator
    /// Will return an error if no Mediator
    /// Returns Ok(profile_did, mediator_did)
    pub fn dids(&self) -> Result<(&str, &str), ATMError> {
        let Some(mediator) = &*self.inner.mediator else {
            return Err(ATMError::ConfigError(
                "No Mediator is configured for this Profile".to_string(),
            ));
        };

        Ok((&self.inner.did, &mediator.did))
    }

    /// Return the REST endpoint for this profile if it exists
    pub fn get_mediator_rest_endpoint(&self) -> Option<String> {
        match &*self.inner.mediator {
            Some(mediator) => mediator.rest_endpoint.clone(),
            _ => None,
        }
    }

    /// Stops the WebSocket connection for this profile
    /// This will stop the WebSocket connection and any related tasks
    ///
    /// Takes the command sender out of the profile rather than leaving it in
    /// place. Two reasons: the transport task only exits once every sender is
    /// gone or it has seen `Stop`, and `profile_enable_websocket` treats a
    /// populated `ws_channel_tx` as "already connected" — so leaving the stale
    /// sender behind made a stopped profile impossible to restart, silently
    /// returning `Ok` while no transport was running. Idempotent: stopping an
    /// already-stopped profile is a no-op.
    pub async fn stop_websocket(&self) -> Result<(), ATMError> {
        let Some(mediator) = &*self.inner.mediator else {
            return Ok(());
        };

        let channel = mediator.ws_channel_tx.write().await.take();
        // Drop the connection-state receiver with the sender; a fresh one is
        // installed by the next `WebSocketTransport::start`.
        let _ = mediator.ws_conn_state_rx.write().await.take();
        let _ = mediator.ws_receive_health_rx.write().await.take();
        let _ = mediator.mux.write().await.take();

        if let Some(channel) = channel {
            channel.send(WebSocketCommands::Stop).await.map_err(|err| {
                ATMError::TransportError(format!("Could not send websocket Stop command: {err:?}"))
            })?;
        }

        Ok(())
    }

    /// Tell the websocket, if one is running, that the application turns live
    /// delivery off, so it stops asking the mediator for it.
    pub(crate) async fn live_delivery_off(&self) {
        let Some(mediator) = &*self.inner.mediator else {
            return;
        };
        let channel = mediator.ws_channel_tx.read().await.clone();
        if let Some(channel) = channel {
            let _ = channel.send(WebSocketCommands::LiveDeliveryOff).await;
        }
    }

    /// A re-falsifiable view of this profile's DIDComm websocket connection
    /// state.
    ///
    /// Returns a [`watch::Receiver<ConnState>`] that transitions to
    /// [`ConnState::Connected`] on every successful (re)connect and
    /// [`ConnState::Disconnected`] on every drop, for the life of the
    /// transport task — it is a live signal, not a boot-time latch. Returns
    /// `None` if no websocket transport is running for this profile (REST-only,
    /// or before `profile_enable_websocket`). Callers observe drops/reconnects
    /// with [`watch::Receiver::changed`].
    pub async fn connection_state(&self) -> Option<watch::Receiver<ConnState>> {
        let mediator = self.inner.mediator.as_ref().as_ref()?;
        mediator.ws_conn_state_rx.read().await.clone()
    }

    /// A live view of this profile's websocket **receive** side — whether
    /// frames are arriving, whether the application is taking them, and what
    /// the transport has done about frames it could not unpack. See
    /// [`ReceiveHealth`].
    ///
    /// [`Self::connection_state`] answers "can I send?"; this answers "is
    /// anything reaching me?". A socket can be `Connected` while the answer to
    /// the second is no, and then every peer writing to this DID fills its
    /// per-recipient quota at the mediator. `None` if no websocket transport is
    /// running for this profile.
    pub async fn receive_health(&self) -> Option<watch::Receiver<ReceiveHealth>> {
        let mediator = self.inner.mediator.as_ref().as_ref()?;
        mediator.ws_receive_health_rx.read().await.clone()
    }

    /// The current mux connection's `ready` (session id and attach nonce):
    /// `None` inside the watch until the mediator sends it, and again after
    /// every disconnect. `None` overall when this profile has no mux
    /// connection. Watch it to know when (re-)attaching is possible.
    pub async fn mux_ready(
        &self,
    ) -> Option<watch::Receiver<Option<crate::protocols::mux::MuxReady>>> {
        let mediator = self.inner.mediator.as_ref().as_ref()?;
        mediator
            .mux
            .read()
            .await
            .as_ref()
            .map(|h| h.ready_rx.clone())
    }

    /// The member set of this profile's current mux connection, kept from its
    /// `ready`, `attached` and `detached` events: which member DIDs it
    /// carries, with what scope, and whether each one's live traffic comes
    /// here now. Emptied on every disconnect. `None` when this profile has no
    /// mux connection.
    pub async fn mux_members(&self) -> Option<watch::Receiver<crate::protocols::mux::MuxMembers>> {
        let mediator = self.inner.mediator.as_ref().as_ref()?;
        mediator
            .mux
            .read()
            .await
            .as_ref()
            .map(|h| h.members_rx.clone())
    }

    /// Every `messaging/mux/event` (`ready`, `attached`, `detached`,
    /// `refused`) on this profile's mux connection, each one checked: sent
    /// by the profile's mediator, addressed to this profile, well formed,
    /// and with a valid proof when it carries one. These are taken out of
    /// the ordinary message stream. `None` when there is no mux connection.
    pub async fn mux_events(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<crate::protocols::mux::MuxEvent>> {
        let mediator = self.inner.mediator.as_ref().as_ref()?;
        mediator
            .mux
            .read()
            .await
            .as_ref()
            .map(|h| h.events_tx.subscribe())
    }

    /// Durable `messaging/mux/notice` documents arriving on this profile's
    /// mux connection, verified. While at least one receiver exists they are
    /// taken out of the ordinary message stream; acknowledge each with
    /// [`ack_mux_notice`](crate::protocols::mux::ack_mux_notice) once handled.
    /// `None` when there is no mux connection.
    pub async fn mux_notices(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<crate::protocols::mux::MuxNoticeDelivery>> {
        let mediator = self.inner.mediator.as_ref().as_ref()?;
        mediator
            .mux
            .read()
            .await
            .as_ref()
            .map(|h| h.notices_tx.subscribe())
    }

    /// Drop the current websocket and connect again at once, without backoff.
    ///
    /// The fresh connect re-authenticates and re-enables live delivery, which
    /// makes the mediator redeliver everything waiting in this DID's inbox —
    /// the remedy for a socket that is up but no longer receiving. In-flight
    /// requests on the old socket fail with a disconnect. `Err` if no websocket
    /// transport is running for this profile.
    pub async fn reconnect_websocket(&self) -> Result<(), ATMError> {
        let Some(mediator) = &*self.inner.mediator else {
            return Err(ATMError::ConfigError(
                "No Mediator is configured for this Profile".to_string(),
            ));
        };
        let guard = mediator.ws_channel_tx.read().await;
        let Some(channel) = guard.as_ref() else {
            return Err(ATMError::ProfileError(format!(
                "Profile ({}) has no websocket transport to reconnect",
                self.inner.alias
            )));
        };
        channel
            .send(WebSocketCommands::Reconnect)
            .await
            .map_err(|err| {
                ATMError::TransportError(format!(
                    "Could not send websocket Reconnect command: {err:?}"
                ))
            })
    }
}

#[derive(Debug)]
pub struct Mediator {
    pub did: String,
    pub rest_endpoint: Option<String>,
    pub(crate) websocket_endpoint: Option<String>,

    /// MPSC Channel to send commands to the WebSocket connection
    pub(crate) ws_channel_tx: RwLock<Option<mpsc::Sender<WebSocketCommands>>>,

    /// Re-falsifiable connection-state signal for the WebSocket transport,
    /// published by the transport task on every drop/reconnect. `None` when no
    /// websocket transport is running for this mediator. Cloned out by
    /// [`ATMProfile::connection_state`].
    pub(crate) ws_conn_state_rx: RwLock<Option<watch::Receiver<ConnState>>>,

    /// Receive-leg health published by the WebSocket transport. Installed by
    /// `WebSocketTransport::start*`; `None` when no transport is running.
    /// Cloned out by [`ATMProfile::receive_health`].
    pub(crate) ws_receive_health_rx: RwLock<Option<watch::Receiver<ReceiveHealth>>>,

    /// The receive side of a DID-multiplexing connection, when this profile's
    /// websocket was opened with [`ATM::profile_enable_mux_websocket`].
    pub(crate) mux: RwLock<Option<crate::protocols::mux::MuxHandles>>,

    /// Unique ID that is used for anything requiring a unique transaction identifier
    pub(crate) tx_uuid: AtomicU32,
}

impl Mediator {
    pub(crate) async fn new(atm: &ATM, did: String) -> Result<Self, ATMError> {
        let mediator_doc = match atm.inner.tdk_common.did_resolver().resolve(&did).await {
            Ok(response) => response.doc,
            Err(err) => {
                return Err(ATMError::DIDError(format!(
                    "Couldn't resolve DID ({did}). Reason: {err}"
                )));
            }
        };

        let mediator = Mediator {
            did,
            rest_endpoint: Mediator::find_rest_endpoint(&mediator_doc),
            websocket_endpoint: Mediator::find_ws_endpoint(&mediator_doc),
            ws_channel_tx: RwLock::new(None),
            ws_conn_state_rx: RwLock::new(None),
            ws_receive_health_rx: RwLock::new(None),
            mux: RwLock::new(None),
            tx_uuid: AtomicU32::new(0),
        };

        Ok(mediator)
    }

    /// Helper function to find the endpoint for the Mediator
    /// protocol allows you to specify the URI scheme (http, ws, etc)
    fn _find_endpoint(service: &Service, protocol: &str) -> Option<String> {
        fn check(value: &Value, protocol: &str) -> Option<String> {
            if let Some(accept) = value.get("accept") {
                let accept: Vec<String> = match serde_json::from_value(accept.to_owned()) {
                    Ok(accept) => accept,
                    Err(_) => return None,
                };

                if accept.contains(&"didcomm/v2".to_string())
                    && let Some(uri) = value.get("uri")
                    && let Some(uri) = uri.as_str()
                    && uri.starts_with(protocol)
                {
                    Some(uri.to_string())
                } else {
                    None
                }
            } else {
                None
            }
        }

        if service.type_.contains(&"DIDCommMessaging".to_string()) {
            match &service.service_endpoint {
                Endpoint::Map(map) => {
                    if map.is_array() {
                        map.as_array().and_then(|arr| {
                            for item in arr {
                                if let Some(uri) = check(item, protocol) {
                                    return Some(uri);
                                }
                            }
                            None
                        })
                    } else {
                        check(map, protocol)
                    }
                }
                _ => {
                    // Ignore URI
                    None
                }
            }
        } else {
            None
        }
    }

    /// Finds the REST endpoint for the Mediator if it exists
    fn find_rest_endpoint(doc: &Document) -> Option<String> {
        for service in doc.service.iter() {
            if let Some(endpoint) = Mediator::_find_endpoint(service, "http") {
                return Some(endpoint);
            }
        }

        None
    }

    /// Finds the WebSocket endpoint for the Mediator if it exists
    fn find_ws_endpoint(doc: &Document) -> Option<String> {
        for service in doc.service.iter() {
            if let Some(endpoint) = Mediator::_find_endpoint(service, "ws") {
                return Some(endpoint);
            }
        }

        None
    }

    /// Fail fast when the mediator's DID document names no websocket endpoint.
    /// The transport cannot connect without one and would otherwise retry a
    /// `ConfigError` forever.
    pub(crate) fn require_websocket_endpoint(&self, alias: &str) -> Result<(), ATMError> {
        if self.websocket_endpoint.is_none() {
            return Err(ATMError::ConfigError(format!(
                "Profile ({alias}): mediator {} has no websocket endpoint (a DIDCommMessaging \
                 service accepting didcomm/v2 with a ws:// or wss:// uri) in its DID document",
                self.did
            )));
        }
        Ok(())
    }

    /// Returns the next transaction UUID
    pub(crate) fn get_tx_uuid(&self) -> u32 {
        self.tx_uuid.fetch_add(1, Ordering::Relaxed)
    }

    /// Tear down a half-started websocket transport for this Mediator.
    ///
    /// Called from the error paths of `profile_enable_websocket` and
    /// `profile_start_live_streaming`, which spawn a `WebSocketTransport`
    /// task and store its command sender in `ws_channel_tx`. Without this
    /// cleanup, the spawned task stays alive forever via an Arc cycle:
    /// the task holds `Arc<ATMProfile>` → `Mediator` → `ws_channel_tx` →
    /// `Sender`, so the channel never reaches zero senders and the run
    /// loop never returns. Take the sender out of the slot and send
    /// `Stop` so the task exits cleanly and drops its arcs on the way out.
    pub(crate) async fn cleanup_failed_websocket(&self) {
        let sender = self.ws_channel_tx.write().await.take();
        // Drop the stale connection-state receiver alongside the command sender;
        // a fresh one is installed on the next `WebSocketTransport::start`.
        let _ = self.ws_conn_state_rx.write().await.take();
        let _ = self.ws_receive_health_rx.write().await.take();
        let _ = self.mux.write().await.take();
        if let Some(sender) = sender {
            let _ = sender.send(WebSocketCommands::Stop).await;
        }
    }
}

/// Key is the alias of the profile
/// If no alias is provided, the DID is used as the key
#[derive(Default)]
pub struct Profiles(pub HashMap<String, Arc<ATMProfile>>);

impl Profiles {
    /// Inserts a new profile into the ATM SDK profiles HashMap
    /// Returns the thread-safe wrapped profile
    pub fn insert(&mut self, profile: ATMProfile) -> Arc<ATMProfile> {
        let _key = profile.inner.alias.clone();
        let _profile = Arc::new(profile);
        self.0.insert(_key, _profile.clone());

        _profile
    }

    pub fn get(&self, key: &str) -> Option<Arc<ATMProfile>> {
        self.0.get(key).cloned()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Searches through the profiles to find a profile with the given DID
    pub fn find_by_did(&self, did: &str) -> Option<Arc<ATMProfile>> {
        for profile in self.0.values() {
            if profile.inner.did == did {
                return Some(profile.clone());
            }
        }

        None
    }
}

impl ATM {
    /// Adds a profile to the ATM instance, keyed by its alias.
    /// Returns the thread-safe wrapped profile as stored.
    ///   NOTE: A profile already stored under the same alias is replaced.
    /// Inputs:
    ///   profile: Profile - DID and Mediator information
    ///   live_stream: bool - If true, then start websocket connection and live_streaming
    ///
    /// If `live_stream` is true and the websocket cannot be started, the
    /// profile is removed again and the websocket error is returned (see
    /// [`profile_enable_websocket`](Self::profile_enable_websocket)).
    ///
    /// Adding a profile leaves the resolver cache alone, since a caller may
    /// have seeded it with a document that cannot be resolved. On a reload
    /// after the profile's keys changed, call
    /// [`profile_keys_changed`](Self::profile_keys_changed).
    pub async fn profile_add(
        &self,
        profile: &ATMProfile,
        live_stream: bool,
    ) -> Result<Arc<ATMProfile>, ATMError> {
        let _profile = self.inner.profiles.write().await.insert(profile.clone());
        debug!("Profile({}): Added to profiles", _profile.inner.alias);

        if live_stream && let Err(err) = self.profile_enable_websocket(&_profile).await {
            // Roll back the insertion so a retry doesn't see a stale entry
            // and so the map doesn't grow unbounded across reconnect attempts.
            let alias = _profile.inner.alias.clone();
            self.inner.profiles.write().await.0.remove(&alias);
            debug!("Profile({alias}): removed from profiles after websocket startup failure");
            return Err(err);
        }
        Ok(_profile)
    }

    /// Tell the ATM that `profile`'s keys changed: secrets were inserted into
    /// or removed from the secrets resolver, or its DID document was updated
    /// (a key rotation). Drops the profile's own DID document from the
    /// resolver cache, so the next send or receive resolves it afresh and a
    /// newly published key is used without a restart. Call it on a reload
    /// too. Not for a DID whose document was seeded into the cache by hand
    /// and cannot be resolved: that document is dropped with the rest.
    ///
    /// TSP receive fetches its keys from the secrets resolver for each
    /// message, so a secret inserted or removed needs no call. What a stale
    /// document still decides is which keys are listed: the key a message is
    /// signed with, the posture it is sealed under, and the listed keys
    /// receive tries beside those named by
    /// [`profile_set_tsp_decryption_kids`](Self::profile_set_tsp_decryption_kids).
    ///
    /// Messages left at the mediator because they could not be read are tried
    /// again at once. (Without this call that happens within seconds of the
    /// key being inserted, while the profile's websocket runs.)
    pub async fn profile_keys_changed(&self, profile: &ATMProfile) {
        self.inner
            .tdk_common
            .did_resolver()
            .remove(&profile.inner.did)
            .await;
        self.inner.kept.keys_loaded(&profile.inner.did);
    }

    /// Name the keys of `profile`'s DID that are revoked or withdrawn and will
    /// never be loaded here again. Replaces any list set before; an empty list
    /// removes it.
    ///
    /// A message sealed to a key the DID document lists and this process does
    /// not hold is left at the mediator for an hour, in case the key arrives.
    /// One sealed to a key named here is deleted instead, although the
    /// document may still list it for a moment: nothing will ever open it.
    ///
    /// # Errors
    ///
    /// [`ATMError::ConfigError`], and nothing is changed, when a kid is not a
    /// key of the profile's own DID (`<did>#<fragment>`), or no profile with
    /// that DID is registered with this ATM
    /// ([`profile_add`](Self::profile_add)).
    pub async fn profile_set_withdrawn_kids(
        &self,
        profile: &ATMProfile,
        kids: Vec<String>,
    ) -> Result<(), ATMError> {
        let did = &profile.inner.did;
        if let Some(kid) = kids.iter().find(|kid| {
            kid.strip_prefix(did.as_str())
                .and_then(|rest| rest.strip_prefix('#'))
                .is_none_or(str::is_empty)
        }) {
            return Err(ATMError::ConfigError(format!(
                "withdrawn key {kid} is not a key of {did}: name only keys of the profile's own \
                 DID (<did>#<fragment>)"
            )));
        }
        // Held across the update, as `profile_remove` holds it across its
        // removal, so a list cannot outlive the last profile of its DID.
        let profiles = self.inner.profiles.read().await;
        if profiles.find_by_did(did).is_none() {
            return Err(ATMError::ConfigError(format!(
                "no profile with DID {did} is registered; add it with profile_add first"
            )));
        }
        self.inner
            .kept
            .set_withdrawn(did, kids.into_iter().collect());
        Ok(())
    }

    /// Changes when messages to `profile` that could not be read are worth
    /// fetching again, because a key they need may have been loaded. For a
    /// consumer that drains the queue with delivery requests: drain again then
    /// rather than at the next interval.
    pub fn kept_messages_readable(
        &self,
        profile: &ATMProfile,
    ) -> tokio::sync::watch::Receiver<u64> {
        self.inner.kept.subscribe(&profile.inner.did)
    }

    /// Report that a frame handed over still packed (a TSP frame) could not be
    /// unpacked, and learn what to do with it: `true` to delete it at the
    /// mediator, `false` to leave it there.
    ///
    /// `message_id` is the mediator's id for the frame, `packed` the frame as
    /// received and `err` what unpacking returned. A frame that may still
    /// become readable
    /// ([`is_transient_unpack_failure`](ATMError::is_transient_unpack_failure))
    /// is left for up to an hour from the first failure and at least three
    /// attempts, the rule the SDK applies to the frames it unpacks itself.
    /// While it waits, the websocket hands it over again when a key it may
    /// need is loaded, and from time to time.
    ///
    /// The frame is reported on the unprocessable-message channel the first
    /// time, and again when it is given up.
    pub fn give_up_on_frame(
        &self,
        profile: &ATMProfile,
        message_id: &str,
        packed: &str,
        err: &ATMError,
    ) -> bool {
        use crate::messages::kept::Verdict;
        use crate::protocols::message_pickup::emit_unprocessable;
        let did = &profile.inner.did;
        let kept = &self.inner.kept;
        let verdict = kept.unreadable(&self.inner.config, did, message_id, Some(packed), err);
        if verdict != (Verdict::Keep { first: false }) {
            emit_unprocessable(
                self,
                Some(message_id.to_string()),
                packed.to_string(),
                err.to_string(),
            );
        }
        if verdict == Verdict::Drop {
            kept.dropped(did, message_id);
        }
        verdict == Verdict::Drop
    }

    /// A frame that was handed over still packed was not looked at, because an
    /// earlier copy of it is still being handled. If it turns out that it has
    /// to be tried again, it is handed over once more; without this the SDK
    /// waits for the outcome of the copy that was handed over.
    pub fn hand_back_frame(&self, profile: &ATMProfile, message_id: &str) {
        tracing::debug!(
            frame = message_id,
            "handed back; it is offered again if it has to be"
        );
        self.inner.kept.hand_back(&profile.inner.did, message_id);
    }

    /// Name the extra key ids TSP receive decrypts with for `profile`'s DID,
    /// beside the keys its DID document lists under `keyAgreement`. Replaces
    /// any list set before; an empty list removes it.
    ///
    /// A key rotation leaves a receiver holding keys its document does not
    /// list, and messages sealed to them must still open:
    ///
    /// - **Retiring, on hold.** A key the document has dropped is still held,
    ///   to decrypt only, until its hold ends, for messages sealed to it
    ///   before senders saw the change.
    /// - **Staged.** A key held ahead of the document update that publishes
    ///   it, so the first messages sealed to it open.
    ///
    /// **Name only keys usable now**, and never a revoked key: receive tries
    /// each named key until it is taken off this list, so take a retiring key
    /// off when its hold ends. Each key is still fetched through the secrets
    /// resolver's `get_secret`, so a resolver that refuses a retired or revoked
    /// key keeps refusing it here. Only X25519 and `MLKEM768-X25519` keys are
    /// used; a named key whose secret is missing, refused or of another type
    /// is skipped.
    ///
    /// Two keys listed in the document (a rotation overlap) need no naming:
    /// receive already tries every listed key. Outbound is unaffected. The
    /// list is held per DID, shared by every alias of it, and dropped when
    /// the last profile with that DID is removed.
    ///
    /// # Errors
    ///
    /// [`ATMError::ConfigError`], and nothing is changed, when:
    ///
    /// - a kid is not a key of the profile's own DID (`<did>#<fragment>`,
    ///   matched exactly on the DID): a resolver shared by several identities
    ///   must never let one open messages with another's key;
    /// - no profile with that DID is registered with this ATM
    ///   ([`profile_add`](Self::profile_add)).
    #[cfg(feature = "tsp")]
    pub async fn profile_set_tsp_decryption_kids(
        &self,
        profile: &ATMProfile,
        kids: Vec<String>,
    ) -> Result<(), ATMError> {
        let did = &profile.inner.did;
        if let Some(kid) = kids
            .iter()
            .find(|kid| !crate::protocols::tsp::is_key_of_did(kid, did))
        {
            return Err(ATMError::ConfigError(format!(
                "TSP decryption key {kid} is not a key of {did}: name only keys of the \
                 profile's own DID (<did>#<fragment>)"
            )));
        }
        // Held across the update, as `profile_remove` holds it across its
        // removal, so a list cannot outlive the last profile of its DID.
        let profiles = self.inner.profiles.read().await;
        if profiles.find_by_did(did).is_none() {
            return Err(ATMError::ConfigError(format!(
                "no profile with DID {did} is registered; add it with profile_add first"
            )));
        }
        let mut named = self
            .inner
            .tsp_decryption_kids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if kids.is_empty() {
            named.remove(did);
        } else {
            named.insert(did.clone(), kids);
        }
        drop(named);
        self.inner.kept.keys_loaded(did);
        drop(profiles);
        Ok(())
    }

    /// Sign `profile`'s mediator login (a DIDComm signed message, JWS)
    /// before it is encrypted, so the mediator authenticates the profile by
    /// its signing key as well as by its key-agreement key. Call it before
    /// [`profile_add`](Self::profile_add) with `live_stream`, which logs in.
    ///
    /// `Some(did)` signs with the first `authentication` key of `did` this
    /// agent holds a secret for (not `assertionMethod`: the mediator verifies
    /// a login against `authentication` only), with
    /// the `alg` its key type fixes (`EdDSA`, `ES256`, `ES256K`, or with the
    /// `post-quantum` feature `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`);
    /// `Some(did_url)` signs with exactly that key. It must be the profile's
    /// own DID. With no usable signing secret the login fails; it is never
    /// sent unsigned instead. `None` returns the profile to unsigned logins.
    ///
    /// Default: off, for every profile. A mediator older than 0.62 cannot
    /// verify an ML-DSA signature, so turn it on only against one that can.
    /// The next login after a change is a new handshake: a signed login and an
    /// unsigned one are not interchangeable.
    pub fn profile_sign_login(
        &self,
        profile: &ATMProfile,
        sign_by: Option<&str>,
    ) -> Result<(), ATMError> {
        if let Some(sign_by) = sign_by {
            let did = |did: &str| {
                affinidi_did_common::scid::strip_scid_src(did.split('#').next().unwrap_or(did))
                    .into_owned()
            };
            if did(sign_by) != did(&profile.inner.did) {
                return Err(ATMError::ConfigError(format!(
                    "sign_by ({sign_by}) is not the DID of profile {}",
                    profile.inner.alias
                )));
            }
        }
        self.inner
            .tdk_common
            .authentication()
            .set_login_signer(&profile.inner.did, sign_by);
        Ok(())
    }

    /// Removes a profile from the ATM instance
    /// Will shutdown any websockets and related tasks if they exist
    /// profile: &str - The alias of the profile to remove
    ///
    /// Returns true if the profile was removed
    pub async fn profile_remove(&self, profile: &str) -> Result<bool, ATMError> {
        let mut profiles = self.inner.profiles.write().await;
        match profiles.0.remove(profile) {
            Some(profile) => {
                // Forget its login signer too, unless another alias still
                // uses the same DID.
                if !profiles
                    .0
                    .values()
                    .any(|p| p.inner.did == profile.inner.did)
                {
                    self.inner
                        .tdk_common
                        .authentication()
                        .set_login_signer(&profile.inner.did, None);
                    self.inner.kept.remove_did(&profile.inner.did);
                    #[cfg(feature = "tsp")]
                    self.inner
                        .tsp_decryption_kids
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&profile.inner.did);
                }
                drop(profiles);
                let _ = profile.stop_websocket().await;

                debug!("Profile({}): Removed from profiles", &profile.inner.alias);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Will create a websocket connection for the profile if one doesn't already exist
    /// Will return Ok() if a connection already exists, or if it successfully started a new connection
    /// Automatically starts live_streaming
    pub async fn profile_enable_websocket(
        &self,
        profile: &Arc<ATMProfile>,
    ) -> Result<(), ATMError> {
        let Some(mediator) = &*profile.inner.mediator else {
            return Err(ATMError::ConfigError(
                "No Mediator is configured for this Profile".to_string(),
            ));
        };

        if mediator.ws_channel_tx.read().await.is_some() {
            // Already connected
            debug!(
                "Profile ({}): is already connected to the WebSocket",
                profile.inner.alias
            );
            return Ok(());
        }

        mediator.require_websocket_endpoint(&profile.inner.alias)?;
        debug!("Profile({}): enabling...", profile.inner.alias);

        let (_, ws_channel, conn_state_rx) = WebSocketTransport::start(
            profile.clone(),
            self.inner.clone(),
            self.inner.config.inbound_message_channel.clone(),
        )
        .await;
        mediator.ws_channel_tx.write().await.replace(ws_channel);
        mediator
            .ws_conn_state_rx
            .write()
            .await
            .replace(conn_state_rx);

        // Every error path past WebSocketTransport::start MUST clear the
        // sender slot and tell the spawned task to stop. Otherwise the task
        // stays alive forever via an Arc cycle (see Mediator::cleanup_failed_websocket).
        match self
            .wait_for_websocket_ready(mediator, &profile.inner.alias)
            .await
        {
            Ok(()) => Ok(()),
            Err(err) => {
                mediator.cleanup_failed_websocket().await;
                Err(err)
            }
        }
    }

    /// Open this profile's websocket as a **DID-multiplexing** connection
    /// (`messaging/mux`): the profile is the principal, and the mediator also
    /// delivers to every member DID that granted it (or is attached to it) on
    /// this one socket.
    ///
    /// Opt-in and explicit: nothing becomes a member by calling this. Stored
    /// grants are admitted by the mediator on connect; session attaches need
    /// [`ATMProfile::mux_ready`]'s nonce and a `mux_attach` call, and are not
    /// re-sent after a reconnect unless the application does so.
    ///
    /// Fails if the mediator does not offer mux (it must echo the
    /// `didcomm-mux` subprotocol); there is no silent fallback to an
    /// ordinary connection. The connection is confirmed as a mux connection
    /// when [`ATMProfile::mux_ready`] reports its `ready` event: a mediator
    /// that predates mux may echo the subprotocol without implementing it.
    /// Member DIDs' secrets must be in this ATM's
    /// secrets resolver for their messages to unpack.
    pub async fn profile_enable_mux_websocket(
        &self,
        profile: &Arc<ATMProfile>,
    ) -> Result<(), ATMError> {
        let Some(mediator) = &*profile.inner.mediator else {
            return Err(ATMError::ConfigError(
                "No Mediator is configured for this Profile".to_string(),
            ));
        };
        if mediator.ws_channel_tx.read().await.is_some() {
            // A plain websocket can't be turned into a mux one in place.
            if mediator.mux.read().await.is_some() {
                return Ok(());
            }
            return Err(ATMError::ConfigError(format!(
                "Profile ({}) already has an ordinary websocket; stop it before opening a mux connection",
                profile.inner.alias
            )));
        }
        mediator.require_websocket_endpoint(&profile.inner.alias)?;
        let (_, ws_channel, conn_state_rx) = WebSocketTransport::start_mux(
            profile.clone(),
            self.inner.clone(),
            self.inner.config.inbound_message_channel.clone(),
        )
        .await;
        mediator.ws_channel_tx.write().await.replace(ws_channel);
        mediator
            .ws_conn_state_rx
            .write()
            .await
            .replace(conn_state_rx);
        match self
            .wait_for_websocket_ready(mediator, &profile.inner.alias)
            .await
        {
            Ok(()) => Ok(()),
            Err(err) => {
                mediator.cleanup_failed_websocket().await;
                Err(err)
            }
        }
    }

    /// Will create a websocket connection for the profile if one doesn't already exist
    /// Will return Ok() if a connection already exists, or if it successfully started a new connection
    /// Automatically starts live_streaming
    /// skip_toggle_live_delivery: if true, will not call toggle_live_delivery during connection setup
    /// skip_unpack_messages: if true, messages received via websocket will not be unpacked
    pub async fn profile_start_live_streaming(
        &self,
        profile: &Arc<ATMProfile>,
        skip_toggle_live_delivery: bool,
        skip_unpack_messages: bool,
    ) -> Result<(), ATMError> {
        let Some(mediator) = &*profile.inner.mediator else {
            return Err(ATMError::ConfigError(
                "No Mediator is configured for this Profile".to_string(),
            ));
        };

        if mediator.ws_channel_tx.read().await.is_some() {
            // Already connected
            debug!(
                "Profile ({}): is already connected to the WebSocket",
                profile.inner.alias
            );
            return Ok(());
        }

        mediator.require_websocket_endpoint(&profile.inner.alias)?;
        debug!("Profile({}): enabling...", profile.inner.alias);

        let (_, ws_channel, conn_state_rx) = WebSocketTransport::start_with_options(
            profile.clone(),
            self.inner.clone(),
            self.inner.config.inbound_message_channel.clone(),
            skip_toggle_live_delivery,
            skip_unpack_messages,
        )
        .await;
        mediator.ws_channel_tx.write().await.replace(ws_channel);
        mediator
            .ws_conn_state_rx
            .write()
            .await
            .replace(conn_state_rx);

        // Every error path past WebSocketTransport::start_with_options MUST
        // clear the sender slot and tell the spawned task to stop. Otherwise
        // the task stays alive forever via an Arc cycle (see
        // Mediator::cleanup_failed_websocket).
        match self
            .wait_for_websocket_ready(mediator, &profile.inner.alias)
            .await
        {
            Ok(()) => Ok(()),
            Err(err) => {
                mediator.cleanup_failed_websocket().await;
                Err(err)
            }
        }
    }

    /// Send `NotifyConnection` to the spawned websocket task and wait for the
    /// first connect attempt's outcome: `Ok` once connected, or that attempt's
    /// own error (a refused upgrade stays `ATMError::HttpStatus`, an auth
    /// failure an auth error, and so on). Bounded by the configured
    /// [`websocket_ready_timeout`](crate::config::ATMConfig::get_websocket_ready_timeout)
    /// in case the attempt itself hangs. Caller is responsible for tearing down the
    /// transport via `Mediator::cleanup_failed_websocket` if this returns Err.
    async fn wait_for_websocket_ready(
        &self,
        mediator: &Mediator,
        alias: &str,
    ) -> Result<(), ATMError> {
        let (tx, rx) = oneshot::channel();

        {
            let guard = mediator.ws_channel_tx.read().await;
            let Some(channel_tx) = &*guard else {
                return Err(ATMError::TransportError(
                    "No WebSocket channel is configured for this Profile".to_string(),
                ));
            };
            channel_tx
                .send(WebSocketCommands::NotifyConnection(tx))
                .await
                .map_err(|err| {
                    ATMError::TransportError(format!(
                        "Could not send websocket NotifyConnection? command: {err:?}"
                    ))
                })?;
        }

        let ready_timeout = self.inner.config.get_websocket_ready_timeout();
        let sleep = tokio::time::sleep(ready_timeout);
        tokio::pin!(sleep);

        select! {
            _ = sleep => Err(ATMError::TransportError(format!(
                "Profile({alias}): the websocket connect attempt did not finish within {ready_timeout:?}"
            ))),
            val = rx => match val {
                Ok(Ok(())) => {
                    debug!("Profile({}): WebSocket is active", alias);
                    Ok(())
                }
                Ok(Err(err)) => {
                    debug!("Profile({}): WebSocket connect failed: {err}", alias);
                    Err(err)
                }
                Err(err) => Err(ATMError::TransportError(format!(
                    "Could not receive websocket NotifyConnection? response: {err:?}"
                ))),
            }
        }
    }

    /// Returns all active profiles within ATM
    pub fn get_profiles(&self) -> Arc<RwLock<Profiles>> {
        self.inner.profiles.clone()
    }

    /// Returns a specific profile for a given DID
    pub async fn find_profile(&self, did: &str) -> Option<Arc<ATMProfile>> {
        self.inner.profiles.read().await.find_by_did(did)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ATM;
    use crate::config::ATMConfig;
    use affinidi_tdk_common::TDKSharedState;
    use affinidi_tdk_common::config::TDKConfig;
    use std::time::Duration;
    use tokio::time::timeout;

    /// Build an `ATMProfile` with a manually-constructed `Mediator` whose
    /// endpoints point at a closed port. Bypasses `Mediator::new` (which
    /// would resolve the DID) so we can test transport-level behaviour
    /// without a real mediator.
    fn fake_profile() -> Arc<ATMProfile> {
        let mediator = Mediator {
            did: "did:peer:fake-mediator".to_string(),
            rest_endpoint: Some("http://127.0.0.1:1/".to_string()),
            websocket_endpoint: Some("ws://127.0.0.1:1/".to_string()),
            ws_channel_tx: RwLock::new(None),
            ws_conn_state_rx: RwLock::new(None),
            ws_receive_health_rx: RwLock::new(None),
            mux: RwLock::new(None),
            tx_uuid: AtomicU32::new(0),
        };
        Arc::new(ATMProfile {
            inner: Arc::new(ATMProfileInner {
                did: "did:peer:fake-profile".to_string(),
                alias: "test-orphan".to_string(),
                mediator: Arc::new(Some(mediator)),
            }),
        })
    }

    /// `profile_sign_login` reaches the login: a profile asked to sign, with
    /// no signing secret, fails at signing where its unsigned login does not;
    /// a signer that is not the profile's DID is refused at once.
    #[tokio::test]
    async fn test_profile_sign_login_reaches_the_login() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        let atm = ATM::new(ATMConfig::builder().build().unwrap(), tdk.clone())
            .await
            .unwrap();

        let did = "did:example:alice";
        let signing = affinidi_secrets_resolver::secrets::Secret::generate_ed25519(None, None);
        let doc: Document = serde_json::from_value(serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#key-1"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": signing.get_public_multikey().unwrap(),
            }],
            "authentication": [format!("{did}#key-1")],
        }))
        .unwrap();
        tdk.did_resolver().clone().add_did_document(did, doc).await;
        let profile = ATMProfile::new(&atm, None, did.to_string(), None)
            .await
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = [0u8; 8192];
                let _ = socket.read(&mut request).await;
                let body = r#"{"sessionId":"s-1","data":{"challenge":"c-1"}}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        let login = || async {
            tdk.authentication()
                .authenticate(
                    did.to_string(),
                    url.clone(),
                    1,
                    Some(Duration::from_secs(5)),
                )
                .await
                .expect_err("the profile has no keys")
                .to_string()
        };

        assert!(!login().await.contains("signing the message"));

        assert!(matches!(
            atm.profile_sign_login(&profile, Some("did:example:mallory")),
            Err(ATMError::ConfigError(_))
        ));
        assert!(!login().await.contains("signing the message"));

        atm.profile_sign_login(&profile, Some(did)).unwrap();
        assert!(login().await.contains("signing the message"));

        atm.profile_sign_login(&profile, None).unwrap();
        assert!(!login().await.contains("signing the message"));

        // Removing the profile forgets the choice.
        atm.profile_sign_login(&profile, Some(did)).unwrap();
        assert!(login().await.contains("signing the message"));
        atm.profile_add(&profile, false).await.unwrap();
        assert!(atm.profile_remove(&profile.inner.alias).await.unwrap());
        assert!(!login().await.contains("signing the message"));
    }

    fn mediator_of(profile: &Arc<ATMProfile>) -> &Mediator {
        profile
            .inner
            .mediator
            .as_ref()
            .as_ref()
            .expect("test profile has a mediator")
    }

    /// Regression test for the websocket orphan/Arc-cycle bug.
    ///
    /// Before the fix, when `profile_enable_websocket` failed after spawning
    /// `WebSocketTransport`, the spawned task stayed alive forever: it held
    /// `Arc<ATMProfile>` → `Mediator` → `ws_channel_tx` → `Sender`, so the
    /// channel never reached zero senders and the run loop never returned.
    ///
    /// `Mediator::cleanup_failed_websocket` breaks the cycle by taking the
    /// sender out of the slot and sending `Stop`, which causes the task's
    /// run loop to break and drop its `Arc<ATMProfile>` clone.
    #[tokio::test]
    async fn cleanup_failed_websocket_terminates_orphan_task() {
        let tdk_cfg = TDKConfig::headless().expect("headless tdk config");
        let tdk = Arc::new(
            TDKSharedState::new(tdk_cfg)
                .await
                .expect("tdk shared state"),
        );
        let atm_cfg = ATMConfig::builder().build().expect("atm config");
        let atm = ATM::new(atm_cfg, tdk).await.expect("atm");

        let profile = fake_profile();
        let mediator = mediator_of(&profile);

        // Start the transport directly — same call sequence
        // `profile_enable_websocket` performs internally.
        let (handle, ws_channel, _conn_state_rx) =
            crate::transports::websockets::websocket::WebSocketTransport::start(
                profile.clone(),
                atm.inner.clone(),
                None,
            )
            .await;
        mediator.ws_channel_tx.write().await.replace(ws_channel);

        assert!(!handle.is_finished(), "task should be alive after start");
        assert!(
            mediator.ws_channel_tx.read().await.is_some(),
            "sender slot should be populated after start",
        );

        // Trigger the cleanup that the fix invokes on every error path.
        mediator.cleanup_failed_websocket().await;

        assert!(
            mediator.ws_channel_tx.read().await.is_none(),
            "sender slot must be cleared after cleanup",
        );

        // The task must terminate. Without the fix it lives forever via the
        // Arc cycle. Bound generously to allow for an in-flight authenticate
        // (default timeout 10s) before the run loop processes Stop.
        timeout(Duration::from_secs(15), handle)
            .await
            .expect("websocket task did not terminate within 15s")
            .expect("websocket task panicked");

        atm.graceful_shutdown().await;
    }

    /// A poll in flight must not block `stop_websocket`.
    ///
    /// `live_stream_next*` takes a **read** guard on `ws_channel_tx` to get the
    /// command sender, then waits for a frame. `stop_websocket` takes the
    /// **write** guard on the same lock. If the read guard is held across the
    /// wait, every shutdown blocks until the poll window elapses — 10s for the
    /// delivery layer's `INBOUND_POLL_WAIT`, and *forever* for a `wait: None`
    /// caller, whose sleep is `Duration::MAX`.
    ///
    /// This is what made every `pnm` command sit for ~10s after printing its
    /// result: the command finished mid-window, the inbound pump had just
    /// issued its next read-ahead, and teardown waited the poll out.
    ///
    /// The fix clones the sender and drops the guard before waiting, so this
    /// test's `stop_websocket` returns promptly while the poll is still parked.
    #[tokio::test]
    async fn a_poll_in_flight_does_not_block_stop_websocket() {
        let tdk_cfg = TDKConfig::headless().expect("headless tdk config");
        let tdk = Arc::new(
            TDKSharedState::new(tdk_cfg)
                .await
                .expect("tdk shared state"),
        );
        let atm_cfg = ATMConfig::builder().build().expect("atm config");
        let atm = ATM::new(atm_cfg, tdk).await.expect("atm");

        let profile = fake_profile();
        let mediator = mediator_of(&profile);

        // A stand-in for the websocket task: we keep the receiver so the
        // channel stays open and the poll parks on its `rx` exactly as it
        // would against a real socket that has nothing to deliver.
        let (tx, mut rx) = mpsc::channel::<WebSocketCommands>(8);
        mediator.ws_channel_tx.write().await.replace(tx);

        // Park a poll with a wait far longer than this test's patience. Without
        // the fix it holds the read guard for all of it.
        let poll_profile = profile.clone();
        let poll_atm = atm.clone();
        let poll = tokio::spawn(async move {
            poll_atm
                .message_pickup()
                .live_stream_next_frame(&poll_profile, Some(Duration::from_secs(120)), false)
                .await
        });

        // Wait until the poll has actually sent its `Next` — only then is it
        // parked on the wait, which is the state under test. Asserting on the
        // command also proves we are exercising the real path, not a poll that
        // bailed out early on a missing channel.
        let cmd = timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("the poll should send its Next command promptly")
            .expect("channel open");
        assert!(
            matches!(cmd, WebSocketCommands::Next(..)),
            "expected the poll to request the next frame"
        );

        // The property: shutdown is not held hostage by that parked poll.
        timeout(Duration::from_secs(2), profile.stop_websocket())
            .await
            .expect(
                "stop_websocket blocked behind an in-flight poll — the read guard \
                 is being held across the wait again",
            )
            .expect("stop_websocket should succeed");

        assert!(
            mediator.ws_channel_tx.read().await.is_none(),
            "the sender slot must be cleared by stop_websocket",
        );

        poll.abort();
        atm.graceful_shutdown().await;
    }

    /// The connection-state signal is `None` until a transport runs, then is
    /// exposed via `ATMProfile::connection_state()` starting at `Connecting`.
    #[tokio::test]
    async fn connection_state_is_exposed_and_starts_connecting() {
        let tdk_cfg = TDKConfig::headless().expect("headless tdk config");
        let tdk = Arc::new(
            TDKSharedState::new(tdk_cfg)
                .await
                .expect("tdk shared state"),
        );
        let atm_cfg = ATMConfig::builder().build().expect("atm config");
        let atm = ATM::new(atm_cfg, tdk).await.expect("atm");

        let profile = fake_profile();

        // No websocket transport yet → no signal.
        assert!(
            profile.connection_state().await.is_none(),
            "no signal before a transport is started",
        );

        let mediator = mediator_of(&profile);
        let (handle, ws_channel, conn_state_rx) =
            crate::transports::websockets::websocket::WebSocketTransport::start(
                profile.clone(),
                atm.inner.clone(),
                None,
            )
            .await;
        mediator.ws_channel_tx.write().await.replace(ws_channel);
        mediator
            .ws_conn_state_rx
            .write()
            .await
            .replace(conn_state_rx);

        // Exposed once running, and initial state is `Connecting`. The fake
        // mediator endpoint is a closed port, so it never reaches `Connected`
        // and the initial state is stable for the assertion.
        let rx = profile
            .connection_state()
            .await
            .expect("connection_state present once the transport is running");
        assert_eq!(*rx.borrow(), ConnState::Connecting);

        // Tear down the spawned task.
        mediator.cleanup_failed_websocket().await;
        let _ = timeout(Duration::from_secs(15), handle).await;
        atm.graceful_shutdown().await;
    }

    async fn test_atm() -> ATM {
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().expect("headless tdk config"))
                .await
                .expect("tdk shared state"),
        );
        ATM::new(ATMConfig::builder().build().expect("atm config"), tdk)
            .await
            .expect("atm")
    }

    /// A mediator DID that cannot be resolved fails profile construction with
    /// the resolver's error (#1017), instead of producing a profile with no
    /// mediator that fails later with "No Mediator is configured".
    #[tokio::test]
    async fn an_unresolvable_mediator_fails_profile_construction() {
        let atm = test_atm().await;
        let result = ATMProfile::new(
            &atm,
            None,
            "did:peer:fake-profile".to_string(),
            Some("did:peer:not-a-real-mediator".to_string()),
        )
        .await;
        match result {
            Err(ATMError::DIDError(msg)) => {
                assert!(msg.contains("did:peer:not-a-real-mediator"), "{msg}")
            }
            other => panic!("expected a DIDError naming the mediator, got {other:?}"),
        }

        // No mediator asked for is still fine.
        let profile = ATMProfile::new(&atm, None, "did:peer:fake-profile".to_string(), None)
            .await
            .expect("a profile without a mediator");
        assert!(profile.inner.mediator.is_none());
        atm.graceful_shutdown().await;
    }

    /// A first connect attempt that fails is reported with its own error as
    /// soon as it fails (#1012), not as a readiness timeout, and the
    /// half-started transport is torn down.
    #[tokio::test]
    async fn a_failed_first_connect_reports_its_own_error() {
        let atm = test_atm().await;
        let profile = fake_profile();

        let started = std::time::Instant::now();
        let err = atm
            .profile_enable_websocket(&profile)
            .await
            .expect_err("the fake mediator cannot be connected to");
        assert!(
            started.elapsed() < Duration::from_secs(25),
            "the failure must be reported when it happens, took {:?}",
            started.elapsed()
        );
        let text = err.to_string();
        assert!(
            !text.contains("did not finish within") && !text.contains("timed out"),
            "expected the connect attempt's own error, got: {text}"
        );
        assert!(
            mediator_of(&profile).ws_channel_tx.read().await.is_none(),
            "the failed transport is cleaned up"
        );
        atm.graceful_shutdown().await;
    }

    /// A mediator with no websocket endpoint can never be connected to:
    /// enabling the websocket fails at once with a `ConfigError` (#1012)
    /// rather than starting a transport that retries forever.
    #[tokio::test]
    async fn no_websocket_endpoint_fails_fast() {
        let atm = test_atm().await;
        let mediator = Mediator {
            did: "did:peer:fake-mediator".to_string(),
            rest_endpoint: Some("http://127.0.0.1:1/".to_string()),
            websocket_endpoint: None,
            ws_channel_tx: RwLock::new(None),
            ws_conn_state_rx: RwLock::new(None),
            ws_receive_health_rx: RwLock::new(None),
            mux: RwLock::new(None),
            tx_uuid: AtomicU32::new(0),
        };
        let profile = Arc::new(ATMProfile {
            inner: Arc::new(ATMProfileInner {
                did: "did:peer:fake-profile".to_string(),
                alias: "no-ws".to_string(),
                mediator: Arc::new(Some(mediator)),
            }),
        });

        for result in [
            atm.profile_enable_websocket(&profile).await,
            atm.profile_enable_mux_websocket(&profile).await,
            atm.profile_start_live_streaming(&profile, false, false)
                .await,
        ] {
            assert!(
                matches!(result, Err(ATMError::ConfigError(ref m)) if m.contains("no websocket endpoint")),
                "got {result:?}"
            );
        }
        assert!(mediator_of(&profile).ws_channel_tx.read().await.is_none());
        atm.graceful_shutdown().await;
    }

    /// `cleanup_failed_websocket` is a no-op when there is no transport
    /// running (slot already empty). Guards against double-cleanup paths.
    #[tokio::test]
    async fn cleanup_failed_websocket_is_idempotent_when_slot_empty() {
        let profile = fake_profile();
        let mediator = mediator_of(&profile);

        assert!(mediator.ws_channel_tx.read().await.is_none());
        mediator.cleanup_failed_websocket().await;
        assert!(mediator.ws_channel_tx.read().await.is_none());
    }

    /// Truthful send (R1.1): a `send_message` over the websocket transport while
    /// the socket is down returns `Err`, not a false `Ok(EmptyResponse)`. The
    /// fake mediator endpoint is a closed port, so the transport never connects
    /// and the frame is never transmitted.
    #[tokio::test]
    async fn send_message_errors_when_websocket_disconnected() {
        let tdk_cfg = TDKConfig::headless().expect("headless tdk config");
        let tdk = Arc::new(
            TDKSharedState::new(tdk_cfg)
                .await
                .expect("tdk shared state"),
        );
        let atm_cfg = ATMConfig::builder().build().expect("atm config");
        let atm = ATM::new(atm_cfg, tdk).await.expect("atm");

        let profile = fake_profile();
        let mediator = mediator_of(&profile);

        // Start the transport; the socket stays `None` (closed port).
        let (handle, ws_channel, conn_state_rx) =
            crate::transports::websockets::websocket::WebSocketTransport::start(
                profile.clone(),
                atm.inner.clone(),
                None,
            )
            .await;
        mediator.ws_channel_tx.write().await.replace(ws_channel);
        mediator
            .ws_conn_state_rx
            .write()
            .await
            .replace(conn_state_rx);

        // A fire-and-forget send while disconnected must FAIL, not silently
        // succeed. Before the fix this returned `Ok(EmptyResponse)`.
        let result = atm
            .send_message(&profile, "{}", "msg-1", false, false)
            .await;
        assert!(
            result.is_err(),
            "send while disconnected must return Err, got {result:?}",
        );

        mediator.cleanup_failed_websocket().await;
        let _ = timeout(Duration::from_secs(15), handle).await;
        atm.graceful_shutdown().await;
    }
}
