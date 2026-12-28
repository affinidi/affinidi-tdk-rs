use crate::{
    errors::ATMError, protocols::discover_features::DiscoverFeatures,
    transports::websockets::WebSocketResponses,
};
use affinidi_crypto::jose::key_agreement::Curve;
use affinidi_messaging_mediator_types::clock::{Clock, SystemClock};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{fs::File, io::BufReader, sync::Arc, time::Duration};
use tokio::sync::{RwLock, broadcast::Sender, mpsc};
use tracing::error;

pub use crate::messages::wrapping::MessageWrappingType;

/// Policy applied to every received envelope — by both [`crate::ATM::unpack`]
/// and the message-pickup delivery drain — to enforce which envelope *wrapping
/// types* are accepted and whether message-layer addressing consistency is
/// enforced.
///
/// The [`Default`] is the DIDComm v2 secure baseline — accept only
/// authenticated encryption (every accepted wrapping carries an authcrypt layer
/// that binds the sender): `authcrypt(plaintext)`, `authcrypt(sign(plaintext))`,
/// and `anoncrypt(authcrypt(plaintext))` (which additionally hides the sender
/// key id from intermediaries) — and enforce addressing consistency, so an app
/// that simply calls `atm.unpack` is protected against envelope-downgrade and
/// forged-sender (`from` ≠ authcrypt `skid`) attacks without any extra code.
/// Relax it explicitly via [`ATMConfigBuilder::with_unpack_policy`] when a
/// protocol legitimately expects an unauthenticated wrapping (e.g. anoncrypt
/// receipts or signed-only notifications).
#[derive(Debug, Clone)]
pub struct UnpackPolicy {
    /// Exactly which wrapping types `unpack` accepts. A message classified
    /// outside this set is rejected. No presets — list precisely what your
    /// protocol expects.
    pub expected: Vec<MessageWrappingType>,
    /// Enforce message-layer addressing consistency across the unwrapped
    /// layers: the inner `from` DID must equal the authcrypt `skid` DID (when
    /// encrypted) and a verified signer's DID (when signed). An **authenticated**
    /// message (signed or authcrypt) with **no** `from` is therefore rejected —
    /// it has an authenticated identity but nothing to bind it to, so `msg.from`
    /// could not be trusted; a pure `anoncrypt` message is anonymous and may
    /// omit `from`. Disable only for debugging in trusted environments.
    pub validate_addressing_consistency: bool,
    /// Maximum number of signatures accepted on a signed message, enforced
    /// *before* any signer DID is resolved — so it doubles as the guard
    /// against resolution-amplification DoS. Every signature within the cap is
    /// verified; a message carrying more is rejected without resolving any key.
    /// Defaults to `5` (enough for co-signed / multi-signer messages); raise it
    /// to any value your protocol expects — there is no absolute ceiling above
    /// your configured policy.
    pub max_signatures: usize,
    /// Maximum number of recipients a single JWE (encryption) layer may address
    /// before it is rejected. Unlike [`Self::max_signatures`], the secure
    /// default is **permissive** (`100`): a receiver is legitimately only one of
    /// several recipients, so a restrictive default would reject ordinary
    /// group/broadcast messages. Like `max_signatures`, this is a default, not
    /// an absolute ceiling — raise it to any value your protocol expects (or
    /// lower it for stricter, e.g. one-to-one, deployments). Decrypting runs the
    /// key agreement once (for the matched recipient), so this bounds parse /
    /// allocation cost, not asymmetric-crypto work.
    pub max_recipients: usize,
}

impl Default for UnpackPolicy {
    fn default() -> Self {
        UnpackPolicy {
            expected: vec![
                MessageWrappingType::AuthcryptPlaintext,
                MessageWrappingType::AuthcryptSignPlaintext,
                MessageWrappingType::AnoncryptAuthcryptPlaintext,
            ],
            validate_addressing_consistency: true,
            max_signatures: crate::messages::unpack::DEFAULT_MAX_SIGNATURES,
            max_recipients: crate::messages::unpack::DEFAULT_MAX_RECIPIENTS,
        }
    }
}

impl UnpackPolicy {
    /// True when `wrapping` is accepted by this policy.
    pub fn accepts(&self, wrapping: MessageWrappingType) -> bool {
        self.expected.contains(&wrapping)
    }
}

/// Configuration for the Affinidi Trusted Messaging (ATM) Service
/// You need to use the `builder()` method to create a new instance of `ATMConfig`
/// Example:
/// ```
/// use affinidi_messaging_sdk::config::ATMConfig;
///
/// let config = ATMConfig::builder().build();
/// ```
#[derive(Clone)]
pub struct ATMConfig {
    /// Extra trust roots for the mediator websocket's TLS, on top of the
    /// platform's. See [`ATMConfigBuilder::with_ssl_certificate_paths`].
    pub(crate) ssl_certificates: Vec<CertificateDer<'static>>,
    /// The TLS client config the websocket connects with when
    /// `ssl_certificates` is non-empty: the platform's roots plus those.
    /// `None` leaves the connector's own default (the platform's roots).
    pub(crate) websocket_tls: Option<Arc<rustls::ClientConfig>>,
    pub(crate) fetch_cache_limit_count: u32,
    pub(crate) fetch_cache_limit_bytes: u64,

    /// If you want to aggregate inbound messages from the SDK to a channel to be used by the client
    pub(crate) inbound_message_channel: Option<mpsc::Sender<WebSocketResponses>>,

    /// The receiving end of `inbound_message_channel`, handed out once by
    /// [`crate::ATM::get_inbound_channel`]. Shared so `ATMConfig` stays `Clone`.
    pub(crate) inbound_message_receiver: InboundReceiverSlot,

    /// How long `profile_enable_websocket` (and its siblings) wait for the
    /// first connect attempt to finish. See
    /// [`ATMConfigBuilder::with_websocket_ready_timeout`].
    pub(crate) websocket_ready_timeout: Duration,

    /// Optional broadcast channel that receives an
    /// [`crate::protocols::message_pickup::UnprocessableMessage`] for every
    /// inbound message the SDK can't process — malformed base64/UTF-8, an
    /// unpack/verification failure, or a policy rejection — *before* the drain
    /// deletes/drops it, so a consumer can observe or quarantine it. `None`
    /// (default) = unprocessable messages are only logged.
    pub(crate) unprocessable_message_channel:
        Option<Sender<crate::protocols::message_pickup::UnprocessableMessage>>,

    /// Whether the message-pickup drain deletes a message the *`unpack_policy`*
    /// rejected — a disallowed wrapping (`UnexpectedEnvelope`) or an addressing
    /// mismatch (`AddressingMismatch`). `true` (default) **deletes** it: the
    /// mediator's per-recipient queue is bounded (a fixed message limit), and a
    /// retained reject is redelivered every pickup, so it would accumulate and
    /// eventually fill the queue, blocking new inbound messages. Set `false` to
    /// *retain* such messages instead — e.g. for a bounded window during an
    /// `unpack_policy` tightening/upgrade, so a message rejected only by the
    /// stricter policy can be recovered by relaxing the policy — accepting that
    /// retained rejects count against the queue limit until processed or expired.
    ///
    /// This flag does **not** govern non-recoverable input — malformed
    /// base64/UTF-8, an unsupported attachment type, or a cryptographically
    /// invalid signature (`VerificationFailed`). Those can never become
    /// processable regardless of policy and are *always* deleted so they can't
    /// be redelivered every pickup and fill the bounded queue.
    pub(crate) purge_policy_rejected_messages: bool,

    /// When a signed message carries multiple signatures, whether to tolerate
    /// non-authoritative ones that don't verify. `false` (default) fails the
    /// whole unpack if *any* signature is missing a `kid`, has an unresolvable
    /// signer DID, uses an unsupported curve, or is invalid. `true` records such
    /// signatures in [`crate::messages::compat::UnpackMetadata::unverified_signers`]
    /// and keeps unpacking — the authoritative (`from`-matching) signature must
    /// still verify under `unpack_policy.validate_addressing_consistency`, so
    /// this only relaxes *supplementary* co-signatures (e.g. a notary using a
    /// curve this build can't resolve).
    pub(crate) allow_invalid_signatures: bool,

    /// Whether the websocket live stream deletes a frame it cannot unpack. See
    /// [`ATMConfigBuilder::with_delete_unprocessable`].
    pub(crate) delete_unprocessable: bool,

    /// After how long without an inbound data frame the websocket transport
    /// probes its receive leg. `None` disables the probe. See
    /// [`ATMConfigBuilder::with_receive_probe`].
    pub(crate) receive_probe_after: Option<Duration>,

    /// Whether the websocket transport asks for redelivery when the mediator
    /// reports a live push it could not make. See
    /// [`ATMConfigBuilder::with_inbox_resync`].
    pub(crate) inbox_resync: bool,

    /// Should we auto unpack forwarded messages?
    pub(crate) unpack_forwards: bool,

    /// Policy enforced on every received envelope — both [`crate::ATM::unpack`]
    /// and the message-pickup delivery drain — governing which wrapping types
    /// are accepted and whether addressing consistency is enforced. Defaults to
    /// the secure authenticated-encryption baseline, so messages pulled via
    /// pickup get the same guarantees as a direct `unpack`.
    pub(crate) unpack_policy: UnpackPolicy,

    /// Can configure any protocol discoverable information here
    pub(crate) discover_features: Arc<RwLock<DiscoverFeatures>>,

    /// Optional override for the key-agreement curve preference used when
    /// packing encrypted messages. `None` uses
    /// [`affinidi_did_common::key_negotiation::DEFAULT_CURVE_PREFERENCE`]
    /// (`X25519 > P-256 > P-384 > P-521 > secp256k1`). Set a custom order to
    /// force a specific policy, e.g. P-256 first for a FIPS deployment.
    pub(crate) curve_preference: Option<Vec<Curve>>,

    /// Per-request timeout for the SDK's REST calls: the mediator's
    /// send/fetch/get/list/delete, OOB invitations and the well-known DID.
    /// Bounded so an unreachable endpoint surfaces a `TransportError` in
    /// seconds rather than blocking on the OS-level TCP RTO. Default: 15s.
    pub(crate) request_timeout: Duration,

    /// Source of the current time for the SDK's expiry / TTL decisions
    /// (forwarded-message expiry, the WebSocket token-refresh deadline).
    /// Defaults to the real [`SystemClock`]; tests inject a `TestClock` via
    /// [`ATMConfigBuilder::with_clock`] to drive those reads deterministically.
    pub(crate) clock: Arc<dyn Clock>,

    /// Pluggable backing store for TSP relationship state (the FSM behind
    /// `atm.tsp().form_relationship` / `accept_relationship` / etc.). Defaults
    /// to an ephemeral [`crate::protocols::tsp::InMemoryRelationshipStore`];
    /// inject a durable implementation via
    /// [`ATMConfigBuilder::with_relationship_store`].
    #[cfg(feature = "tsp")]
    pub(crate) relationship_store: Arc<dyn crate::protocols::tsp::RelationshipStore>,

    /// Protocol-selection policy for [`crate::ATM::send_to`]. Defaults to
    /// [`TspPolicy::Off`] — send_to sends DIDComm and never picks TSP — so
    /// enabling the `tsp` feature alone changes no behaviour. Set
    /// [`TspPolicy::Preferred`] / [`TspPolicy::Required`] via
    /// [`ATMConfigBuilder::with_tsp_policy`] to opt in.
    #[cfg(feature = "tsp")]
    pub(crate) tsp_policy: crate::protocols::tsp::TspPolicy,

    /// How long a learned per-peer TSP capability stays fresh before it is
    /// re-derived. `None` (default) = never expires. Measured against the
    /// injected [`clock`](Self::clock).
    #[cfg(feature = "tsp")]
    pub(crate) tsp_capability_ttl: Option<Duration>,
    /// Whether inbound TSP application messages are gated on an existing
    /// relationship (Rev 3 §7.2.2). Defaults to true, which is what the
    /// specification asks of an endpoint; a node that is not an endpoint in
    /// that sense — an intermediary relaying for others — sets it false.
    #[cfg(feature = "tsp")]
    pub(crate) tsp_relationship_gating: bool,
    /// Optional counter incremented each time an inbound TSP application message
    /// is dropped by the §7.2.2 relationship gate (design note
    /// `tsp-relationship-recovery.md`, D8). A rising count is the "a peer lost
    /// its relationship state" alarm — the one event that was otherwise
    /// invisible except in a single log line. `None` (default) counts nothing.
    #[cfg(feature = "tsp")]
    pub(crate) relationship_drop_counter: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// How this endpoint keeps a peer's TSP key state fresh (spec Rev 3
    /// §7.4.2). Defaults to resolving for itself, with a day's
    /// re-verification threshold and a minute's resolution rate limit.
    #[cfg(feature = "tsp")]
    pub(crate) tsp_key_state_policy: affinidi_tsp::KeyStatePolicy,
    /// What the TSP receive path refuses beyond what verification refuses.
    /// The default accepts signed-only (Rev 3 §3.5) messages.
    #[cfg(feature = "tsp")]
    pub(crate) tsp_receive_policy: affinidi_tsp::ReceivePolicy,
    /// How many peers whose relationships have ended keep their TSP key-state
    /// bookkeeping.
    #[cfg(feature = "tsp")]
    pub(crate) tsp_retained_key_state_limit: usize,
}

impl ATMConfig {
    /// The configured key-agreement curve preference, if any. `None` means
    /// the negotiator's built-in default order is used.
    pub fn get_curve_preference(&self) -> Option<&[Curve]> {
        self.curve_preference.as_deref()
    }

    /// The per-request timeout applied to mediator REST calls.
    pub fn get_request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// The policy [`crate::ATM::unpack`] enforces on received envelopes.
    pub fn unpack_policy(&self) -> &UnpackPolicy {
        &self.unpack_policy
    }

    /// Whether the message-pickup drain deletes a policy-rejected message
    /// (`UnexpectedEnvelope` / `AddressingMismatch`) from the mediator queue.
    /// Default `true` (delete — the mediator queue is bounded, so retained
    /// rejects redelivered every pickup would accumulate and fill it). Set
    /// `false` to retain. Non-recoverable input (malformed base64/UTF-8,
    /// unsupported type, invalid signature) is always deleted regardless of this
    /// flag.
    pub fn purge_policy_rejected_messages(&self) -> bool {
        self.purge_policy_rejected_messages
    }

    /// Whether the websocket live stream deletes frames it cannot unpack.
    pub fn delete_unprocessable(&self) -> bool {
        self.delete_unprocessable
    }

    /// The receive-leg probe threshold, `None` when probing is off.
    pub fn receive_probe_after(&self) -> Option<Duration> {
        self.receive_probe_after
    }

    /// Whether the websocket transport acts on the mediator's resync signal.
    pub fn inbox_resync(&self) -> bool {
        self.inbox_resync
    }

    /// Whether unpack tolerates non-authoritative signatures that don't verify
    /// (recording them in
    /// [`crate::messages::compat::UnpackMetadata::unverified_signers`]).
    /// Default `false`.
    pub fn allow_invalid_signatures(&self) -> bool {
        self.allow_invalid_signatures
    }

    /// How long enabling a profile's websocket waits for its first connect
    /// attempt to finish. See [`ATMConfigBuilder::with_websocket_ready_timeout`].
    pub fn get_websocket_ready_timeout(&self) -> Duration {
        self.websocket_ready_timeout
    }

    /// The clock backing the SDK's expiry / TTL decisions.
    pub(crate) fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// The TSP relationship store this config was built with.
    ///
    /// Public so a caller can reach the same store the SDK is using — a test
    /// seeding a relationship, or an application sharing one across ATMs.
    #[cfg(feature = "tsp")]
    pub fn relationship_store(&self) -> &Arc<dyn crate::protocols::tsp::RelationshipStore> {
        &self.relationship_store
    }

    /// The protocol-selection policy for [`crate::ATM::send_to`].
    #[cfg(feature = "tsp")]
    pub(crate) fn tsp_policy(&self) -> crate::protocols::tsp::TspPolicy {
        self.tsp_policy
    }

    /// The freshness window for a learned per-peer TSP capability (`None` =
    /// never expires).
    #[cfg(feature = "tsp")]
    pub(crate) fn tsp_capability_ttl(&self) -> Option<Duration> {
        self.tsp_capability_ttl
    }

    /// Whether inbound TSP application messages are gated on an existing
    /// relationship (spec Rev 3 §7.2.2).
    #[cfg(feature = "tsp")]
    pub(crate) fn tsp_relationship_gating(&self) -> bool {
        self.tsp_relationship_gating
    }

    /// Record one §7.2.2 relationship-gate drop against the configured counter,
    /// if any (design note `tsp-relationship-recovery.md`, D8).
    #[cfg(feature = "tsp")]
    pub(crate) fn record_relationship_drop(&self) {
        if let Some(counter) = &self.relationship_drop_counter {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// How this endpoint keeps a peer's TSP key state fresh (Rev 3 §7.4.2).
    #[cfg(feature = "tsp")]
    pub(crate) fn tsp_key_state_policy(&self) -> affinidi_tsp::KeyStatePolicy {
        self.tsp_key_state_policy
    }

    /// What the TSP receive path refuses beyond what verification refuses.
    #[cfg(feature = "tsp")]
    pub(crate) fn tsp_receive_policy(&self) -> affinidi_tsp::ReceivePolicy {
        self.tsp_receive_policy
    }

    /// How many peers whose relationships have ended keep their TSP key-state
    /// bookkeeping.
    #[cfg(feature = "tsp")]
    pub(crate) fn tsp_retained_key_state_limit(&self) -> usize {
        self.tsp_retained_key_state_limit
    }

    /// Returns a builder for `ATMConfig`
    /// Example:
    /// ```
    /// use affinidi_messaging_sdk::config::ATMConfig;
    ///
    /// let config = ATMConfig::builder().build();
    /// ```
    pub fn builder() -> ATMConfigBuilder {
        ATMConfigBuilder::default()
    }

    /// The extra trust roots parsed from
    /// [`ATMConfigBuilder::with_ssl_certificate_paths`]; the websocket TLS
    /// connector trusts these in addition to the platform's roots.
    pub fn get_ssl_certificates(&'_ self) -> &'_ Vec<CertificateDer<'_>> {
        &self.ssl_certificates
    }
}

/// The TLS client config for the mediator websocket when extra trust roots
/// were configured: the platform's native roots (as the websocket connector
/// uses by default) plus `extra`. `None` when `extra` is empty, so the default
/// connector is used unchanged.
pub(crate) fn websocket_tls_config(
    extra: &[CertificateDer<'static>],
) -> Result<Option<Arc<rustls::ClientConfig>>, ATMError> {
    if extra.is_empty() {
        return Ok(None);
    }
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() {
        tracing::warn!(
            "Some platform root certificates could not be loaded: {:?}",
            native.errors
        );
    }
    let _ = roots.add_parsable_certificates(native.certs);
    for cert in extra {
        roots.add(cert.clone()).map_err(|e| {
            ATMError::SSLError(format!("Couldn't use SSL certificate as a trust root: {e}"))
        })?;
    }
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ATMError::SSLError(format!("Couldn't build the TLS configuration: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Some(Arc::new(config)))
}

/// How many of the websocket's extra trust roots (`websocket_roots`) the REST
/// client does not trust, given the roots it was built with (`rest_roots`).
/// Compared by DER encoding, so the same certificate loaded from two
/// different paths counts as present.
pub(crate) fn roots_missing_from_rest(
    websocket_roots: &[CertificateDer<'static>],
    rest_roots: &[CertificateDer<'static>],
) -> usize {
    websocket_roots
        .iter()
        .filter(|root| !rest_roots.iter().any(|r| r.as_ref() == root.as_ref()))
        .count()
}

/// The receiving end of the inbound message channel, taken once.
pub(crate) type InboundReceiverSlot =
    Arc<std::sync::Mutex<Option<mpsc::Receiver<WebSocketResponses>>>>;

/// Default for [`ATMConfigBuilder::with_receive_probe`].
pub const DEFAULT_RECEIVE_PROBE_AFTER: Duration = Duration::from_secs(60);

/// Default for [`ATMConfigBuilder::with_websocket_ready_timeout`]. Long
/// enough for one whole connect attempt: authentication, the 30s-bounded
/// connect itself, then enabling live delivery.
pub const DEFAULT_WEBSOCKET_READY_TIMEOUT: Duration = Duration::from_secs(60);

/// Builder for `ATMConfig`.
/// Example:
/// ```
/// use affinidi_messaging_sdk::config::ATMConfig;
///
/// // Create a new `ATMConfig` with defaults
/// let config = ATMConfig::builder().build();
/// ```
pub struct ATMConfigBuilder {
    ssl_certificates: Vec<String>,
    fetch_cache_limit_count: u32,
    fetch_cache_limit_bytes: u64,
    inbound_message_channel: Option<mpsc::Sender<WebSocketResponses>>,
    inbound_message_receiver: Option<mpsc::Receiver<WebSocketResponses>>,
    websocket_ready_timeout: Duration,
    unprocessable_message_channel:
        Option<Sender<crate::protocols::message_pickup::UnprocessableMessage>>,
    purge_policy_rejected_messages: bool,
    allow_invalid_signatures: bool,
    delete_unprocessable: bool,
    receive_probe_after: Option<Duration>,
    inbox_resync: bool,
    unpack_forwards: bool,
    unpack_policy: UnpackPolicy,
    discover_features: DiscoverFeatures,
    curve_preference: Option<Vec<Curve>>,
    request_timeout: Duration,
    clock: Option<Arc<dyn Clock>>,
    #[cfg(feature = "tsp")]
    relationship_store: Option<Arc<dyn crate::protocols::tsp::RelationshipStore>>,
    #[cfg(feature = "tsp")]
    tsp_policy: crate::protocols::tsp::TspPolicy,
    #[cfg(feature = "tsp")]
    tsp_capability_ttl: Option<Duration>,
    #[cfg(feature = "tsp")]
    tsp_relationship_gating: bool,
    #[cfg(feature = "tsp")]
    relationship_drop_counter: Option<Arc<std::sync::atomic::AtomicU64>>,
    #[cfg(feature = "tsp")]
    tsp_key_state_policy: affinidi_tsp::KeyStatePolicy,
    #[cfg(feature = "tsp")]
    tsp_receive_policy: affinidi_tsp::ReceivePolicy,
    #[cfg(feature = "tsp")]
    tsp_retained_key_state_limit: usize,
}

impl Default for ATMConfigBuilder {
    fn default() -> Self {
        ATMConfigBuilder {
            ssl_certificates: vec![],
            fetch_cache_limit_count: 100,
            fetch_cache_limit_bytes: 1024 * 1024 * 10, // Defaults to 10MB Cache
            inbound_message_channel: None,
            inbound_message_receiver: None,
            websocket_ready_timeout: DEFAULT_WEBSOCKET_READY_TIMEOUT,
            unprocessable_message_channel: None,
            purge_policy_rejected_messages: true,
            allow_invalid_signatures: false,
            delete_unprocessable: true,
            receive_probe_after: Some(DEFAULT_RECEIVE_PROBE_AFTER),
            inbox_resync: true,
            unpack_forwards: true,
            unpack_policy: UnpackPolicy::default(),
            discover_features: DiscoverFeatures::default(),
            curve_preference: None,
            request_timeout: Duration::from_secs(15),
            clock: None,
            #[cfg(feature = "tsp")]
            relationship_store: None,
            #[cfg(feature = "tsp")]
            tsp_policy: crate::protocols::tsp::TspPolicy::Off,
            #[cfg(feature = "tsp")]
            tsp_capability_ttl: None,
            #[cfg(feature = "tsp")]
            tsp_relationship_gating: true,
            #[cfg(feature = "tsp")]
            relationship_drop_counter: None,
            #[cfg(feature = "tsp")]
            tsp_key_state_policy: affinidi_tsp::KeyStatePolicy::default(),
            #[cfg(feature = "tsp")]
            tsp_receive_policy: affinidi_tsp::ReceivePolicy::default(),
            #[cfg(feature = "tsp")]
            tsp_retained_key_state_limit: affinidi_tsp::keystate::DEFAULT_RETAINED_KEY_STATE,
        }
    }
}

impl ATMConfigBuilder {
    /// Default starting constructor for `ATMConfigBuilder`
    pub fn new() -> ATMConfigBuilder {
        ATMConfigBuilder::default()
    }

    /// Trust extra CA certificates for the mediator **websocket** connection,
    /// for a mediator whose certificate chains to a private or self-signed CA.
    ///
    /// Each entry is a file path to PEM encoded certificate(s); every
    /// certificate in each file becomes a trust root, in addition to the
    /// platform's native roots (which are still trusted). `build()` fails with
    /// `ATMError::SSLError` if a file cannot be opened or parsed. Paths add up
    /// across calls.
    ///
    /// ```
    /// # use affinidi_messaging_sdk::config::ATMConfig;
    /// let builder = ATMConfig::builder().with_ssl_certificate_paths(["certs/ca.pem"]);
    /// ```
    ///
    /// # Websocket only
    ///
    /// **These roots are not used for REST.** REST calls to the mediator (and
    /// DID resolution, authentication) go through the HTTP client of the
    /// `TDKSharedState` passed to [`crate::ATM::new`]; the SDK never builds an
    /// HTTP client of its own, so their trust comes from the TDK environment
    /// (`TDKEnvironment::set_ssl_certificate_paths`, applied when the
    /// `TDKSharedState` is created), not from this setting. To trust a private
    /// CA on every channel, configure it in both places. [`crate::ATM::new`]
    /// logs a warning when a root configured here is missing from the TDK
    /// environment's.
    pub fn with_ssl_certificate_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.ssl_certificates
            .extend(paths.into_iter().map(Into::into));
        self
    }

    /// Set the maximum number of messages to cache in the fetch task
    /// This is per profile
    /// Default: 100
    pub fn with_fetch_cache_limit_count(mut self, count: u32) -> Self {
        self.fetch_cache_limit_count = count;
        self
    }

    /// Set the maximum total size of messages to cache in the fetch task in bytes
    /// This is per profile
    /// Default: 10MB (1024*1024*10)
    pub fn with_fetch_cache_limit_bytes(mut self, count: u64) -> Self {
        self.fetch_cache_limit_bytes = count;
        self
    }

    /// Create a bounded channel that every profile's websocket hands its
    /// inbound messages to, so the application can take them from one place.
    /// Take the receiving end, once, with [`crate::ATM::get_inbound_channel`].
    ///
    /// The channel is lossless. When it is full (the application is behind)
    /// the transport keeps messages in its own caches (bounded by
    /// [`with_fetch_cache_limit_count`](Self::with_fetch_cache_limit_count) /
    /// [`with_fetch_cache_limit_bytes`](Self::with_fetch_cache_limit_bytes))
    /// and, once those are full, stops reading the socket until the channel
    /// drains. Held messages move to the channel as it makes room.
    ///
    /// This was a `broadcast` channel: any number of receivers, but a receiver
    /// more than `capacity` behind silently lost the oldest messages. It is
    /// now single-consumer `mpsc`. A `capacity` of zero is treated as one.
    pub fn with_inbound_message_channel(mut self, capacity: usize) -> Self {
        let (inbound_message_channel, receiver) = mpsc::channel(capacity.max(1));
        self.inbound_message_channel = Some(inbound_message_channel);
        self.inbound_message_receiver = Some(receiver);
        self
    }

    /// How long `profile_enable_websocket`, `profile_enable_mux_websocket`,
    /// `profile_start_live_streaming` and `profile_add(.., true)` wait for
    /// the first connect attempt to finish before giving up. A failed attempt
    /// is reported as soon as it fails, with its own error; this bounds only
    /// an attempt that hangs. Default [`DEFAULT_WEBSOCKET_READY_TIMEOUT`]
    /// (60s). Values below the websocket connect timeout (30s) are raised to
    /// it, so a slow but healthy first connect is never cut off.
    pub fn with_websocket_ready_timeout(mut self, timeout: Duration) -> Self {
        self.websocket_ready_timeout = timeout;
        self
    }

    /// Enable a broadcast channel that receives an
    /// [`crate::protocols::message_pickup::UnprocessableMessage`] for every
    /// inbound message the SDK can't process *before* it is deleted/dropped.
    /// Subscribe with [`crate::ATM::get_unprocessable_message_channel`] to
    /// observe or quarantine such messages instead of losing them to a log line.
    /// `capacity` bounds the broadcast buffer.
    pub fn with_unprocessable_message_channel(mut self, capacity: usize) -> Self {
        let (unprocessable_message_channel, _) = tokio::sync::broadcast::channel(capacity);
        self.unprocessable_message_channel = Some(unprocessable_message_channel);
        self
    }

    /// Control whether the message-pickup drain **deletes** a message that the
    /// configured `unpack_policy` rejected — a disallowed wrapping
    /// (`UnexpectedEnvelope`) or an addressing mismatch (`AddressingMismatch`).
    /// Default `true`: such messages are **deleted**, because the mediator's
    /// per-recipient queue is bounded (a fixed message limit) and a retained
    /// reject is redelivered every pickup, so it would accumulate and eventually
    /// fill the queue and block new inbound messages. Set `false` to **retain**
    /// them instead — e.g. for a bounded window during an `unpack_policy`
    /// tightening/upgrade, so a message rejected only by the stricter policy can
    /// be recovered by relaxing the policy — accepting that retained rejects
    /// count against the queue limit until processed or expired. Pair with
    /// [`Self::with_unprocessable_message_channel`] to observe what is affected.
    ///
    /// Non-recoverable input — malformed base64/UTF-8, an unsupported attachment
    /// type, or a cryptographically invalid signature (`VerificationFailed`) —
    /// is **always** deleted (it can never become processable), independent of
    /// this flag.
    pub fn with_purge_policy_rejected_messages(mut self, purge: bool) -> Self {
        self.purge_policy_rejected_messages = purge;
        self
    }

    /// Whether the websocket **live stream** deletes an inbound DIDComm frame
    /// it cannot unpack. Default `true`.
    ///
    /// A mediator keeps a message until its recipient deletes it, and counts
    /// it against the **sender's** per-recipient queue (`limits.queue.peer`)
    /// until then. A frame the recipient can never unpack used to be logged
    /// and left there, so one poison frame per redelivery became a permanent
    /// entry in the sender's quota, and enough of them stopped the sender
    /// reaching this DID at all. With this on, the live stream follows the
    /// pickup drain's rule (see [`Self::with_purge_policy_rejected_messages`]):
    /// a frame whose failure is a property of its bytes is deleted at once, a
    /// policy rejection per the purge flag, and one that failed transiently (a
    /// resolver hiccup) is left for redelivery and deleted only once it has
    /// failed three times. Every one is still reported on the
    /// [unprocessable-message channel](Self::with_unprocessable_message_channel)
    /// first. `false` restores the old behaviour (never delete).
    pub fn with_delete_unprocessable(mut self, delete: bool) -> Self {
        self.delete_unprocessable = delete;
        self
    }

    /// Probe the websocket's receive leg after `idle` without an inbound data
    /// frame; `None` turns the probe off. Default 60s.
    ///
    /// A ping/pong proves the socket, not that the mediator still delivers to
    /// it — a mediator that lost its streaming registration for this socket
    /// keeps answering pings while the inbox fills. The probe is a
    /// live-delivery request written straight to the socket: the mediator
    /// answers it, and redelivers anything waiting, through the very path that
    /// may have failed. If nothing at all arrives within 30s, the transport
    /// reconnects. Only sent while the transport's caches are empty, so a
    /// slow application is never mistaken for a dead mediator. The probe's own
    /// answer is consumed by the transport, not handed to the application.
    pub fn with_receive_probe(mut self, idle: Option<Duration>) -> Self {
        self.receive_probe_after = idle;
        self
    }

    /// Collect a live push the mediator could not make. Default `true`.
    ///
    /// A mediator (0.52 onward) that cannot queue a live push to this socket
    /// keeps the message in the inbox and sends an unthreaded Message Pickup
    /// 3.0 `status` saying how many wait. Nothing pushes that message again
    /// until live delivery is turned on afresh, so without help it waits for
    /// the next reconnect. With this on, the websocket transport recognises
    /// that status (authcrypted by this profile's own mediator, no `thid`,
    /// `message_count` above zero, about this profile's inbox) and asks the
    /// mediator to redeliver the inbox by turning live delivery off and on
    /// again on the same socket. The waiting messages then arrive through the
    /// ordinary inbound path, already-received ones possibly a second time
    /// (delivery is at-least-once, as after any reconnect). Any number of
    /// statuses are folded into one redelivery, redeliveries are at least 5 s
    /// apart, and none is asked for while the socket is down or while the
    /// transport's own caches are full.
    ///
    /// The same is done for messages that could not be read yet, when more
    /// than 64 of them wait at the mediator: on a key being loaded, and every
    /// ten minutes. With this off they come with the next connect.
    ///
    /// The status itself still reaches the application, as before. Turn this
    /// off if the application asks for redelivery on that status itself, or
    /// manages live delivery itself.
    pub fn with_inbox_resync(mut self, enabled: bool) -> Self {
        self.inbox_resync = enabled;
        self
    }

    /// Tolerate non-authoritative signatures that fail to verify when a signed
    /// message carries more than one signature. Default `false` (strict: any
    /// signature that is missing a `kid`, has an unresolvable/unsupported signer
    /// key, or is invalid fails the whole unpack). Set `true` to keep unpacking
    /// and record the offending signatures in
    /// [`UnpackMetadata::unverified_signers`](crate::messages::compat::UnpackMetadata)
    /// instead — the authoritative (`from`-matching) signature must still verify
    /// under `validate_addressing_consistency`, so this relaxes only
    /// supplementary co-signatures (e.g. a third-party notary using a curve this
    /// build can't resolve).
    pub fn with_allow_invalid_signatures(mut self, allow: bool) -> Self {
        self.allow_invalid_signatures = allow;
        self
    }

    /// When unpacking a message, if it is of type forward, try and unpack the forwarded message
    /// and return the innermost message instead of the forward message
    /// Default: true (will unpack the forward message)
    pub fn with_unpack_forwards(mut self, unpack_forwards: bool) -> Self {
        self.unpack_forwards = unpack_forwards;
        self
    }

    /// Set the policy [`crate::ATM::unpack`] enforces on received envelopes:
    /// which wrapping types are accepted and whether addressing consistency is
    /// checked. Defaults to the secure authcrypt-only baseline
    /// ([`UnpackPolicy::default`]); relax it when a protocol expects other
    /// wrappings.
    ///
    /// ```
    /// use affinidi_messaging_sdk::config::{ATMConfig, MessageWrappingType, UnpackPolicy};
    ///
    /// let config = ATMConfig::builder()
    ///     .with_unpack_policy(UnpackPolicy {
    ///         expected: vec![
    ///             MessageWrappingType::AuthcryptPlaintext,
    ///             MessageWrappingType::AnoncryptAuthcryptPlaintext,
    ///         ],
    ///         validate_addressing_consistency: true,
    ///         max_signatures: 2,
    ///         max_recipients: 100,
    ///     })
    ///     .build();
    /// ```
    pub fn with_unpack_policy(mut self, policy: UnpackPolicy) -> Self {
        self.unpack_policy = policy;
        self
    }

    /// You can specificy protocol information that can be discovered by others using the Dicover
    /// Features Protocol here. This is useful for things like indicating support for certain
    /// message types, transports, etc.
    /// Default: None (No discoverable information)
    pub fn with_discovery_features(mut self, features: DiscoverFeatures) -> Self {
        self.discover_features = features;
        self
    }

    /// Override the key-agreement curve preference used when packing
    /// encrypted messages. Curves are tried most-preferred first; the first
    /// curve both sender and recipient offer is chosen. Omit to use the
    /// default order (`X25519 > P-256 > P-384 > P-521 > secp256k1`).
    ///
    /// Example — prefer the NIST P-256 curve first (FIPS-leaning):
    /// ```no_run
    /// use affinidi_messaging_sdk::config::ATMConfig;
    /// use affinidi_crypto::jose::key_agreement::Curve;
    ///
    /// let config = ATMConfig::builder()
    ///     .with_curve_preference(vec![Curve::P256, Curve::P384, Curve::P521, Curve::X25519, Curve::K256])
    ///     .build();
    /// ```
    pub fn with_curve_preference(mut self, preference: Vec<Curve>) -> Self {
        self.curve_preference = Some(preference);
        self
    }

    /// Override the per-request timeout for the SDK's REST calls (the
    /// mediator's send/fetch/get/list/delete, OOB invitations and the
    /// well-known DID). Lower it for snappier failure on flaky links;
    /// raise it for high-latency mediators. Default: 15s.
    ///
    /// ```
    /// use affinidi_messaging_sdk::config::ATMConfig;
    /// use std::time::Duration;
    ///
    /// let config = ATMConfig::builder()
    ///     .with_request_timeout(Duration::from_secs(30))
    ///     .build();
    /// ```
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Inject the clock the SDK uses for expiry / TTL decisions
    /// (forwarded-message expiry, the WebSocket token-refresh deadline).
    /// Defaults to the real [`SystemClock`]; pass a `TestClock` to drive those
    /// reads deterministically in tests.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Inject a pluggable backing store for TSP relationship state.
    ///
    /// Defaults to an ephemeral
    /// [`crate::protocols::tsp::InMemoryRelationshipStore`] (wiped on process
    /// restart); pass a durable implementation of
    /// [`crate::protocols::tsp::RelationshipStore`] to persist relationship
    /// state across restarts.
    #[cfg(feature = "tsp")]
    pub fn with_relationship_store(
        mut self,
        store: Arc<dyn crate::protocols::tsp::RelationshipStore>,
    ) -> Self {
        self.relationship_store = Some(store);
        self
    }

    /// Set the protocol-selection policy for [`crate::ATM::send_to`].
    ///
    /// Defaults to [`crate::protocols::tsp::TspPolicy::Off`] (send_to always
    /// sends DIDComm). [`Preferred`](crate::protocols::tsp::TspPolicy::Preferred)
    /// picks TSP when the peer is known/derivable to speak it and falls back to
    /// DIDComm otherwise; [`Required`](crate::protocols::tsp::TspPolicy::Required)
    /// errors instead of falling back.
    #[cfg(feature = "tsp")]
    pub fn with_tsp_policy(mut self, policy: crate::protocols::tsp::TspPolicy) -> Self {
        self.tsp_policy = policy;
        self
    }

    /// Set how long a learned per-peer TSP capability stays fresh before it is
    /// re-derived. Defaults to `None` (never expires). Measured against the
    /// injected [`clock`](ATMConfigBuilder::with_clock).
    #[cfg(feature = "tsp")]
    pub fn with_tsp_capability_ttl(mut self, ttl: Duration) -> Self {
        self.tsp_capability_ttl = Some(ttl);
        self
    }

    /// Whether inbound TSP application messages are gated on an existing
    /// relationship (Rev 3 §7.2.2).
    ///
    /// Defaults to `true`, which is what the specification asks of an endpoint.
    /// Set `false` for a node that is not an endpoint in that sense — an
    /// intermediary, which by §5 handles messages for relationships it is not a
    /// party to and would otherwise drop all of them.
    #[cfg(feature = "tsp")]
    pub fn with_tsp_relationship_gating(mut self, gated: bool) -> Self {
        self.tsp_relationship_gating = gated;
        self
    }

    /// Provide a counter to increment on every §7.2.2 relationship-gate drop of
    /// an inbound TSP application message (design note
    /// `tsp-relationship-recovery.md`, D8). The consumer reads it into its
    /// telemetry sink; a rising count means peers are arriving whose relationship
    /// this endpoint has lost — the alarm the original incident lacked.
    #[cfg(feature = "tsp")]
    pub fn with_relationship_drop_counter(
        mut self,
        counter: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        self.relationship_drop_counter = Some(counter);
        self
    }

    /// How this endpoint keeps a peer's TSP key state fresh (Rev 3 §7.4.2):
    /// whether it resolves key state for itself, how long a silence must be
    /// before a peer's VID is re-resolved, and how often any one peer may be
    /// resolved.
    ///
    /// Defaults to resolving for itself with a day's threshold and a minute's
    /// rate limit. Set `self_resolving` false where the VID implementation
    /// maintains key state and delivers changes without being asked (§7.4.1),
    /// in which case the endpoint takes no action of its own.
    #[cfg(feature = "tsp")]
    pub fn with_tsp_key_state_policy(mut self, policy: affinidi_tsp::KeyStatePolicy) -> Self {
        self.tsp_key_state_policy = policy;
        self
    }

    /// What the TSP receive path refuses beyond what verification refuses.
    ///
    /// [`ReceivePolicy::require_confidential`](affinidi_tsp::ReceivePolicy::require_confidential)
    /// refuses every signed-only (non-confidential, Rev 3 §3.5) message —
    /// control messages included, which then never change relationship
    /// state — so a consumer that relies on confidentiality need not check
    /// `UnpackedMessage::confidential` itself. A refused message is an
    /// unpack failure that is not transient (it is not left queued). The
    /// default accepts signed-only messages, as before.
    #[cfg(feature = "tsp")]
    pub fn with_tsp_receive_policy(mut self, policy: affinidi_tsp::ReceivePolicy) -> Self {
        self.tsp_receive_policy = policy;
        self
    }

    /// How many peers whose TSP relationships have ended keep their key-state
    /// bookkeeping (last seen, refresh back-off). It is kept so cancelling and
    /// re-forming a relationship cannot reset a back-off; past `limit` the
    /// peer whose relationship ended longest ago is forgotten, and re-forming
    /// a relationship with it confirms its key state afresh. Defaults to
    /// [`affinidi_tsp::keystate::DEFAULT_RETAINED_KEY_STATE`] (10 000).
    #[cfg(feature = "tsp")]
    pub fn with_tsp_retained_key_state_limit(mut self, limit: usize) -> Self {
        self.tsp_retained_key_state_limit = limit;
        self
    }

    pub fn build(self) -> Result<ATMConfig, ATMError> {
        // Process any custom SSL certificates
        let mut certs = vec![];
        let mut failed_certs = false;
        for cert in &self.ssl_certificates {
            let file = File::open(cert).map_err(|e| {
                ATMError::SSLError(format!(
                    "Couldn't open SSL certificate file ({cert})! Reason: {e}"
                ))
            })?;
            let mut reader = BufReader::new(file);

            for cert in CertificateDer::pem_reader_iter(&mut reader) {
                match cert {
                    Ok(cert) => certs.push(cert),
                    Err(e) => {
                        failed_certs = true;
                        error!("Couldn't parse SSL certificate! Reason: {}", e)
                    }
                }
            }
        }
        if failed_certs {
            return Err(ATMError::SSLError(
                "Couldn't parse all SSL certificates!".to_owned(),
            ));
        }
        let websocket_tls = websocket_tls_config(&certs)?;

        // When TSP protocol selection is enabled, advertise the TSP capability
        // URI in Discover Features 2.0 so peers can discover it proactively
        // (symmetric with `send_to` preferring TSP for peers known to support it).
        #[cfg(feature = "tsp")]
        let discover_features = {
            let mut df = self.discover_features;
            if self.tsp_policy != crate::protocols::tsp::TspPolicy::Off
                && !df
                    .protocols
                    .iter()
                    .any(|p| p == crate::protocols::tsp::TSP_DISCOVER_FEATURE_URI)
            {
                df.protocols
                    .push(crate::protocols::tsp::TSP_DISCOVER_FEATURE_URI.to_string());
            }
            df
        };
        #[cfg(not(feature = "tsp"))]
        let discover_features = self.discover_features;

        Ok(ATMConfig {
            ssl_certificates: certs,
            websocket_tls,
            fetch_cache_limit_count: self.fetch_cache_limit_count,
            fetch_cache_limit_bytes: self.fetch_cache_limit_bytes,
            inbound_message_channel: self.inbound_message_channel,
            inbound_message_receiver: Arc::new(std::sync::Mutex::new(
                self.inbound_message_receiver,
            )),
            websocket_ready_timeout: self
                .websocket_ready_timeout
                .max(crate::transports::websockets::proxy::WEBSOCKET_CONNECT_TIMEOUT),
            unprocessable_message_channel: self.unprocessable_message_channel,
            purge_policy_rejected_messages: self.purge_policy_rejected_messages,
            allow_invalid_signatures: self.allow_invalid_signatures,
            delete_unprocessable: self.delete_unprocessable,
            receive_probe_after: self.receive_probe_after,
            inbox_resync: self.inbox_resync,
            unpack_forwards: self.unpack_forwards,
            unpack_policy: self.unpack_policy,
            discover_features: Arc::new(RwLock::new(discover_features)),
            curve_preference: self.curve_preference,
            request_timeout: self.request_timeout,
            clock: self.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            #[cfg(feature = "tsp")]
            relationship_store: self.relationship_store.unwrap_or_else(|| {
                Arc::new(crate::protocols::tsp::InMemoryRelationshipStore::default())
            }),
            #[cfg(feature = "tsp")]
            tsp_policy: self.tsp_policy,
            #[cfg(feature = "tsp")]
            tsp_capability_ttl: self.tsp_capability_ttl,
            #[cfg(feature = "tsp")]
            tsp_relationship_gating: self.tsp_relationship_gating,
            #[cfg(feature = "tsp")]
            relationship_drop_counter: self.relationship_drop_counter,
            #[cfg(feature = "tsp")]
            tsp_key_state_policy: self.tsp_key_state_policy,
            #[cfg(feature = "tsp")]
            tsp_receive_policy: self.tsp_receive_policy,
            #[cfg(feature = "tsp")]
            tsp_retained_key_state_limit: self.tsp_retained_key_state_limit,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The divergence check behind `ATM::new`'s warning: a websocket root the
    /// REST client was not built with counts as missing; one it was built
    /// with (by DER, whatever its path) does not.
    #[test]
    fn websocket_roots_missing_from_rest_are_counted() {
        let a = CertificateDer::from(vec![1u8, 2, 3]);
        let b = CertificateDer::from(vec![4u8, 5, 6]);
        let one_a = std::slice::from_ref(&a);
        let one_b = std::slice::from_ref(&b);
        let both = [a.clone(), b.clone()];
        assert_eq!(roots_missing_from_rest(&[], &[]), 0);
        assert_eq!(roots_missing_from_rest(one_a, &[]), 1);
        assert_eq!(roots_missing_from_rest(one_a, one_a), 0);
        assert_eq!(roots_missing_from_rest(&both, one_b), 1);
        assert_eq!(roots_missing_from_rest(one_a, &[b.clone(), a.clone()]), 0);
    }

    /// A clock fixed at a chosen instant — proves an injected clock flows
    /// through to the SDK's time reads without pulling the `test-clock` feature.
    #[derive(Debug)]
    struct FixedClock(u64);
    impl Clock for FixedClock {
        fn unix_secs(&self) -> u64 {
            self.0
        }
        fn unix_millis(&self) -> u128 {
            self.0 as u128 * 1_000
        }
    }

    #[test]
    fn defaults_to_a_live_system_clock() {
        let config = ATMConfig::builder().build().unwrap();
        assert!(
            config.clock().unix_secs() > 0,
            "default is the system clock"
        );
    }

    #[test]
    fn injected_clock_is_used() {
        let config = ATMConfig::builder()
            .with_clock(Arc::new(FixedClock(1_234)))
            .build()
            .unwrap();
        assert_eq!(config.clock().unix_secs(), 1_234);
    }

    /// Rev 3 §7.2.2 asks an endpoint to gate application messages on an
    /// existing relationship, so that is the default. An intermediary turns it
    /// off: by §5 it handles messages for relationships it is not a party to,
    /// and would otherwise drop every one of them.
    #[test]
    #[cfg(feature = "tsp")]
    fn relationship_gating_defaults_on_and_can_be_turned_off() {
        let config = ATMConfig::builder().build().unwrap();
        assert!(config.tsp_relationship_gating());

        let config = ATMConfig::builder()
            .with_tsp_relationship_gating(false)
            .build()
            .unwrap();
        assert!(!config.tsp_relationship_gating());
    }

    /// The key-state policy defaults to resolving for oneself (Rev 3 §7.4.2)
    /// with a day's re-verification threshold and a minute's rate limit, and
    /// can be replaced wholesale — including turning the rules off for a
    /// deployment where the VID implementation maintains key state itself.
    #[test]
    #[cfg(feature = "tsp")]
    fn retained_key_state_limit_defaults_and_overrides() {
        let config = ATMConfig::builder().build().unwrap();
        assert_eq!(config.tsp_retained_key_state_limit(), 10_000);
        let config = ATMConfig::builder()
            .with_tsp_retained_key_state_limit(5)
            .build()
            .unwrap();
        assert_eq!(config.tsp_retained_key_state_limit(), 5);
    }

    #[test]
    #[cfg(feature = "tsp")]
    fn receive_policy_defaults_to_accepting_signed_only_messages() {
        let config = ATMConfig::builder().build().unwrap();
        assert!(!config.tsp_receive_policy().require_confidential);
        let config = ATMConfig::builder()
            .with_tsp_receive_policy(affinidi_tsp::ReceivePolicy::require_confidential())
            .build()
            .unwrap();
        assert!(config.tsp_receive_policy().require_confidential);
    }

    #[test]
    #[cfg(feature = "tsp")]
    fn key_state_policy_defaults_and_overrides() {
        let config = ATMConfig::builder().build().unwrap();
        let policy = config.tsp_key_state_policy();
        assert!(policy.self_resolving);
        assert_eq!(
            policy.reverification_threshold,
            std::time::Duration::from_secs(60 * 60 * 24)
        );
        assert_eq!(
            policy.resolution_rate_limit,
            std::time::Duration::from_secs(60)
        );

        let config = ATMConfig::builder()
            .with_tsp_key_state_policy(affinidi_tsp::KeyStatePolicy {
                self_resolving: false,
                reverification_threshold: std::time::Duration::from_secs(1),
                resolution_rate_limit: std::time::Duration::from_secs(2),
            })
            .build()
            .unwrap();
        let policy = config.tsp_key_state_policy();
        assert!(!policy.self_resolving);
        assert_eq!(
            policy.reverification_threshold,
            std::time::Duration::from_secs(1)
        );
        assert_eq!(
            policy.resolution_rate_limit,
            std::time::Duration::from_secs(2)
        );
    }

    /// Policy-rejected pickup messages are **deleted by default** — the
    /// mediator queue is bounded, so a retained reject redelivered every pickup
    /// would accumulate and fill it. Operators opt into retention explicitly.
    #[test]
    fn policy_rejected_messages_are_deleted_by_default() {
        let config = ATMConfig::builder().build().unwrap();
        assert!(
            config.purge_policy_rejected_messages(),
            "the default deletes policy-rejected messages (bounded mediator queue)"
        );

        let retained = ATMConfig::builder()
            .with_purge_policy_rejected_messages(false)
            .build()
            .unwrap();
        assert!(
            !retained.purge_policy_rejected_messages(),
            "opting out retains policy-rejected messages"
        );
    }

    /// D8: a configured counter records each §7.2.2 drop; with none configured,
    /// recording is a no-op that never panics.
    #[cfg(feature = "tsp")]
    #[test]
    fn relationship_drop_counter_records_when_configured() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let counter = Arc::new(AtomicU64::new(0));
        let config = ATMConfig::builder()
            .with_relationship_drop_counter(counter.clone())
            .build()
            .unwrap();
        config.record_relationship_drop();
        config.record_relationship_drop();
        assert_eq!(counter.load(Ordering::Relaxed), 2);

        // No counter configured: recording is a harmless no-op.
        let none = ATMConfig::builder().build().unwrap();
        none.record_relationship_drop();
    }
}
