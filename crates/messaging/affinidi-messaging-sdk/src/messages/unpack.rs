use crate::{ATM, SharedState, errors::ATMError, messages::compat::UnpackMetadata};
use affinidi_messaging_didcomm::message::Message;
use affinidi_secrets_resolver::SecretsResolver;
use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use tracing::{Instrument, Level, debug, span, warn};

use crate::config::UnpackPolicy;
use crate::messages::wrapping::{CryptoLayer, EncLayerKind, MessageWrappingType};

/// Decodes a forward's base64url attachment with or without padding:
/// `forward_message` writes none (DIDComm v2.1 base64url), other senders may.
const FORWARD_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

impl ATM {
    pub async fn unpack(&self, message: &str) -> Result<(Message, UnpackMetadata), ATMError> {
        let _span = span!(Level::DEBUG, "unpack",);

        async move { self.inner.unpack(message).await }
            .instrument(_span)
            .await
    }

    /// Tries to process a mesage that contains a forwarded message (raw envelope).
    pub async fn unpack_forward(
        &self,
        message: &Message,
    ) -> Result<(Message, UnpackMetadata), ATMError> {
        let _span = span!(Level::DEBUG, "unpack_forward",);

        async move { self.inner.unpack_forward(message).await }
            .instrument(_span)
            .await
    }
}

/// Maximum number of forward message layers that will be unwrapped.
/// Prevents denial-of-service via deeply nested forward envelopes.
const MAX_FORWARD_DEPTH: usize = 10;

/// Maximum number of cryptographic envelope layers (JWE/JWS) a single message
/// may nest. Every DIDComm-defined wrapping reaches at most **two** crypto
/// layers — `anoncrypt(authcrypt(plaintext))`, `authcrypt(sign(plaintext))`,
/// or `anoncrypt(sign(plaintext))`. The spec forbids deeper nesting (e.g.
/// `anoncrypt(authcrypt(sign(plaintext)))`), so enforcing the cap *before*
/// removing a third layer both rejects non-conformant stacks and bounds
/// decrypt/verify work against a nested-envelope DoS.
const MAX_CRYPTO_LAYERS: usize = 2;

/// Default signature cap (`5`) for [`crate::config::UnpackPolicy::default`] —
/// what an application `unpack` (and the message-pickup drain, which shares the
/// configured policy) gets out of the box. Bounds the signature *count* before
/// any signer DID is resolved, guarding against a resolution-amplification DoS.
/// This is a **default, not an absolute ceiling**: applications may raise
/// `UnpackPolicy::max_signatures` to any value.
pub(crate) const DEFAULT_MAX_SIGNATURES: usize = 5;

/// Default recipient cap (`100`) for a single JWE layer, used by
/// [`crate::config::UnpackPolicy::default`]. Bounds the recipient *count*
/// before the recipient-matching loop, guarding against a parse/allocation DoS.
/// This is a **default, not an absolute ceiling**: applications may raise
/// `UnpackPolicy::max_recipients` to any value. Mirrors the mediator's
/// `to_recipients` default.
pub(crate) const DEFAULT_MAX_RECIPIENTS: usize = 100;

/// Per-message DID-resolution budget for a single `unpack` call, spanning every
/// cryptographic layer **and** every forward hop (it is *not* reset per hop).
///
/// `enforce_policy`'s wrapping allow-list can only run *after* the layers are
/// decrypted and their signatures verified — and each signer/sender key is a
/// DID resolution, which for `did:web` is an outbound HTTPS fetch. Without a
/// shared ceiling, a frame that is ultimately rejected could still drive
/// `MAX_CRYPTO_LAYERS × MAX_FORWARD_DEPTH × max_signatures` attacker-chosen
/// resolutions. This budget scales with the caller's `max_signatures` (so a
/// legitimately multi-signed message still resolves) plus headroom for one
/// sender key per crypto layer and one resolution per forward hop — but
/// crucially does **not** multiply those together. With the defaults the ceiling
/// is `5 + 2 + 10 = 17` resolutions per inbound frame.
fn resolution_budget(policy: &UnpackPolicy) -> usize {
    policy
        .max_signatures
        .saturating_add(MAX_CRYPTO_LAYERS)
        .saturating_add(MAX_FORWARD_DEPTH)
}

/// Charge one DID resolution against the per-message [`resolution_budget`],
/// erroring when it is exhausted (so cross-layer / cross-hop resolution
/// amplification is bounded).
fn charge_resolution(budget: &mut usize) -> Result<(), ATMError> {
    *budget = budget.checked_sub(1).ok_or_else(|| {
        ATMError::UnexpectedEnvelope(
            "message exceeded its DID-resolution budget: too many signer/sender \
             keys to resolve across its cryptographic layers and forward hops"
                .to_string(),
        )
    })?;
    Ok(())
}

/// Why a signer's verification key could not be produced.
///
/// The distinction is a *retry* decision, not cosmetic. The message-pickup drain
/// leaves possibly-transient failures queued and purges deterministic ones; a
/// deterministic failure that is re-queued comes back every pickup cycle
/// forever. Collapsing both into one "couldn't resolve" is what made an
/// unsupported-curve co-signer poison-loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyResolutionError {
    /// The signer's DID did not resolve because the resolver could not reach
    /// what it needed (network, cache server, timeout). **May** succeed later
    /// — safe to retry. See [`resolution_may_recover`].
    Unresolvable,
    /// The DID resolved, but no verification key usable by this build could be
    /// derived from it — no matching verification method, undecodable key
    /// material, or a curve this build cannot verify (e.g. P-384/P-521). Fails
    /// identically on every retry.
    Unusable,
}

/// Could resolving this DID succeed later? Only when the resolver failed to
/// reach what it needed: a failed fetch, the cache server's transport, or a
/// timeout. Anything else (an unsupported method, a malformed DID, a host the
/// policy refuses, an invalid document or log) fails the same way on every
/// retry, so a frame that depends on it must not be kept for redelivery: a
/// sender could otherwise park undecryptable frames in a recipient's queue by
/// naming a DID that can never resolve.
fn resolution_may_recover(err: &affinidi_did_resolver_cache_sdk::errors::DIDCacheError) -> bool {
    use affinidi_did_resolver_cache_sdk::errors::DIDCacheError;
    matches!(
        err,
        DIDCacheError::NetworkFetch(_)
            | DIDCacheError::TransportError(_)
            | DIDCacheError::NetworkTimeout
    )
}

/// Why a signature did not verify.
#[derive(Debug)]
enum SignatureFailure {
    /// No key to verify it with.
    Key(KeyResolutionError),
    /// It is not a signature by the key resolved.
    Invalid(String),
}

impl SignatureFailure {
    /// Whether trying again against the same document would fail the same way.
    fn is_final(&self) -> bool {
        !matches!(self, Self::Key(KeyResolutionError::Unresolvable))
    }
}

/// A resolved signer key: a classical one for `verify_parsed_signature`, or
/// an opt-in ML-DSA key with the parameter set its multicodec names. The set
/// is the key's, so the JWS header cannot choose it.
enum SignerKeyMaterial {
    Classical(affinidi_messaging_didcomm::jws::verify::VerifyKey),
    #[cfg(feature = "post-quantum")]
    MlDsa(
        affinidi_messaging_didcomm::jws::verify::MlDsaParameterSet,
        Vec<u8>,
    ),
}

/// Whether `alg` is an ML-DSA `alg` (`ML-DSA-44`/`65`/`87`), the `alg`s whose
/// signature is not 64 bytes. Without the `post-quantum` feature none is, so
/// such a JWS is refused at parse as before. Which set a signature must be is
/// decided later, by the signer's resolved key.
fn is_ml_dsa(alg: &str) -> bool {
    use affinidi_messaging_didcomm::jws::sign::{ALG_ML_DSA_44, ALG_ML_DSA_65, ALG_ML_DSA_87};
    cfg!(feature = "post-quantum") && [ALG_ML_DSA_44, ALG_ML_DSA_65, ALG_ML_DSA_87].contains(&alg)
}

/// A sender's DID document, fetched again for a message that did not check
/// out ([`SharedState::refresh_sender_document`]).
#[must_use]
pub(crate) struct RefreshedSender {
    /// It is recent enough that a failure against it stands.
    settles: bool,
}

impl RefreshedSender {
    /// The message failed against this document too: `Ok` when that failure
    /// stands, else keep the message.
    pub(crate) fn settle(self) -> Result<(), ATMError> {
        if self.settles {
            Ok(())
        } else {
            Err(sender_key_not_known())
        }
    }
}

/// A message from a sender whose latest keys are not known now.
pub(crate) fn sender_key_not_known() -> ATMError {
    ATMError::KeyNotAvailable(
        "the message does not check out against the sender's DID document held here, which may \
         not be its latest; it is judged once a later one is fetched"
            .into(),
    )
}

/// A message sealed to a key of ours that is not loaded, or may not be.
pub(crate) fn own_key_not_loaded() -> ATMError {
    ATMError::KeyNotAvailable(
        "the message is sealed to a key of ours that is not loaded; it is read once it is".into(),
    )
}

/// The key ids a JWE's recipients name.
fn recipient_kids(recipients: &[serde_json::Value]) -> impl Iterator<Item = &str> {
    recipients
        .iter()
        .filter_map(|recipient| recipient["header"]["kid"].as_str())
}

/// The DID a key id belongs to, as it is resolved (its did:scid `src` kept).
fn did_of(kid: &str) -> &str {
    kid.split_once('#').map_or(kid, |(did, _)| did)
}

/// What a message is being read for.
#[derive(Clone, Copy)]
struct Reading<'a> {
    /// The id it is remembered by.
    frame: &'a str,
    /// The DID whose queue it was drained from, registered with this ATM or
    /// not; `None` on the live stream and for a message of the application's.
    receiver: Option<&'a str>,
}

/// Our own DID document, and what it proves ([`SharedState::own_document`]).
pub(crate) struct OwnDocument {
    pub(crate) doc: affinidi_did_common::Document,
    evidence: Evidence,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Evidence {
    /// The DID determines it, so it lists all there is.
    Fixed,
    /// Fetched since the message first failed.
    Fetched,
    /// Older than that, or it may be.
    Old,
}

/// One cryptographic layer removed while unwrapping a message, recorded
/// outermost-first so the stack can be classified into a
/// [`MessageWrappingType`] and checked for addressing consistency.
enum EnvLayer {
    /// An encryption layer (JWE). `skid` is the authcrypt sender key id
    /// (`None` for anoncrypt).
    Encrypted {
        kind: EncLayerKind,
        skid: Option<String>,
    },
    /// A signature layer (JWS). The verified signer `kid`s are recorded in
    /// [`UnpackMetadata::signers`].
    Signed,
}

impl SharedState {
    pub async fn unpack(&self, message: &str) -> Result<(Message, UnpackMetadata), ATMError> {
        let _span = span!(Level::DEBUG, "unpack",);

        async move {
            self.unpack_with(message, self.config.unpack_policy(), None)
                .await
        }
        .instrument(_span)
        .await
    }

    /// Unpack a message enforcing an explicit [`UnpackPolicy`]. Used internally
    /// so the message-pickup drain can pass the configured policy explicitly;
    /// application code goes through [`Self::unpack`], which applies
    /// `config.unpack_policy`. The drain also names the DID whose queue it reads
    /// (`receiver`).
    pub(crate) async fn unpack_with(
        &self,
        message: &str,
        policy: &UnpackPolicy,
        receiver: Option<&str>,
    ) -> Result<(Message, UnpackMetadata), ATMError> {
        let mut msg_string = message.to_string();
        let mut forward_depth: usize = 0;

        // Per-message DID-resolution budget, shared across every crypto layer
        // *and* every forward hop of this single `unpack` (deliberately not
        // reset per hop). Bounds attacker-driven outbound resolution — a
        // `did:web` resolve is an arbitrary HTTPS fetch — so a frame that is
        // ultimately policy-rejected can't first drive resolution across
        // `MAX_CRYPTO_LAYERS × MAX_FORWARD_DEPTH × max_signatures` signers.
        let mut budget = resolution_budget(policy);

        loop {
            // Compute SHA-256 hash of the packed message
            let sha256_hash = sha256::digest(&msg_string);

            // Unwrap every cryptographic layer (JWE/JWS), building the layer
            // stack and metadata.
            let reading = Reading {
                frame: &sha256_hash,
                receiver,
            };
            // Boxed: every future that awaits an unpack would hold all of its
            // state inline otherwise (`tests/future_size.rs`).
            let (msg, mut metadata, layers) =
                Box::pin(self.unpack_layers(&msg_string, reading, policy, &mut budget)).await?;

            if self.config.unpack_forwards && msg.typ == "https://didcomm.org/routing/2.0/forward" {
                forward_depth += 1;
                if forward_depth > MAX_FORWARD_DEPTH {
                    return Err(ATMError::MsgReceiveError(format!(
                        "Forward message nesting depth exceeded maximum of {MAX_FORWARD_DEPTH}"
                    )));
                }
                // Extract the inner message and loop to unpack it
                msg_string = Self::extract_forward_payload(&msg, self.config.clock().unix_secs())?;
                continue;
            }

            // Classify the wrapping, enforce the policy's allow-list, and
            // (optionally) enforce message-layer addressing consistency. This
            // also binds `sign_from` to the verified signer that matches `from`.
            Self::enforce_policy(&msg, &mut metadata, &layers, policy)?;

            return Ok((msg, metadata));
        }
    }

    /// Iteratively remove cryptographic layers (JWE → decrypt, JWS → verify all
    /// signatures) from `input` until a plaintext DIDComm message remains,
    /// returning it with populated [`UnpackMetadata`] and the ordered layer
    /// stack (outermost first).
    async fn unpack_layers(
        &self,
        input: &str,
        reading: Reading<'_>,
        policy: &UnpackPolicy,
        budget: &mut usize,
    ) -> Result<(Message, UnpackMetadata, Vec<EnvLayer>), ATMError> {
        let mut current = input.to_string();
        let mut layers: Vec<EnvLayer> = Vec::new();

        let mut encrypted = false;
        let mut authenticated = false;
        let mut non_repudiation = false;
        let mut encrypted_from_kid: Option<String> = None;
        let mut encrypted_to_kids: Vec<String> = Vec::new();
        let mut signers: Vec<String> = Vec::new();
        let mut unverified_signers: Vec<String> = Vec::new();
        // Every encryption layer so far was hybrid post-quantum.
        let mut all_layers_pq = true;

        loop {
            let value: serde_json::Value = serde_json::from_str(&current).map_err(|e| {
                ATMError::DidcommError("Cannot parse message as JSON".into(), e.to_string())
            })?;

            let is_jwe = value.get("ciphertext").is_some() && value.get("recipients").is_some();
            let is_jws = value.get("payload").is_some() && value.get("signatures").is_some();

            // Reject a third (or deeper) cryptographic layer *before* removing
            // it: no DIDComm-defined wrapping nests more than two crypto layers,
            // so anything deeper is non-conformant — and refusing it here also
            // bounds decrypt/verify work against a nested-envelope DoS.
            if (is_jwe || is_jws) && layers.len() >= MAX_CRYPTO_LAYERS {
                return Err(ATMError::UnexpectedEnvelope(format!(
                    "message nests more than the maximum of {MAX_CRYPTO_LAYERS} \
                     cryptographic layers"
                )));
            }

            if is_jwe {
                // JWE — decrypt one encryption layer.
                let (plaintext, kind, skid, recipient_kid, post_quantum) = self
                    .decrypt_layer(&current, &value, reading, policy, budget)
                    .await?;
                encrypted = true;
                all_layers_pq &= post_quantum;
                if kind == EncLayerKind::Authcrypt {
                    authenticated = true;
                    // The first (outermost) authcrypt layer sets the sender
                    // key. No accepted wrapping has more than one authcrypt
                    // layer, so a stack with another is refused by the policy.
                    if encrypted_from_kid.is_none() {
                        encrypted_from_kid = skid.clone();
                    }
                }
                encrypted_to_kids.push(recipient_kid);
                layers.push(EnvLayer::Encrypted { kind, skid });
                current = plaintext;
                continue;
            } else if is_jws {
                // JWS — verify each signature and attribute the signers.
                let (payload, verified_kids, unverified_kids) = self
                    .verify_all_signatures(&current, reading.frame, policy, budget)
                    .await?;
                non_repudiation = true;
                // Accumulate across layers (outermost first) rather than
                // overwrite — a second JWS layer must not erase the outer
                // signer from metadata. (Such a stack is rejected by the
                // wrapping taxonomy in `enforce_policy`, but the metadata must
                // still be faithful.) `unverified_kids` is non-empty only when
                // `allow_invalid_signatures` tolerated a failed co-signature.
                signers.extend(verified_kids);
                unverified_signers.extend(unverified_kids);
                layers.push(EnvLayer::Signed);
                current = payload;
                continue;
            } else if value.get("type").is_some() {
                // Plaintext DIDComm message — the innermost payload.
                let msg = Message::from_json(current.as_bytes()).map_err(|e| {
                    ATMError::DidcommError("Cannot parse plaintext message".into(), e.to_string())
                })?;
                debug!("message unpacked:\n{:#?}", msg);

                let metadata = UnpackMetadata {
                    encrypted,
                    authenticated,
                    non_repudiation,
                    // A message is "anonymous" when encrypted without any
                    // authcrypt layer (anoncrypt-only) and unsigned.
                    anonymous_sender: encrypted && !authenticated && signers.is_empty(),
                    encrypted_from_kid,
                    encrypted_to_kids,
                    signers,
                    unverified_signers,
                    sha256_hash: reading.frame.to_string(),
                    post_quantum: encrypted && all_layers_pq,
                    ..Default::default()
                };
                return Ok((msg, metadata, layers));
            } else {
                return Err(ATMError::DidcommError(
                    "Cannot detect message format".into(),
                    "expected JWE, JWS, or plaintext".into(),
                ));
            }
        }
    }

    /// Unpack a JWE (encrypted) message
    /// Decrypt a single JWE encryption layer, returning the decrypted payload
    /// (as a UTF-8 string, which may itself be another envelope), the layer's
    /// authentication kind, the authcrypt sender `skid` (`None` for anoncrypt),
    /// the recipient `kid` that decrypted it, and whether the layer was a
    /// hybrid post-quantum envelope.
    async fn decrypt_layer(
        &self,
        jwe_str: &str,
        value: &serde_json::Value,
        reading: Reading<'_>,
        policy: &UnpackPolicy,
        budget: &mut usize,
    ) -> Result<(String, EncLayerKind, Option<String>, String, bool), ATMError> {
        use affinidi_crypto::jose::key_agreement::{PrivateKeyAgreement, PublicKeyAgreement};
        use affinidi_messaging_didcomm::jwe::decrypt::{
            SenderKey, authcrypt_sender_kid, decrypt_bound,
        };

        // Extract recipient KIDs from the JWE
        let recipients = value["recipients"].as_array().ok_or_else(|| {
            ATMError::DidcommError("Invalid JWE".into(), "no recipients array".into())
        })?;

        // Bound the recipient count before the match loop, mirroring how the
        // signature cap is enforced where signatures are seen: the policy is the
        // single knob (callers may raise it to any value they expect).
        if recipients.len() > policy.max_recipients {
            return Err(ATMError::UnexpectedEnvelope(format!(
                "JWE addresses {} recipients, exceeding the policy maximum of {}",
                recipients.len(),
                policy.max_recipients
            )));
        }

        // `HPKE-10-KE` is anoncrypt with its own key type: no key-agreement
        // curve, no sender, so it never reaches the classical / hybrid path.
        #[cfg(feature = "post-quantum")]
        if affinidi_messaging_didcomm::jwe::decrypt::jwe_alg(jwe_str).is_ok_and(|alg| {
            alg == affinidi_messaging_didcomm::jwe::envelope::ALG_ANONCRYPT_HPKE_10_KE
        }) {
            let decrypted = self.open_hpke_10_ke(jwe_str, recipients, reading).await?;
            let plaintext = String::from_utf8(decrypted.plaintext).map_err(|e| {
                ATMError::DidcommError("Decrypted payload is not valid UTF-8".into(), e.to_string())
            })?;
            // The JWE layer names no sender; `authenticated` stays false.
            return Ok((
                plaintext,
                EncLayerKind::Anoncrypt,
                None,
                decrypted.recipient_kid,
                true,
            ));
        }

        // Find a local secret matching one of the recipient KIDs
        let mut recipient_kid_str = String::new();
        let mut recipient_private: Option<PrivateKeyAgreement> = None;

        let mut missing = Vec::new();
        for kid in recipient_kids(recipients) {
            let Some(secret) = self.tdk_common.secrets_resolver().get_secret(kid).await else {
                missing.push(kid);
                continue;
            };
            let Some(curve) = secret.get_key_type().key_agreement_curve() else {
                continue;
            };
            if let Ok(pk) = PrivateKeyAgreement::from_raw_bytes(curve, secret.get_private_bytes()) {
                recipient_kid_str = kid.to_string();
                recipient_private = Some(pk);
                break;
            }
        }

        let Some(recipient_private) = recipient_private else {
            let no_key = ATMError::DidcommError(
                "Couldn't unpack incoming message".into(),
                "no local secret matches any JWE recipient".into(),
            );
            return Err(self.recipient_key_not_held(&missing, reading, no_key).await);
        };

        // For authcrypt, the sender key id the header binds (`skid` ==
        // `apu`); a header naming two senders is refused here, before any
        // resolution. The key resolved for that id is handed to `decrypt`
        // together with the id, and `decrypt` reports the same id back.
        let skid = authcrypt_sender_kid(jwe_str).map_err(|e| {
            ATMError::DidcommError("Couldn't unpack incoming message".into(), e.to_string())
        })?;
        // A hybrid post-quantum envelope names this recipient's ML-KEM key
        // (`pq_kid`); load exactly that secret. A classical envelope has
        // none and decrypts as before.
        #[cfg(feature = "post-quantum")]
        let pq_private = {
            use affinidi_messaging_didcomm::jwe::decrypt::recipient_pq_kid;
            let pq_kid = recipient_pq_kid(jwe_str, &recipient_kid_str).map_err(|e| {
                ATMError::DidcommError("Couldn't unpack incoming message".into(), e.to_string())
            })?;
            match pq_kid {
                Some(pq_kid) => {
                    // The ML-KEM key must be the same identity's as the
                    // X25519 key this envelope is addressed to.
                    if Self::base_did(&pq_kid) != Self::base_did(&recipient_kid_str) {
                        return Err(ATMError::DidcommError(
                            "Couldn't unpack incoming message".into(),
                            format!(
                                "post-quantum envelope: pq_kid '{pq_kid}' is not a key of the \
                                 recipient '{recipient_kid_str}'"
                            ),
                        ));
                    }
                    Some(self.ml_kem_secret(&pq_kid, reading).await?)
                }
                None => None,
            }
        };
        let open = |sender_public: Option<&PublicKeyAgreement>| {
            let sender = skid
                .as_deref()
                .zip(sender_public)
                .map(|(kid, public)| SenderKey::new(kid, public));
            #[cfg(feature = "post-quantum")]
            if let Some(pq_private) = &pq_private {
                return affinidi_messaging_didcomm::jwe::decrypt::decrypt_bound_pq_for(
                    jwe_str,
                    &recipient_kid_str,
                    &recipient_private,
                    pq_private,
                    sender,
                );
            }
            decrypt_bound(jwe_str, &recipient_kid_str, &recipient_private, sender)
        };

        // A sender DID that does not resolve is a `DIDError`, which is
        // transient: the frame is kept for redelivery, not deleted as
        // undecryptable. Only a missing or unusable key is "no sender key".
        let (sender_public, cached) = match &skid {
            Some(skid) => self.resolve_sender_key_agreement(skid, budget).await?,
            None => (None, false),
        };
        let mut decrypted = open(sender_public.as_ref());
        // The sender may have rotated since its document was cached: the key
        // is not listed, or the one listed is not the one it used.
        if decrypted.is_err()
            && cached
            && let Some(skid) = &skid
            && let Some(refreshed) = self
                .refresh_sender_document(did_of(skid), reading.frame, budget)
                .await?
        {
            let (fresh, _) = self.resolve_sender_key_agreement(skid, budget).await?;
            if fresh.is_some() {
                decrypted = open(fresh.as_ref());
            }
            if decrypted.is_err() {
                refreshed.settle()?;
            }
        }
        let decrypted = decrypted.map_err(|e| {
            ATMError::DidcommError("Couldn't unpack incoming message".into(), e.to_string())
        })?;
        let post_quantum = decrypted.is_post_quantum();
        if decrypted.sender_kid != skid {
            return Err(ATMError::DidcommError(
                "Couldn't unpack incoming message".into(),
                "decrypted sender key id differs from the envelope `skid`".into(),
            ));
        }

        let plaintext = String::from_utf8(decrypted.plaintext).map_err(|e| {
            ATMError::DidcommError("Decrypted payload is not valid UTF-8".into(), e.to_string())
        })?;

        let kind = if decrypted.authenticated {
            EncLayerKind::Authcrypt
        } else {
            EncLayerKind::Anoncrypt
        };

        Ok((
            plaintext,
            kind,
            decrypted.sender_kid,
            decrypted.recipient_kid,
            post_quantum,
        ))
    }

    /// Open an `HPKE-10-KE` envelope with the first listed recipient whose
    /// `HPKE-10-KE` secret we hold. Every failure is one generic refusal.
    #[cfg(feature = "post-quantum")]
    async fn open_hpke_10_ke(
        &self,
        jwe_str: &str,
        recipients: &[serde_json::Value],
        reading: Reading<'_>,
    ) -> Result<affinidi_messaging_didcomm::jwe::decrypt::DecryptedJwe, ATMError> {
        let refuse = || {
            ATMError::DidcommError(
                "Couldn't unpack incoming message".into(),
                "HPKE-10-KE envelope could not be opened".into(),
            )
        };
        let mut missing = Vec::new();
        for kid in recipient_kids(recipients) {
            let Some(secret) = self.tdk_common.secrets_resolver().get_secret(kid).await else {
                missing.push(kid);
                continue;
            };
            let Ok(key) = secret.to_hpke_10_ke_key() else {
                continue;
            };
            return affinidi_messaging_didcomm::jwe::decrypt::decrypt_hpke_10_ke(
                jwe_str, kid, &key,
            )
            .map_err(|_| refuse());
        }
        Err(self
            .recipient_key_not_held(&missing, reading, refuse())
            .await)
    }

    /// The ML-KEM private key (768 or 1024) held for `pq_kid`, for a hybrid
    /// post-quantum envelope addressed to us. Decryption checks its set
    /// against the envelope's alg.
    #[cfg(feature = "post-quantum")]
    async fn ml_kem_secret(
        &self,
        pq_kid: &str,
        reading: Reading<'_>,
    ) -> Result<affinidi_crypto::ml_kem::MlKemPrivateKey, ATMError> {
        use affinidi_crypto::ml_kem::{MlKemPrivateKey, ParameterSet};
        let refuse = |why: &str| {
            ATMError::DidcommError(
                "Couldn't unpack incoming message".into(),
                format!("post-quantum envelope: {why}"),
            )
        };
        let Some(secret) = self.tdk_common.secrets_resolver().get_secret(pq_kid).await else {
            let no_key = refuse("no local ML-KEM secret for the recipient's PQ key");
            return Err(self
                .recipient_key_not_held(&[pq_kid], reading, no_key)
                .await);
        };
        let set = ParameterSet::from_key_type(secret.get_key_type())
            .ok_or_else(|| refuse("the recipient's PQ key is not an ML-KEM key"))?;
        MlKemPrivateKey::from_bytes(set, secret.get_private_bytes())
            .map_err(|_| refuse("the local ML-KEM secret is unusable"))
    }

    /// The error for a message whose recipient keys `missing` are not held here,
    /// and which none of the keys held opens.
    ///
    /// It is `no_key`, which no redelivery can change, unless one of `missing`
    /// is a key of ours still to be loaded: a rotation published it and it has
    /// not reached this process. Whoever sent the message chose the ids, so
    /// only our own DID document says so. It is fetched for that at most once a
    /// minute, whatever arrives, and a key counts as nobody's only when it is
    /// missing from the document for minutes ([`Self::own_document`]).
    ///
    /// `missing` leaves out a key that is held: loading it changes nothing.
    async fn recipient_key_not_held(
        &self,
        missing: &[&str],
        reading: Reading<'_>,
        no_key: ATMError,
    ) -> ATMError {
        let ours = |did: &str| {
            missing
                .iter()
                .any(|kid| Self::base_did(kid) == Self::base_did(did))
        };
        let own = match reading.receiver {
            Some(did) if ours(did) => Some(did.to_string()),
            _ if missing.is_empty() => None,
            _ => {
                // Not waited for: adding a profile holds the lock while it
                // connects, which may need this task.
                let Ok(profiles) = self.profiles.try_read() else {
                    return own_key_not_loaded();
                };
                profiles
                    .0
                    .values()
                    .map(|profile| &profile.inner.did)
                    .find(|did| ours(did))
                    .cloned()
            }
        };
        let Some(did) = own else {
            return no_key;
        };
        let wanted: Vec<&str> = missing
            .iter()
            .copied()
            .filter(|kid| Self::base_did(kid) == Self::base_did(&did))
            .filter(|kid| !self.kept.is_withdrawn(&did, kid))
            .collect();
        if wanted.is_empty() {
            return no_key;
        }
        use affinidi_did_common::{document::DocumentExt, scid::same_reference};
        let own = match self.own_document(&did, reading.frame).await {
            Ok(Some(own)) => own,
            // Nothing says whose key it is. A drain leaves the message for
            // when the key is there, and the live stream then leaves it alone
            // too. It has never kept one itself.
            Ok(None) if reading.receiver.is_some() || self.kept.is_kept(&did, reading.frame) => {
                self.kept.await_keys(&did, wanted);
                return own_key_not_loaded();
            }
            Ok(None) => return no_key,
            Err(e) => return e,
        };
        let listed = own.doc.find_key_agreement(None);
        let not_loaded: Vec<&str> = wanted
            .into_iter()
            .filter(|kid| listed.iter().any(|listed| same_reference(listed, kid)))
            .collect();
        if self.nothing_to_load(&did, reading.frame, &own, not_loaded.is_empty()) {
            return no_key;
        }
        self.kept.await_keys(&did, not_loaded);
        own_key_not_loaded()
    }

    /// Whether it is proven that no key still to be loaded opens the message
    /// `frame`, given whether `own` lists `none`.
    pub(crate) fn nothing_to_load(
        &self,
        did: &str,
        frame: &str,
        own: &OwnDocument,
        none: bool,
    ) -> bool {
        if !none {
            self.own_refreshes.listed(frame);
            return false;
        }
        match own.evidence {
            Evidence::Fixed => true,
            Evidence::Fetched => self
                .own_refreshes
                .absent(did, frame, self.age_of_a_fetch(did)),
            Evidence::Old => false,
        }
    }

    /// Our own DID's document, as evidence of which keys are ours, for the
    /// message `frame` that none of the held keys opens.
    ///
    /// `None` when the document proves nothing: one served without a history
    /// or a key that signs it (`did:web`) is whatever its host answers. An
    /// error, which keeps the message, when it cannot be fetched: whatever the
    /// reason (a log cut short, a replica behind the version held here), that
    /// says nothing about our keys.
    pub(crate) async fn own_document(
        &self,
        did: &str,
        frame: &str,
    ) -> Result<Option<OwnDocument>, ATMError> {
        use crate::messages::sender_refresh::Decision;
        use affinidi_did_resolver_cache_sdk::DIDMethod;

        let resolver = self.tdk_common.did_resolver();
        let failed = |e| {
            debug!(did, "couldn't fetch our own DID document: {e}");
            own_key_not_loaded()
        };
        let response = resolver.resolve(did).await.map_err(failed)?;
        let as_evidence = |doc, evidence| Ok(Some(OwnDocument { doc, evidence }));
        if !response.method.is_mutable() {
            return as_evidence(response.doc, Evidence::Fixed);
        }
        // The resolver has no name of its own for did:webs.
        if !matches!(response.method, DIDMethod::WEBVH | DIDMethod::SCID)
            && !did.starts_with("did:webs:")
        {
            return Ok(None);
        }
        let now = std::time::Instant::now();
        let doc = match self.own_refreshes.decide(did, frame, now, now) {
            Decision::Settled => return as_evidence(response.doc, Evidence::Fetched),
            Decision::Wait => return as_evidence(response.doc, Evidence::Old),
            // Not from the cache: it was fetched for this message just now.
            Decision::Fetch if !response.cache_hit => response.doc,
            Decision::Fetch => resolver.refresh(did).await.map_err(failed)?.doc,
        };
        let evidence = if self
            .own_refreshes
            .finished(did, frame, self.age_of_a_fetch(did))
        {
            Evidence::Fetched
        } else {
            Evidence::Old
        };
        as_evidence(doc, evidence)
    }

    /// Whether a key that `did`'s kept messages are sealed to has been loaded
    /// since: announce it.
    pub(crate) async fn look_for_awaited_keys(&self, did: &str) {
        let awaited = self.kept.awaited_keys(did);
        if awaited.is_empty() {
            return;
        }
        let found = self
            .tdk_common
            .secrets_resolver()
            .find_secrets(&awaited)
            .await;
        if !found.is_empty() {
            self.kept.keys_loaded(did);
        }
    }

    /// How old a document of `did` just fetched may be.
    fn age_of_a_fetch(&self, did: &str) -> std::time::Duration {
        if self.tdk_common.did_resolver().answered_by_cache_server(did) {
            crate::messages::sender_refresh::SERVER_CACHE_AGE
        } else {
            std::time::Duration::ZERO
        }
    }

    /// Resolve the key-agreement public key an authcrypt `skid` names.
    ///
    /// `skid` must be a DID URL naming a key listed in the sender DID
    /// document's `keyAgreement`; there is no fallback to another key, so the
    /// key returned is always the one `skid` identifies.
    ///
    /// `Ok(None)` means "no sender key": a malformed `skid`, an exhausted
    /// resolution budget, a DID that can never resolve (see
    /// [`resolution_may_recover`]), or a document that lists no usable key
    /// for it. These are properties of the frame, so the authcrypt decrypt
    /// then fails as undecryptable. A resolver outage is different: the same
    /// frame may unpack once the resolver recovers, so it is returned as a
    /// [`ATMError::DIDError`], which every inbound path treats as transient
    /// ([`ATMError::is_transient_unpack_failure`]).
    ///
    /// The flag says whether the document came from a cache, so that a fresh
    /// fetch may answer differently ([`Self::refresh_sender_document`]).
    async fn resolve_sender_key_agreement(
        &self,
        skid: &str,
        budget: &mut usize,
    ) -> Result<
        (
            Option<affinidi_crypto::jose::key_agreement::PublicKeyAgreement>,
            bool,
        ),
        ATMError,
    > {
        let Some((sender_did, fragment)) = skid.split_once('#') else {
            return Ok((None, false));
        };
        if sender_did.is_empty() || fragment.is_empty() {
            return Ok((None, false));
        }

        // Charge the per-message resolution budget before the (networked for
        // `did:web`) sender-DID resolution. On exhaustion, behave as "no sender
        // key": the authcrypt decrypt below then fails cleanly, without issuing
        // the outbound fetch.
        if *budget == 0 {
            return Ok((None, false));
        }
        *budget -= 1;

        let sender_doc = self.tdk_common.did_resolver().resolve(sender_did).await;
        let sender_doc = match sender_doc {
            Ok(doc) => doc,
            // The resolver could not reach what it needed: the same frame
            // may unpack once it recovers.
            Err(e) if resolution_may_recover(&e) => {
                return Err(ATMError::DIDError(format!(
                    "couldn't resolve the authcrypt sender DID {sender_did:?}: {e}"
                )));
            }
            // A fact about the DID (unsupported method, malformed, refused by
            // host policy, an invalid document): no sender key, now or later.
            Err(_) => return Ok((None, false)),
        };
        let cached = self.may_be_stale(sender_did, &sender_doc);

        use affinidi_did_common::{
            document::DocumentExt, scid::same_reference,
            verification_method::VerificationRelationship,
        };

        let relative = format!("#{fragment}");
        let vm = sender_doc.doc.key_agreement.iter().find_map(|ka| match ka {
            VerificationRelationship::VerificationMethod(vm)
                if same_reference(vm.id.as_str(), skid) || vm.id.as_str() == relative =>
            {
                Some(vm.as_ref())
            }
            VerificationRelationship::Reference(id)
                if same_reference(id.as_str(), skid) || id.as_str() == relative =>
            {
                sender_doc
                    .doc
                    .get_verification_method(skid)
                    .or_else(|| sender_doc.doc.get_verification_method(&relative))
            }
            _ => None,
        });
        let Some(vm) = vm else {
            return Ok((None, cached));
        };

        // Single source of truth for verification-material parsing lives
        // in `affinidi-did-common` (`decode_public_key`); map its
        // `(multicodec, bytes)` onto a key-agreement key here.
        use affinidi_crypto::jose::key_agreement::{Curve, PublicKeyAgreement};
        let Ok((codec, key_bytes)) = vm.decode_public_key() else {
            return Ok((None, cached));
        };
        let curve = match codec {
            affinidi_encoding::X25519_PUB => Curve::X25519,
            affinidi_encoding::P256_PUB => Curve::P256,
            affinidi_encoding::SECP256K1_PUB => Curve::K256,
            _ => return Ok((None, cached)),
        };
        Ok((
            PublicKeyAgreement::from_raw_bytes(curve, &key_bytes).ok(),
            cached,
        ))
    }

    /// Whether `response` may be an old copy of the document `did` has now.
    pub(crate) fn may_be_stale(
        &self,
        did: &str,
        response: &affinidi_did_resolver_cache_sdk::ResolveResponse,
    ) -> bool {
        response.method.is_mutable()
            && (response.cache_hit || self.tdk_common.did_resolver().answered_by_cache_server(did))
    }

    /// Fetch the document of `did`, the sender a message (`frame`, its id)
    /// names, again, because the message did not check out against the cached
    /// copy. `Some` when it was fetched, and the message is worth one more
    /// try; `None` when the failure stands.
    ///
    /// `did` is only what the message says, so the fetches are limited
    /// ([`crate::messages::sender_refresh`]). When none is allowed now the
    /// message can be neither read nor given up, which is
    /// [`ATMError::KeyNotAvailable`]; when the resolver cannot reach what it
    /// needs, [`ATMError::DIDError`]. Both leave it queued.
    async fn refresh_sender_document(
        &self,
        did: &str,
        frame: &str,
        budget: &mut usize,
    ) -> Result<Option<RefreshedSender>, ATMError> {
        use crate::messages::sender_refresh::Decision;

        // The fetch and the read of its result.
        if *budget < 2 {
            return Ok(None);
        }
        let now = std::time::Instant::now();
        match self.sender_refreshes.decide(did, frame, now, now) {
            Decision::Settled => return Ok(None),
            Decision::Wait => return Err(sender_key_not_known()),
            Decision::Fetch => {}
        }
        *budget -= 1;
        self.fetch_sender_document(did, frame).await
    }

    /// Record that `did`'s document was just fetched, for the message `frame`;
    /// whether that settles it.
    pub(crate) fn note_sender_fetched(&self, did: &str, frame: &str) -> bool {
        self.sender_refreshes
            .finished(did, frame, self.age_of_a_fetch(did))
    }

    /// The fetch [`Decision::Fetch`](crate::messages::sender_refresh::Decision)
    /// allowed: whether the document is there to check the message against.
    pub(crate) async fn fetch_sender_document(
        &self,
        did: &str,
        frame: &str,
    ) -> Result<Option<RefreshedSender>, ATMError> {
        match self.tdk_common.did_resolver().refresh(did).await {
            Ok(_) => Ok(Some(RefreshedSender {
                settles: self.note_sender_fetched(did, frame),
            })),
            Err(e) if resolution_may_recover(&e) => Err(ATMError::DIDError(format!(
                "couldn't fetch the sender's DID document again: {e}"
            ))),
            // The document held resolved once, so this says nothing about the
            // key: a log cut short, or a replica behind the version held.
            Err(e) => {
                debug!(did, "couldn't fetch the sender's DID document again: {e}");
                Err(sender_key_not_known())
            }
        }
    }

    /// Verify signatures on a JWS layer, resolving each signer's key (Ed25519 /
    /// P-256 / secp256k1) from its DID document. Returns the decoded payload
    /// (which may be a further envelope), the **verified** signer `kid`s, and any
    /// **unverified** ones.
    ///
    /// Strict by default: any signature that lacks a `kid`, whose key cannot be
    /// resolved (unknown DID or a curve this build doesn't support), or whose
    /// signature is invalid, fails the whole unpack. When
    /// [`ATMConfig::allow_invalid_signatures`] is set, such a signature is
    /// instead recorded in the returned *unverified* list and unpacking
    /// continues — the authoritative (`from`-matching) signature is still
    /// required to verify by the addressing-consistency check, so only
    /// supplementary co-signatures are relaxed.
    ///
    /// # Security
    ///
    /// The `kid` that selects which DID is resolved is read *before* the
    /// signature is verified, so on an untrusted JWS it names a DID the sender
    /// chose — and resolving a `did:web` is an outbound HTTPS fetch. Two
    /// distinct exposures follow, and they are not equally containable:
    ///
    /// - A `kid` in the **protected** header is inside the signing input. It is
    ///   the *original sender's* choice and cannot be altered in transit. That a
    ///   claimed sender causes its own DID to be resolved is inherent to DID
    ///   messaging (authcrypt resolves the `skid` the same way), so this is
    ///   accepted, bounded only by the per-message [`resolution_budget`].
    /// - A `kid` in the per-signature **unprotected** header (`parse_jws`'s
    ///   interop fallback for credo-ts / didcomm-python) is *outside* the
    ///   signing input, so **any intermediary** — a mediator, a relay — can
    ///   rewrite it without invalidating the signature and redirect the fetch to
    ///   a host of its choosing. That is a genuine SSRF primitive available to
    ///   parties who cannot forge a signature at all.
    ///
    /// So an unprotected `kid` is only resolved when its DID matches the signed
    /// payload's `from`. `from` is inside the signing input, so binding the two
    /// removes the in-transit rewrite vector: an intermediary editing the
    /// unprotected `kid` now just makes the signature unattributable, causing a
    /// rejection *without* any outbound request. A payload with no readable
    /// `from` (e.g. a nested envelope) provides nothing to bind against, so the
    /// unprotected `kid` is refused there too.
    ///
    /// This does not make `unpack` an SSRF sandbox — a sender naming its own
    /// `did:web` still causes one fetch — so resolver-side host allow-listing
    /// remains worthwhile as defence in depth.
    async fn verify_all_signatures(
        &self,
        jws_str: &str,
        frame: &str,
        policy: &UnpackPolicy,
        budget: &mut usize,
    ) -> Result<(String, Vec<String>, Vec<String>), ATMError> {
        use affinidi_messaging_didcomm::jws::verify::{JwsLimits, parse_jws_any_with_limits};

        // Parsed at any signature length so an ML-DSA signature survives
        // to verification. Every other `alg` must still carry a 64-byte
        // signature, refused here exactly as `parse_jws` would.
        let parsed = parse_jws_any_with_limits(jws_str, &JwsLimits::default())
            .map_err(|e| ATMError::DidcommError("Invalid JWS".into(), e.to_string()))?;
        if parsed
            .signatures
            .iter()
            .any(|sig| sig.signature.len() != 64 && !is_ml_dsa(&sig.alg))
        {
            return Err(ATMError::DidcommError(
                "Invalid JWS".into(),
                affinidi_messaging_didcomm::DIDCommError::InvalidMessage(
                    "signature must be 64 bytes".into(),
                )
                .to_string(),
            ));
        }

        // Enforce the policy's signature cap *before* resolving any signer key,
        // so a message stuffed with more signatures than the policy allows is
        // rejected without amplifying (possibly networked) DID resolution.
        if parsed.signatures.len() > policy.max_signatures {
            return Err(ATMError::UnexpectedEnvelope(format!(
                "JWS carries {} signatures, exceeding the policy maximum of {}",
                parsed.signatures.len(),
                policy.max_signatures
            )));
        }

        // The signed payload's `from`, if it is a readable DIDComm plaintext.
        // Used only to bind an *unprotected* signer `kid` (see `# Security`);
        // parsed here, once, before any resolution happens.
        let payload_from: Option<String> =
            serde_json::from_slice::<serde_json::Value>(&parsed.payload)
                .ok()
                .and_then(|v| v.get("from").and_then(|f| f.as_str().map(str::to_string)));

        let tolerate = self.config.allow_invalid_signatures();
        let mut verified: Vec<String> = Vec::with_capacity(parsed.signatures.len());
        let mut unverified: Vec<String> = Vec::new();

        // Resolution order is a DoS control, not a style choice.
        //
        // Under the default policy (`validate_addressing_consistency`) a signed
        // message is only accepted if some *verified* signer matches the inner
        // `from`. So if that authoritative signature fails, the message is
        // rejected no matter what the other signatures do — and every resolution
        // spent on them was attacker-directed outbound work for nothing.
        // Visiting `from`-matching signatures first means the common abuse case
        // (a stuffed multi-signature message that will be rejected anyway) costs
        // **one** resolution instead of `max_signatures`.
        //
        // This reorders *resolution*, not semantics: every signature within the
        // cap is still visited, and `verified` / `unverified` end up holding the
        // same sets. Only the order of the recorded kids changes.
        let authoritative_first: Vec<&_> = {
            let mut sigs: Vec<&_> = parsed.signatures.iter().collect();
            if let Some(from) = payload_from.as_deref() {
                let from_did = Self::base_did(from);
                // `false` sorts before `true`, so "matches `from`" first.
                sigs.sort_by_key(|s| {
                    s.kid
                        .as_deref()
                        .is_none_or(|k| Self::base_did(k) != from_did)
                });
            }
            sigs
        };

        for sig in authoritative_first {
            // Missing signer kid: nothing to resolve or attribute.
            let Some(kid) = sig.kid.clone() else {
                if tolerate {
                    warn!(
                        "tolerating a signature with no signer kid (allow_invalid_signatures \
                         is enabled); it is recorded in UnpackMetadata::unverified_signers \
                         and MUST NOT be treated as a valid co-signature"
                    );
                    unverified.push("<no kid>".to_string());
                    continue;
                }
                return Err(ATMError::DidcommError(
                    "Invalid JWS".into(),
                    "a signature is missing its signer kid".into(),
                ));
            };
            // An unprotected `kid` is rewritable in transit by any intermediary,
            // so it may only steer a (networked) resolution when it names the
            // same DID as the signed payload's `from`. Checked *before* the
            // budget is charged and before any fetch — a rewritten kid must cost
            // zero outbound requests, or the guard would still be an SSRF
            // trigger. See the `# Security` note above.
            if !sig.kid_from_protected {
                let bound = payload_from
                    .as_deref()
                    .is_some_and(|from| Self::base_did(&kid) == Self::base_did(from));
                if !bound {
                    if tolerate {
                        warn!(
                            kid = ?kid,
                            "tolerating a signature whose kid is only in the unprotected \
                             header and does not match the message `from` \
                             (allow_invalid_signatures is enabled); it was NOT resolved or \
                             verified, is recorded in UnpackMetadata::unverified_signers, \
                             and MUST NOT be treated as a valid co-signature"
                        );
                        unverified.push(kid);
                        continue;
                    }
                    return Err(ATMError::UnexpectedEnvelope(format!(
                        "signature carries its signer kid only in the unprotected \
                         header, and '{kid}' does not match the message `from` \
                         ({}); refusing to resolve it",
                        payload_from.as_deref().unwrap_or("<absent>")
                    )));
                }
            }
            // Charge the per-message resolution budget before resolving the
            // signer DID (a networked fetch for `did:web`).
            charge_resolution(budget)?;
            let (mut outcome, cached) = self.verify_signature(sig, &kid).await;
            // The signer may have rotated since its document was cached: one
            // more try, against its latest document.
            if cached && outcome.as_ref().is_err_and(SignatureFailure::is_final) {
                let refreshed = self
                    .refresh_sender_document(did_of(&kid), frame, budget)
                    .await;
                let settled = match refreshed {
                    Ok(None) => Ok(()),
                    Ok(Some(refreshed)) => {
                        charge_resolution(budget)?;
                        outcome = self.verify_signature(sig, &kid).await.0;
                        match &outcome {
                            Err(failure) if failure.is_final() => refreshed.settle(),
                            _ => Ok(()),
                        }
                    }
                    Err(e) => Err(e),
                };
                // Of a co-signature that may be tolerated, not knowing yet is
                // one more reason it is unverified. The sender's own is not
                // given up while it may still verify.
                let from_sender = payload_from
                    .as_deref()
                    .is_some_and(|from| Self::base_did(&kid) == Self::base_did(from));
                if let Err(e) = settled
                    && (!tolerate || from_sender)
                {
                    return Err(e);
                }
            }
            match outcome {
                Ok(()) => verified.push(kid),
                Err(why) if tolerate => {
                    warn!(
                        kid = ?kid,
                        reason = ?why,
                        "tolerating a signature that could not be verified \
                         (allow_invalid_signatures is enabled); it is recorded in \
                         UnpackMetadata::unverified_signers and MUST NOT be treated as a valid \
                         co-signature"
                    );
                    unverified.push(kid);
                }
                // The DID may resolve later, so keep this retryable on every
                // inbound path: a `DIDError` is transient
                // ([`ATMError::is_transient_unpack_failure`]), where a
                // `DidcommError` is deleted at once on the live stream.
                Err(SignatureFailure::Key(KeyResolutionError::Unresolvable)) => {
                    return Err(ATMError::DIDError(format!(
                        "couldn't verify JWS: could not resolve the signer DID for '{kid}'"
                    )));
                }
                // Resolved, but no key this build can verify with. This fails
                // identically forever, so classify it as deterministic or the
                // pickup drain will re-queue it every cycle.
                Err(SignatureFailure::Key(KeyResolutionError::Unusable)) => {
                    return Err(ATMError::VerificationFailed(format!(
                        "signer '{kid}': no verification key usable by this build (no such key \
                         under the document's authentication, undecodable key material, or an \
                         unsupported curve such as P-384/P-521)"
                    )));
                }
                // A verification failure (bad signature or alg/key mismatch) is
                // *deterministic* — the pickup drain purges it (distinct
                // `VerificationFailed` variant) rather than re-queuing.
                Err(SignatureFailure::Invalid(e)) => {
                    return Err(ATMError::VerificationFailed(format!("signer '{kid}': {e}")));
                }
            }
        }

        let payload = String::from_utf8(parsed.payload).map_err(|e| {
            ATMError::DidcommError("JWS payload is not valid UTF-8".into(), e.to_string())
        })?;

        Ok((payload, verified, unverified))
    }

    /// Verify `sig` with the key its signer `kid` names. The flag says whether
    /// the signer's document came from a cache, so that a fresh fetch may
    /// answer differently ([`Self::refresh_sender_document`]).
    async fn verify_signature(
        &self,
        sig: &affinidi_messaging_didcomm::jws::verify::AnyParsedSignature,
        kid: &str,
    ) -> (Result<(), SignatureFailure>, bool) {
        use affinidi_messaging_didcomm::jws::verify::verify_parsed_signature;

        let (key, cached) = self.resolve_verify_key(kid).await;
        let key = match key {
            Ok(key) => key,
            Err(why) => return (Err(SignatureFailure::Key(why)), cached),
        };
        let outcome = match &key {
            SignerKeyMaterial::Classical(key) => sig
                .to_classical()
                .and_then(|sig| verify_parsed_signature(&sig, key)),
            #[cfg(feature = "post-quantum")]
            // The set is the resolved key's; a header `alg` naming another
            // set is refused by `verify_ml_dsa_signature`.
            SignerKeyMaterial::MlDsa(set, public) => {
                affinidi_messaging_didcomm::jws::verify::verify_ml_dsa_signature(sig, *set, public)
            }
        };
        (
            outcome.map_err(|e| SignatureFailure::Invalid(e.to_string())),
            cached,
        )
    }

    /// Resolve a signer's public verification key for a `kid` by resolving its
    /// DID document, returning it tagged by curve family so the correct
    /// signature algorithm is used. Only a key the document lists under
    /// `authentication` is accepted (DIDComm v2.1 §"Verification Keys"): a key it
    /// lists for another purpose, or for none, does not speak for the DID here.
    /// Supports Ed25519 (`EdDSA`), P-256 (`ES256`), and secp256k1 (`ES256K`).
    ///
    /// Failure is reported as [`KeyResolutionError`] rather than a bare `None`
    /// so callers can tell a **transient** failure (the DID did not resolve —
    /// the network or the registry may recover) from a **deterministic** one
    /// (the key exists but this build cannot handle its curve, e.g. P-384). The
    /// two need opposite retry behaviour: re-queuing a deterministic failure
    /// poison-loops the pickup drain forever.
    ///
    /// The flag says whether the document came from a cache.
    async fn resolve_verify_key(
        &self,
        kid: &str,
    ) -> (Result<SignerKeyMaterial, KeyResolutionError>, bool) {
        let did = kid.split('#').next().unwrap_or(kid);
        // The DID itself did not resolve — network / registry / cache. Retrying
        // later may succeed, so this is the *transient* arm.
        match self.tdk_common.did_resolver().resolve(did).await {
            Ok(response) => (
                Self::verify_key_in(&response.doc, kid),
                self.may_be_stale(did, &response),
            ),
            Err(e) if resolution_may_recover(&e) => (Err(KeyResolutionError::Unresolvable), false),
            Err(_) => (Err(KeyResolutionError::Unusable), false),
        }
    }

    /// The verification key `doc` lists under `authentication` for `kid`.
    fn verify_key_in(
        doc: &affinidi_did_common::Document,
        kid: &str,
    ) -> Result<SignerKeyMaterial, KeyResolutionError> {
        use affinidi_did_common::{
            document::DocumentExt, verification_method::VerificationRelationship,
        };
        use affinidi_messaging_didcomm::jws::verify::VerifyKey;

        // Fragment-qualified kid → that exact key; bare DID → first
        // authentication key.
        let lookup_owned: String;
        let lookup_kid: &str = if kid.contains('#') {
            kid
        } else {
            let auth = doc.find_authentication(None);
            lookup_owned = auth
                .first()
                .ok_or(KeyResolutionError::Unusable)?
                .to_string();
            &lookup_owned
        };

        // From here on the document resolved fine; anything that fails is a
        // property of *this* document and this build, so it fails identically on
        // every retry — the deterministic arm.
        let vm = doc
            .authentication
            .iter()
            .find_map(|a| match a {
                VerificationRelationship::VerificationMethod(vm)
                    if affinidi_did_common::scid::same_reference(vm.id.as_str(), lookup_kid) =>
                {
                    Some(vm.as_ref())
                }
                VerificationRelationship::Reference(id)
                    if affinidi_did_common::scid::same_reference(id.as_str(), lookup_kid) =>
                {
                    doc.get_verification_method(lookup_kid)
                }
                _ => None,
            })
            .ok_or(KeyResolutionError::Unusable)?;

        let (codec, bytes) = vm
            .decode_public_key()
            .map_err(|_| KeyResolutionError::Unusable)?;
        match codec {
            affinidi_encoding::ED25519_PUB => Ok(SignerKeyMaterial::Classical(VerifyKey::Ed25519(
                bytes.try_into().map_err(|_| KeyResolutionError::Unusable)?,
            ))),
            affinidi_encoding::P256_PUB => Ok(SignerKeyMaterial::Classical(VerifyKey::P256(bytes))),
            affinidi_encoding::SECP256K1_PUB => {
                Ok(SignerKeyMaterial::Classical(VerifyKey::Secp256k1(bytes)))
            }
            // Opt-in post-quantum signer (`alg: ML-DSA-44` / `65` / `87`): the
            // multicodec fixes the parameter set.
            #[cfg(feature = "post-quantum")]
            affinidi_encoding::ML_DSA_44_PUB
            | affinidi_encoding::ML_DSA_65_PUB
            | affinidi_encoding::ML_DSA_87_PUB => {
                let set =
                    affinidi_messaging_didcomm::jws::verify::MlDsaParameterSet::from_public_codec(
                        codec,
                    )
                    .ok_or(KeyResolutionError::Unusable)?;
                Ok(SignerKeyMaterial::MlDsa(set, bytes))
            }
            // A key this build cannot verify with (e.g. P-384/P-521). Real, but
            // permanently unusable here — never worth a retry.
            _ => Err(KeyResolutionError::Unusable),
        }
    }

    /// The base DID of a DID URL (everything before the `#fragment`).
    /// The DID a reference names: no fragment, and no did:scid `src`
    /// locator, so a sender presenting `did:scid:vh:1:<scid>?src=…` binds to
    /// keys under `did:scid:vh:1:<scid>`.
    fn base_did(did_url: &str) -> std::borrow::Cow<'_, str> {
        affinidi_did_common::scid::strip_scid_src(
            did_url.split_once('#').map(|(d, _)| d).unwrap_or(did_url),
        )
    }

    /// Classify the unwrapped layer stack, enforce the policy's accepted
    /// wrapping types, and (when enabled) enforce message-layer addressing
    /// consistency:
    /// - a signed layer requires a verified signer whose DID equals the inner
    ///   `from` DID (that signer becomes `metadata.sign_from`);
    /// - an authcrypt layer requires its `skid` DID to equal the inner `from`
    ///   DID.
    ///
    /// Consequently an **authenticated** message (signed or authcrypt) that
    /// carries **no** `from` is rejected as an [`ATMError::AddressingMismatch`]:
    /// it has an authenticated identity but no `from` to bind it to, so
    /// `msg.from` could not be trusted. This is intentional and symmetric across
    /// the two branches. A pure `anoncrypt` message is *anonymous* and may
    /// legitimately omit `from` (accepted); only a `from` it cannot back is
    /// rejected.
    ///
    /// Together these bind `from` == signer == authcrypt sender across up to
    /// three layers.
    fn enforce_policy(
        msg: &Message,
        metadata: &mut UnpackMetadata,
        layers: &[EnvLayer],
        policy: &UnpackPolicy,
    ) -> Result<(), ATMError> {
        // Rebuild the ordered layer stack (outermost-first), preserving each
        // signature's position relative to the encryption layers — the wrapping
        // taxonomy depends on it (`sign(authcrypt(pt))` is not the same as
        // `authcrypt(sign(pt))`). Also capture the authcrypt sender `skid` for
        // the addressing-consistency check below.
        let mut crypto_layers: Vec<CryptoLayer> = Vec::with_capacity(layers.len());
        let mut authcrypt_skid: Option<String> = None;
        for layer in layers {
            match layer {
                EnvLayer::Encrypted { kind, skid } => {
                    crypto_layers.push(CryptoLayer::Encrypted(*kind));
                    if *kind == EncLayerKind::Authcrypt && authcrypt_skid.is_none() {
                        authcrypt_skid = skid.clone();
                    }
                }
                EnvLayer::Signed => crypto_layers.push(CryptoLayer::Sign),
            }
        }

        let wrapping = MessageWrappingType::classify(&crypto_layers).ok_or_else(|| {
            ATMError::UnexpectedEnvelope(
                "message envelope layering is outside the DIDComm-defined wrapping taxonomy".into(),
            )
        })?;
        metadata.wrapping = wrapping;

        if !policy.accepts(wrapping) {
            return Err(ATMError::UnexpectedEnvelope(format!(
                "envelope wrapping {wrapping:?} is not in the accepted set {:?}",
                policy.expected
            )));
        }

        // (The signature-count cap is enforced earlier, in
        // `verify_all_signatures`, before any signer key is resolved.)

        let from = msg.from.as_deref().map(Self::base_did);

        // Attribute a signer to `sign_from` (best-effort): prefer the signature
        // whose DID matches `from`, else the first signer.
        if wrapping.is_signed() {
            let matching = from.as_ref().and_then(|f| {
                metadata
                    .signers
                    .iter()
                    .find(|kid| Self::base_did(kid) == *f)
                    .cloned()
            });
            metadata.sign_from = matching
                .clone()
                .or_else(|| metadata.signers.first().cloned());

            if policy.validate_addressing_consistency && matching.is_none() {
                return Err(ATMError::AddressingMismatch(format!(
                    "no signature matches the message `from` ({}); signers: {:?}",
                    from.as_deref().unwrap_or("<none>"),
                    metadata.signers
                )));
            }
        }

        if policy.validate_addressing_consistency {
            // Authcrypt layer → its skid DID must match `from`.
            if let Some(skid) = &authcrypt_skid {
                let from_did = from.as_deref().ok_or_else(|| {
                    ATMError::AddressingMismatch(
                        "authcrypt message has no `from` to bind the sender to".into(),
                    )
                })?;
                if Self::base_did(skid) != from_did {
                    return Err(ATMError::AddressingMismatch(format!(
                        "authcrypt sender key ({skid}) does not match the message `from` ({from_did})"
                    )));
                }
            }

            // Anoncrypt-only (anonymous, unsigned) → there is no authenticated
            // sender, so a `from` claim cannot be backed. The spec makes such a
            // message anonymous; require `from` to be absent.
            if wrapping == MessageWrappingType::AnoncryptPlaintext
                && let Some(from_did) = from.as_deref()
            {
                return Err(ATMError::AddressingMismatch(format!(
                    "anoncrypt message declares a `from` ({from_did}) but anonymous \
                     encryption provides no authenticated sender to back it"
                )));
            }
        }

        Ok(())
    }

    pub async fn unpack_forward(
        &self,
        message: &Message,
    ) -> Result<(Message, UnpackMetadata), ATMError> {
        let _span = span!(Level::DEBUG, "unpack_forward",);

        async move {
            debug!("Attempting to unpack a forwarded message");
            let inner = Self::extract_forward_payload(message, self.config.clock().unix_secs())?;
            self.unpack(&inner).await
        }
        .instrument(_span)
        .await
    }

    /// Extracts the inner message string from a forward message's attachment.
    /// Checks expiry (against the caller-supplied `now`, sourced from the SDK's
    /// injected clock) and supports JSON and Base64 attachment formats.
    pub(crate) fn extract_forward_payload(message: &Message, now: u64) -> Result<String, ATMError> {
        debug!("Extracting payload from forwarded message");

        // Check expiry time if it exists
        if let Some(expires_time) = message.expires_time
            && expires_time <= now
        {
            return Err(ATMError::MsgReceiveError(String::from(
                "Forwarded Message has expired and cannot be processed",
            )));
        }

        if let Some(attachments) = &message.attachments
            && !attachments.is_empty()
        {
            if attachments.len() > 1 {
                warn!(
                    "There is more than one attachment, only unpacking the first forwarded \
                     attachment. Total attachments ({})",
                    attachments.len()
                );
            }
            if let Some(attachment) = attachments.first() {
                // New AttachmentData is a struct with optional fields
                if let Some(json_value) = &attachment.data.json {
                    serde_json::to_string(json_value).map_err(|e| {
                        ATMError::MsgReceiveError(format!(
                            "Attachment data is in JSON format, but cannot be converted \
                             to string: {e}"
                        ))
                    })
                } else if let Some(base64_value) = &attachment.data.base64 {
                    let bytes = FORWARD_BASE64.decode(base64_value).map_err(|e| {
                        ATMError::MsgReceiveError(format!(
                            "Attachment data is in Base64 format, but cannot be decoded: {e}"
                        ))
                    })?;
                    String::from_utf8(bytes).map_err(|e| {
                        ATMError::MsgReceiveError(format!(
                            "Attachment data is in Base64 format and can be decoded, but \
                             the decoded data cannot be converted to a UTF-8 string: {e}"
                        ))
                    })
                } else {
                    Err(ATMError::MsgReceiveError(String::from(
                        "Attachment data is not in a supported format \
                         (only JSON and Base64 are supported)",
                    )))
                }
            } else {
                Err(ATMError::MsgReceiveError(String::from(
                    "Message has attachments, but cannot access the first attachment",
                )))
            }
        } else {
            Err(ATMError::MsgReceiveError(String::from(
                "Trying to unpack a forwarded message, though there are no attachments!",
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ATMConfig;
    use affinidi_messaging_didcomm::message::Attachment;
    use affinidi_tdk_common::TDKSharedState;
    use serde_json::json;
    use std::sync::Arc;

    /// Fixed "current time" for the `extract_forward_payload` expiry tests — the
    /// `now` the SDK would source from its injected clock.
    const NOW_SECS: u64 = 1_000_000_000;

    use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose, PeerKeyType};
    use affinidi_messaging_didcomm::message::Message as DcMessage;
    use affinidi_secrets_resolver::SecretsResolver;
    use affinidi_secrets_resolver::secrets::Secret;

    /// Helper: generate a did:peer:2 with Ed25519 (V) + X25519 (E) keys,
    /// returning (did_string, x25519_secret_with_correct_kid).
    fn generate_peer_did_with_x25519() -> (String, Secret) {
        // Generate an X25519 key pair for key agreement
        let x25519_secret = Secret::generate_x25519(Some("temp"), None).unwrap();
        let x25519_multibase = x25519_secret.get_public_keymultibase().unwrap();

        // Create did:peer:2 with V (Ed25519, auto-generated) + E (X25519, pre-existing)
        let keys = vec![
            PeerCreateKey::new(PeerKeyPurpose::Verification, PeerKeyType::Ed25519),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, x25519_multibase),
        ];
        let (did, _created_keys) = DID::generate_peer(&keys, None).unwrap();
        let did_string = did.to_string();

        // The E key is the second key in the did:peer, so it gets #key-2
        let correct_kid = format!("{did_string}#key-2");
        let mut secret = x25519_secret;
        secret.id = correct_kid;

        (did_string, secret)
    }

    /// Helper: create an ATM instance with secrets pre-loaded for the given
    /// party, using the **secure default** unpack policy (authenticated
    /// encryption only). Tests
    /// that exercise other wrappings pass an explicit minimal policy via
    /// `create_atm_with_policy`.
    async fn create_atm_with_secrets(secrets: Vec<Secret>) -> ATM {
        use affinidi_tdk_common::config::TDKConfig;
        let config = ATMConfig::builder().build().unwrap();
        let tdk_cfg = TDKConfig::headless().unwrap();
        let tdk = Arc::new(TDKSharedState::new(tdk_cfg).await.unwrap());
        for secret in &secrets {
            tdk.secrets_resolver().insert(secret.clone()).await;
        }
        ATM::new(config, tdk).await.unwrap()
    }

    /// Test: authcrypt pack/unpack round-trip with did:peer:2 (Ed25519 + X25519).
    /// This verifies the basic encrypted messaging flow works end-to-end.
    #[tokio::test]
    async fn authcrypt_roundtrip_did_peer_x25519() {
        let (sender_did, sender_secret) = generate_peer_did_with_x25519();
        let (recipient_did, recipient_secret) = generate_peer_did_with_x25519();

        // Sender ATM: needs sender's private key to encrypt
        let sender_atm = create_atm_with_secrets(vec![sender_secret.clone()]).await;

        // Recipient ATM: needs recipient's private key to decrypt
        let recipient_atm = create_atm_with_secrets(vec![recipient_secret.clone()]).await;

        // Build a DIDComm message
        let msg = DcMessage::build(
            "test-encrypted-1".to_string(),
            "example/v1".to_string(),
            json!({"hello": "encrypted world"}),
        )
        .from(sender_did.clone())
        .to(recipient_did.clone())
        .finalize();

        // Pack with authcrypt (sender → recipient)
        let (packed, pack_meta) = sender_atm
            .pack_encrypted(&msg, &recipient_did, Some(&sender_did), None)
            .await
            .expect("pack_encrypted should succeed");

        assert!(
            pack_meta.from_kid.is_some(),
            "authcrypt should have from_kid"
        );

        // Unpack on recipient side
        let (unpacked, unpack_meta) = recipient_atm
            .unpack(&packed)
            .await
            .expect("unpack should succeed");

        assert_eq!(unpacked.id, "test-encrypted-1");
        assert_eq!(unpacked.typ, "example/v1");
        assert_eq!(unpacked.body, json!({"hello": "encrypted world"}));
        assert!(unpack_meta.encrypted);
        assert!(
            unpack_meta.authenticated,
            "authcrypt should be authenticated"
        );
    }

    /// Test: verifies the skid bug — when the sender has multiple keys (V + E),
    /// unpack must use the specific key from the JWE skid header, not blindly
    /// pick the first key_agreement key from the resolved DID document.
    ///
    /// This test would FAIL before the fix because resolve_sender_key_agreement()
    /// stripped the #fragment from skid and picked the first key_agreement key,
    /// which could be a different key than the one actually used to encrypt.
    #[tokio::test]
    async fn authcrypt_sender_skid_resolves_correct_key() {
        let (sender_did, sender_secret) = generate_peer_did_with_x25519();
        let (recipient_did, recipient_secret) = generate_peer_did_with_x25519();

        // Verify sender DID has multiple keys (V=key-1, E=key-2)
        let sender_did_parsed: DID = sender_did.parse().unwrap();
        let sender_doc = sender_did_parsed.resolve().unwrap();
        assert!(
            sender_doc.verification_method.len() >= 2,
            "sender should have at least 2 verification methods (V + E)"
        );

        let sender_atm = create_atm_with_secrets(vec![sender_secret.clone()]).await;
        let recipient_atm = create_atm_with_secrets(vec![recipient_secret.clone()]).await;

        let msg = DcMessage::build(
            "test-skid-1".to_string(),
            "example/v1".to_string(),
            json!({"test": "skid resolution"}),
        )
        .from(sender_did.clone())
        .to(recipient_did.clone())
        .finalize();

        let (packed, _) = sender_atm
            .pack_encrypted(&msg, &recipient_did, Some(&sender_did), None)
            .await
            .expect("pack should succeed");

        // Verify the JWE contains the correct skid with #key-2 fragment
        let jwe: serde_json::Value = serde_json::from_str(&packed).unwrap();
        let protected_b64 = jwe["protected"].as_str().unwrap();
        let protected_bytes = base64::prelude::BASE64_URL_SAFE_NO_PAD
            .decode(protected_b64)
            .unwrap();
        let header: serde_json::Value = serde_json::from_slice(&protected_bytes).unwrap();
        let skid = header["skid"].as_str().unwrap();
        assert!(
            skid.contains("#key-2"),
            "skid should reference the X25519 key (#key-2), got: {skid}"
        );

        // This is the critical test: unpack must use skid to find the correct
        // sender public key, not just pick the first key from the DID document
        let (unpacked, meta) = recipient_atm
            .unpack(&packed)
            .await
            .expect("unpack should succeed with correct skid resolution");

        assert_eq!(unpacked.id, "test-skid-1");
        assert!(meta.authenticated, "should be authenticated (authcrypt)");
        assert!(
            meta.encrypted_from_kid.is_some(),
            "should have sender kid from skid"
        );
    }

    /// Helper: generate a did:peer:2 with TWO X25519 encryption keys (E + E),
    /// returning (did_string, first_x25519_secret, second_x25519_secret).
    /// The first E key gets #key-1, the second gets #key-2.
    fn generate_peer_did_with_two_x25519() -> (String, Secret, Secret) {
        let x25519_secret_1 = Secret::generate_x25519(Some("temp1"), None).unwrap();
        let x25519_multibase_1 = x25519_secret_1.get_public_keymultibase().unwrap();

        let x25519_secret_2 = Secret::generate_x25519(Some("temp2"), None).unwrap();
        let x25519_multibase_2 = x25519_secret_2.get_public_keymultibase().unwrap();

        let keys = vec![
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, x25519_multibase_1),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, x25519_multibase_2),
        ];
        let (did, _) = DID::generate_peer(&keys, None).unwrap();
        let did_string = did.to_string();

        let mut secret_1 = x25519_secret_1;
        secret_1.id = format!("{did_string}#key-1");

        let mut secret_2 = x25519_secret_2;
        secret_2.id = format!("{did_string}#key-2");

        (did_string, secret_1, secret_2)
    }

    /// Test: when a sender DID has multiple encryption keys, the pack uses the
    /// first key (#key-1) but the skid in the JWE header references that key.
    /// If we encrypt using the SECOND key (#key-2) instead, the unpack side
    /// must resolve the correct key from skid, not blindly pick the first.
    ///
    /// This test creates a sender with two encryption keys, packs using the
    /// second key, and verifies unpack resolves the correct sender public key.
    #[tokio::test]
    async fn authcrypt_multi_key_sender_skid_must_match() {
        let (sender_did, _sender_secret_1, sender_secret_2) = generate_peer_did_with_two_x25519();
        let (recipient_did, recipient_secret) = generate_peer_did_with_x25519();

        // Verify sender has 2 key_agreement keys
        let sender_did_parsed: DID = sender_did.parse().unwrap();
        let sender_doc = sender_did_parsed.resolve().unwrap();
        use affinidi_did_common::DocumentExt;
        let ka_kids = sender_doc.find_key_agreement(None);
        assert_eq!(ka_kids.len(), 2, "sender should have 2 key agreement keys");

        let recipient_atm = create_atm_with_secrets(vec![recipient_secret.clone()]).await;

        // We can't use pack_encrypted directly because it picks the first key
        // agreement key. Instead, build the JWE manually using the second key.
        use affinidi_crypto::jose::key_agreement::{
            Curve, PrivateKeyAgreement, PublicKeyAgreement,
        };
        use affinidi_messaging_didcomm::message::pack;

        let msg = DcMessage::build(
            "test-multi-key-1".to_string(),
            "example/v1".to_string(),
            json!({"test": "multi key skid"}),
        )
        .from(sender_did.clone())
        .to(recipient_did.clone())
        .finalize();

        // Resolve recipient's public key
        let recipient_did_parsed: DID = recipient_did.parse().unwrap();
        let recipient_doc = recipient_did_parsed.resolve().unwrap();
        let recipient_ka_kids = recipient_doc.find_key_agreement(None);
        let recipient_kid = recipient_ka_kids.first().unwrap();
        let recipient_vm = recipient_doc
            .get_verification_method(recipient_kid)
            .unwrap();
        let recipient_multibase = recipient_vm
            .property_set
            .get("publicKeyMultibase")
            .unwrap()
            .as_str()
            .unwrap();
        let (codec, key_bytes) =
            affinidi_encoding::decode_multikey_with_codec(recipient_multibase).unwrap();
        assert_eq!(codec, affinidi_encoding::X25519_PUB);
        let recipient_pub = PublicKeyAgreement::from_raw_bytes(Curve::X25519, &key_bytes).unwrap();

        // Use sender's SECOND key (#key-2) to pack
        let sender_kid_2 = &format!("{sender_did}#key-2");
        let sender_private_2 =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, sender_secret_2.get_private_bytes())
                .unwrap();

        let packed = pack::pack_encrypted_authcrypt(
            &msg,
            sender_kid_2,
            &sender_private_2,
            &[(recipient_kid, &recipient_pub)],
        )
        .expect("manual authcrypt pack should succeed");

        // Verify skid references #key-2
        let jwe: serde_json::Value = serde_json::from_str(&packed).unwrap();
        let protected_b64 = jwe["protected"].as_str().unwrap();
        let protected_bytes = base64::prelude::BASE64_URL_SAFE_NO_PAD
            .decode(protected_b64)
            .unwrap();
        let header: serde_json::Value = serde_json::from_slice(&protected_bytes).unwrap();
        let skid = header["skid"].as_str().unwrap();
        assert!(
            skid.contains("#key-2"),
            "skid should reference #key-2, got: {skid}"
        );

        // NOW: unpack on recipient side. This is where the bug manifests.
        // If resolve_sender_key_agreement strips the fragment and picks first key,
        // it would use #key-1's public key (DIFFERENT from #key-2 that was used
        // to encrypt), causing a key mismatch in ECDH-1PU derivation.
        let result = recipient_atm.unpack(&packed).await;

        match &result {
            Ok((unpacked, meta)) => {
                assert_eq!(unpacked.id, "test-multi-key-1");
                assert!(meta.authenticated, "should be authenticated (authcrypt)");
            }
            Err(e) => {
                panic!(
                    "BUG CONFIRMED: unpack failed because resolve_sender_key_agreement \
                     picks the wrong key when sender has multiple encryption keys. \
                     Error: {e}"
                );
            }
        }
    }

    /// Test: anoncrypt pack/unpack round-trip (no sender key).
    #[tokio::test]
    async fn anoncrypt_roundtrip_did_peer_x25519() {
        let (recipient_did, recipient_secret) = generate_peer_did_with_x25519();

        let sender_atm = create_atm_with_secrets(vec![]).await;
        let recipient_atm = create_atm_with_policy(
            vec![recipient_secret.clone()],
            UnpackPolicy {
                expected: vec![MessageWrappingType::AnoncryptPlaintext],
                validate_addressing_consistency: true,
                max_signatures: 1,
                max_recipients: 2,
            },
        )
        .await;

        let msg = DcMessage::build(
            "test-anon-1".to_string(),
            "example/v1".to_string(),
            json!({"hello": "anonymous"}),
        )
        .to(recipient_did.clone())
        .finalize();

        // Pack with anoncrypt (no sender)
        let (packed, pack_meta) = sender_atm
            .pack_encrypted(&msg, &recipient_did, None, None)
            .await
            .expect("anoncrypt pack should succeed");

        assert!(
            pack_meta.from_kid.is_none(),
            "anoncrypt should have no from_kid"
        );

        let (unpacked, meta) = recipient_atm
            .unpack(&packed)
            .await
            .expect("anoncrypt unpack should succeed");

        assert_eq!(unpacked.id, "test-anon-1");
        assert!(meta.encrypted);
        assert!(!meta.authenticated, "anoncrypt should not be authenticated");
        assert!(meta.anonymous_sender);
    }

    /// Helper: generate a did:peer:2 with Ed25519 (V) + P-256 (E) keys.
    fn generate_peer_did_with_p256() -> (String, Secret) {
        let p256_secret = Secret::generate_p256(Some("temp"), None).unwrap();
        let p256_multibase = p256_secret.get_public_keymultibase().unwrap();

        let keys = vec![
            PeerCreateKey::new(PeerKeyPurpose::Verification, PeerKeyType::Ed25519),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, p256_multibase),
        ];
        let (did, _created_keys) = DID::generate_peer(&keys, None).unwrap();
        let did_string = did.to_string();

        let correct_kid = format!("{did_string}#key-2");
        let mut secret = p256_secret;
        secret.id = correct_kid;

        (did_string, secret)
    }

    /// Helper: generate a did:peer:2 with Ed25519 (V) + secp256k1 (E) keys.
    fn generate_peer_did_with_secp256k1() -> (String, Secret) {
        let k256_secret = Secret::generate_secp256k1(Some("temp"), None).unwrap();
        let k256_multibase = k256_secret.get_public_keymultibase().unwrap();

        let keys = vec![
            PeerCreateKey::new(PeerKeyPurpose::Verification, PeerKeyType::Ed25519),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, k256_multibase),
        ];
        let (did, _created_keys) = DID::generate_peer(&keys, None).unwrap();
        let did_string = did.to_string();

        let correct_kid = format!("{did_string}#key-2");
        let mut secret = k256_secret;
        secret.id = correct_kid;

        (did_string, secret)
    }

    /// Test: authcrypt pack/unpack round-trip with P-256 keys.
    #[tokio::test]
    async fn authcrypt_roundtrip_did_peer_p256() {
        let (sender_did, sender_secret) = generate_peer_did_with_p256();
        let (recipient_did, recipient_secret) = generate_peer_did_with_p256();

        let sender_atm = create_atm_with_secrets(vec![sender_secret.clone()]).await;
        let recipient_atm = create_atm_with_secrets(vec![recipient_secret.clone()]).await;

        let msg = DcMessage::build(
            "test-p256-authcrypt-1".to_string(),
            "example/v1".to_string(),
            json!({"hello": "P-256 encrypted"}),
        )
        .from(sender_did.clone())
        .to(recipient_did.clone())
        .finalize();

        let (packed, pack_meta) = sender_atm
            .pack_encrypted(&msg, &recipient_did, Some(&sender_did), None)
            .await
            .expect("P-256 authcrypt pack should succeed");

        assert!(
            pack_meta.from_kid.is_some(),
            "authcrypt should have from_kid"
        );

        let (unpacked, unpack_meta) = recipient_atm
            .unpack(&packed)
            .await
            .expect("P-256 authcrypt unpack should succeed");

        assert_eq!(unpacked.id, "test-p256-authcrypt-1");
        assert_eq!(unpacked.body, json!({"hello": "P-256 encrypted"}));
        assert!(unpack_meta.encrypted);
        assert!(
            unpack_meta.authenticated,
            "authcrypt should be authenticated"
        );
    }

    /// Test: anoncrypt pack/unpack round-trip with P-256 keys.
    #[tokio::test]
    async fn anoncrypt_roundtrip_did_peer_p256() {
        let (recipient_did, recipient_secret) = generate_peer_did_with_p256();

        let sender_atm = create_atm_with_secrets(vec![]).await;
        let recipient_atm = create_atm_with_policy(
            vec![recipient_secret.clone()],
            UnpackPolicy {
                expected: vec![MessageWrappingType::AnoncryptPlaintext],
                validate_addressing_consistency: true,
                max_signatures: 1,
                max_recipients: 2,
            },
        )
        .await;

        let msg = DcMessage::build(
            "test-p256-anon-1".to_string(),
            "example/v1".to_string(),
            json!({"hello": "P-256 anonymous"}),
        )
        .to(recipient_did.clone())
        .finalize();

        let (packed, _) = sender_atm
            .pack_encrypted(&msg, &recipient_did, None, None)
            .await
            .expect("P-256 anoncrypt pack should succeed");

        let (unpacked, meta) = recipient_atm
            .unpack(&packed)
            .await
            .expect("P-256 anoncrypt unpack should succeed");

        assert_eq!(unpacked.id, "test-p256-anon-1");
        assert!(meta.encrypted);
        assert!(!meta.authenticated);
    }

    /// Test: authcrypt pack/unpack round-trip with secp256k1 keys.
    #[tokio::test]
    async fn authcrypt_roundtrip_did_peer_secp256k1() {
        let (sender_did, sender_secret) = generate_peer_did_with_secp256k1();
        let (recipient_did, recipient_secret) = generate_peer_did_with_secp256k1();

        let sender_atm = create_atm_with_secrets(vec![sender_secret.clone()]).await;
        let recipient_atm = create_atm_with_secrets(vec![recipient_secret.clone()]).await;

        let msg = DcMessage::build(
            "test-k256-authcrypt-1".to_string(),
            "example/v1".to_string(),
            json!({"hello": "secp256k1 encrypted"}),
        )
        .from(sender_did.clone())
        .to(recipient_did.clone())
        .finalize();

        let (packed, pack_meta) = sender_atm
            .pack_encrypted(&msg, &recipient_did, Some(&sender_did), None)
            .await
            .expect("secp256k1 authcrypt pack should succeed");

        assert!(pack_meta.from_kid.is_some());

        let (unpacked, unpack_meta) = recipient_atm
            .unpack(&packed)
            .await
            .expect("secp256k1 authcrypt unpack should succeed");

        assert_eq!(unpacked.id, "test-k256-authcrypt-1");
        assert_eq!(unpacked.body, json!({"hello": "secp256k1 encrypted"}));
        assert!(unpack_meta.encrypted);
        assert!(unpack_meta.authenticated);
    }

    /// Test: anoncrypt pack/unpack round-trip with secp256k1 keys.
    #[tokio::test]
    async fn anoncrypt_roundtrip_did_peer_secp256k1() {
        let (recipient_did, recipient_secret) = generate_peer_did_with_secp256k1();

        let sender_atm = create_atm_with_secrets(vec![]).await;
        let recipient_atm = create_atm_with_policy(
            vec![recipient_secret.clone()],
            UnpackPolicy {
                expected: vec![MessageWrappingType::AnoncryptPlaintext],
                validate_addressing_consistency: true,
                max_signatures: 1,
                max_recipients: 2,
            },
        )
        .await;

        let msg = DcMessage::build(
            "test-k256-anon-1".to_string(),
            "example/v1".to_string(),
            json!({"hello": "secp256k1 anonymous"}),
        )
        .to(recipient_did.clone())
        .finalize();

        let (packed, _) = sender_atm
            .pack_encrypted(&msg, &recipient_did, None, None)
            .await
            .expect("secp256k1 anoncrypt pack should succeed");

        let (unpacked, meta) = recipient_atm
            .unpack(&packed)
            .await
            .expect("secp256k1 anoncrypt unpack should succeed");

        assert_eq!(unpacked.id, "test-k256-anon-1");
        assert!(meta.encrypted);
        assert!(!meta.authenticated);
    }

    /// Generate a did:peer:2 with an Ed25519 signing key (V, #key-1) and
    /// an X25519 key-agreement key (E, #key-2). Returns the DID, the
    /// Ed25519 private key, the signer kid, and the X25519 secret.
    fn generate_peer_did_signing_and_x25519() -> (String, [u8; 32], String, Secret) {
        use base64::prelude::BASE64_URL_SAFE_NO_PAD;
        let x25519_secret = Secret::generate_x25519(Some("temp"), None).unwrap();
        let x25519_multibase = x25519_secret.get_public_keymultibase().unwrap();

        let keys = vec![
            PeerCreateKey::new(PeerKeyPurpose::Verification, PeerKeyType::Ed25519),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, x25519_multibase),
        ];
        let (did, created) = DID::generate_peer(&keys, None).unwrap();
        let did_string = did.to_string();

        // V (Ed25519) is the first created key; `d` is its base64url private.
        let v_priv: [u8; 32] = BASE64_URL_SAFE_NO_PAD
            .decode(&created[0].d)
            .unwrap()
            .try_into()
            .expect("Ed25519 private key is 32 bytes");
        let signer_kid = format!("{did_string}#key-1");

        let mut secret = x25519_secret;
        secret.id = format!("{did_string}#key-2");

        (did_string, v_priv, signer_kid, secret)
    }

    /// An authcrypt frame for `recipient_secret`'s key, made with a fresh
    /// X25519 sender key and naming `sender_kid` as its `skid`.
    fn authcrypt_naming_sender(recipient_secret: &Secret, sender_kid: &str) -> String {
        use affinidi_crypto::jose::key_agreement::{
            Curve, PrivateKeyAgreement, PublicKeyAgreement,
        };
        use affinidi_messaging_didcomm::jwe::encrypt;

        let sender_x = Secret::generate_x25519(Some("sender"), None).unwrap();
        let sender_priv =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, sender_x.get_private_bytes())
                .unwrap();
        let (_, rpub) = affinidi_encoding::decode_multikey_with_codec(
            &recipient_secret.get_public_keymultibase().unwrap(),
        )
        .unwrap();
        let recipient_pub = PublicKeyAgreement::from_raw_bytes(Curve::X25519, &rpub).unwrap();
        let plaintext = json!({
            "id": "unresolvable-sender",
            "type": "example/v1",
            "body": {},
        })
        .to_string();
        encrypt::authcrypt(
            plaintext.as_bytes(),
            sender_kid,
            &sender_priv,
            &[(recipient_secret.id.as_str(), &recipient_pub)],
        )
        .unwrap()
    }

    /// A resolver whose every fetch fails, standing in for an outage of the
    /// host or cache server a DID resolves through.
    struct OutageResolver;

    impl affinidi_did_resolver_cache_sdk::AsyncResolver for OutageResolver {
        fn name(&self) -> &str {
            "OutageResolver"
        }

        fn resolve<'a>(
            &'a self,
            _did: &'a affinidi_did_common::DID,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = affinidi_did_resolver_cache_sdk::Resolution>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async {
                Some(Err(
                    affinidi_did_resolver_cache_sdk::ResolverError::NetworkFetch(
                        affinidi_did_resolver_cache_sdk::errors::NetworkFetchError::new(
                            "connection refused",
                        ),
                    ),
                ))
            })
        }
    }

    /// An ATM whose resolver is in an outage for `did:outage:*`, holding
    /// `secrets`, built with `config`.
    async fn create_atm_in_outage(config: ATMConfig, secrets: Vec<Secret>) -> ATM {
        use affinidi_did_resolver_cache_sdk::{
            DIDCacheClient, MethodName, config::DIDCacheConfigBuilder,
        };
        use affinidi_tdk_common::config::TDKConfig;

        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        resolver.set_resolver(
            MethodName::Other("outage".to_string()),
            Box::new(OutageResolver),
        );
        let tdk_cfg = TDKConfig::builder()
            .with_load_environment(false)
            .with_use_atm(false)
            .with_did_resolver(resolver)
            .build()
            .unwrap();
        let tdk = Arc::new(TDKSharedState::new(tdk_cfg).await.unwrap());
        for secret in &secrets {
            tdk.secrets_resolver().insert(secret.clone()).await;
        }
        ATM::new(config, tdk).await.unwrap()
    }

    /// A sender DID the resolver cannot reach right now. The frame is refused
    /// with a transient `DIDError`, so the live stream keeps it for
    /// redelivery instead of deleting it as undecryptable.
    #[tokio::test]
    async fn authcrypt_sender_did_in_a_resolver_outage_is_transient() {
        use crate::transports::websockets::receive_leg::{
            UnpackFailure, classify_unpack_failure, unpack_failure_disposition,
        };

        let (_, recipient_secret) = generate_peer_did_with_x25519();
        let recipient_atm = create_atm_in_outage(
            ATMConfig::builder().build().unwrap(),
            vec![recipient_secret.clone()],
        )
        .await;
        let jwe = authcrypt_naming_sender(&recipient_secret, "did:outage:sender#key-1");

        let err = recipient_atm
            .unpack(&jwe)
            .await
            .expect_err("the sender key cannot be resolved");
        assert!(matches!(err, ATMError::DIDError(_)), "{err:?}");
        let class = classify_unpack_failure(&err);
        assert_eq!(class, UnpackFailure::Transient);
        assert!(
            !unpack_failure_disposition(class, 1, std::time::Duration::ZERO, true, true),
            "a first transient failure is kept for redelivery"
        );
    }

    /// A sender DID that can never resolve (a method no resolver supports) is
    /// a property of the frame, not an outage. It stays undecryptable and is
    /// deleted at once, or any sender could park frames in a recipient's
    /// queue by naming such a DID.
    #[tokio::test]
    async fn authcrypt_sender_did_that_can_never_resolve_stays_permanent() {
        use crate::transports::websockets::receive_leg::{UnpackFailure, classify_unpack_failure};

        let (_, recipient_secret) = generate_peer_did_with_x25519();
        let recipient_atm = create_atm_with_secrets(vec![recipient_secret.clone()]).await;
        let jwe = authcrypt_naming_sender(&recipient_secret, "did:unresolvable:sender#key-1");

        let err = recipient_atm
            .unpack(&jwe)
            .await
            .expect_err("the sender key cannot be resolved");
        assert!(matches!(err, ATMError::DidcommError(..)), "{err:?}");
        assert_eq!(classify_unpack_failure(&err), UnpackFailure::Permanent);
    }

    /// The other side of the line: a sender DID that resolves but lists no
    /// such key is a property of the frame. It stays undecryptable
    /// (`DidcommError`), which the live stream deletes at once.
    #[tokio::test]
    async fn authcrypt_sender_key_the_document_does_not_list_stays_permanent() {
        use crate::transports::websockets::receive_leg::{UnpackFailure, classify_unpack_failure};

        let (sender_did, _) = generate_peer_did_with_x25519();
        let (_, recipient_secret) = generate_peer_did_with_x25519();
        let recipient_atm = create_atm_with_secrets(vec![recipient_secret.clone()]).await;
        let jwe = authcrypt_naming_sender(&recipient_secret, &format!("{sender_did}#key-9"));

        let err = recipient_atm
            .unpack(&jwe)
            .await
            .expect_err("the sender's document lists no key-9");
        assert!(matches!(err, ATMError::DidcommError(..)), "{err:?}");
        assert_eq!(classify_unpack_failure(&err), UnpackFailure::Permanent);
    }

    /// A signed message whose signer DID the resolver cannot reach right now
    /// is a transient `DIDError`; one whose signer DID can never resolve is
    /// permanent.
    #[tokio::test]
    async fn signed_message_signer_did_outage_is_transient_and_unsupported_is_not() {
        use crate::transports::websockets::receive_leg::{UnpackFailure, classify_unpack_failure};
        use affinidi_messaging_didcomm::message::pack;

        let (_, v_priv, _, _) = generate_peer_did_signing_and_x25519();
        let signed_by = |did: &str| {
            let msg = DcMessage::build("signer".to_string(), "example/v1".to_string(), json!({}))
                .from(did.to_string())
                .finalize();
            pack::pack_signed(&msg, &format!("{did}#key-1"), &v_priv).unwrap()
        };
        let policy = || {
            ATMConfig::builder()
                .with_unpack_policy(UnpackPolicy {
                    expected: vec![
                        MessageWrappingType::Plaintext,
                        MessageWrappingType::SignedPlaintext,
                    ],
                    validate_addressing_consistency: false,
                    max_signatures: DEFAULT_MAX_SIGNATURES,
                    max_recipients: DEFAULT_MAX_RECIPIENTS,
                })
                .build()
                .unwrap()
        };

        let atm = create_atm_in_outage(policy(), vec![]).await;
        let err = atm
            .unpack(&signed_by("did:outage:signer"))
            .await
            .expect_err("the signer key cannot be resolved");
        assert!(matches!(err, ATMError::DIDError(_)), "{err:?}");
        assert_eq!(classify_unpack_failure(&err), UnpackFailure::Transient);

        let atm = create_atm().await;
        let err = atm
            .unpack(&signed_by("did:unresolvable:signer"))
            .await
            .expect_err("the signer DID can never resolve");
        assert!(!matches!(err, ATMError::DIDError(_)), "{err:?}");
        assert_eq!(classify_unpack_failure(&err), UnpackFailure::Permanent);
    }

    /// #323: a top-level signed (JWS) message must be cryptographically
    /// verified — and the signer attributed — not parsed blindly. (The
    /// prior behaviour returned the payload unverified with
    /// `non_repudiation: true`.)
    #[tokio::test]
    async fn unpack_signed_jws_verifies_and_attributes() {
        use affinidi_messaging_didcomm::message::pack;

        let (did, v_priv, signer_kid, _x) = generate_peer_did_signing_and_x25519();
        // No secrets needed to *verify* — the signer's key is resolved.
        let atm = create_atm().await;

        let msg = DcMessage::build(
            "sig-1".to_string(),
            "example/v1".to_string(),
            json!({"signed": true}),
        )
        .from(did.clone())
        .finalize();
        let jws = pack::pack_signed(&msg, &signer_kid, &v_priv).unwrap();

        let (unpacked, meta) = atm
            .unpack(&jws)
            .await
            .expect("a validly-signed JWS should verify");
        assert_eq!(unpacked.id, "sig-1");
        assert!(!meta.encrypted);
        assert!(
            meta.non_repudiation,
            "verified signature => non_repudiation"
        );
        assert_eq!(meta.sign_from.as_deref(), Some(signer_kid.as_str()));
    }

    /// #323 security: a JWS whose payload was tampered after signing must
    /// be REJECTED, not accepted as non-repudiable.
    #[tokio::test]
    async fn unpack_signed_jws_tampered_payload_is_rejected() {
        use affinidi_messaging_didcomm::message::pack;
        use base64::prelude::BASE64_URL_SAFE_NO_PAD;

        let (did, v_priv, signer_kid, _x) = generate_peer_did_signing_and_x25519();
        let atm = create_atm().await;

        let msg = DcMessage::build("sig-ok".to_string(), "example/v1".to_string(), json!({}))
            .from(did.clone())
            .finalize();
        let jws = pack::pack_signed(&msg, &signer_kid, &v_priv).unwrap();

        // Swap the payload for a different message; the signature no
        // longer covers it.
        let mut v: serde_json::Value = serde_json::from_str(&jws).unwrap();
        v["payload"] = json!(
            BASE64_URL_SAFE_NO_PAD
                .encode(br#"{"id":"evil","typ":"example/v1","type":"example/v1","body":{"x":1}}"#)
        );
        let tampered = serde_json::to_string(&v).unwrap();

        assert!(
            atm.unpack(&tampered).await.is_err(),
            "a tampered JWS must fail verification, not be trusted"
        );
    }

    /// #324: DIDComm v2.1 sign-then-encrypt through the SDK — the inner
    /// JWS is verified after decryption, surfacing non-repudiation + the
    /// signer.
    #[tokio::test]
    async fn unpack_sign_then_encrypt() {
        use affinidi_crypto::jose::key_agreement::{
            Curve, PrivateKeyAgreement, PublicKeyAgreement,
        };
        use affinidi_messaging_didcomm::jwe::encrypt;
        use affinidi_messaging_didcomm::message::pack;

        let (sender_did, v_priv, signer_kid, sender_x) = generate_peer_did_signing_and_x25519();
        let (recipient_did, recipient_secret) = generate_peer_did_with_x25519();
        let recipient_atm = create_atm_with_secrets(vec![recipient_secret.clone()]).await;

        let msg = DcMessage::build(
            "ste-1".to_string(),
            "example/v1".to_string(),
            json!({"v": 7}),
        )
        .from(sender_did.clone())
        .to(recipient_did.clone())
        .finalize();

        // Sign first, then authcrypt the JWS bytes (sign-then-encrypt).
        let jws = pack::pack_signed(&msg, &signer_kid, &v_priv).unwrap();

        let sender_priv =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, sender_x.get_private_bytes())
                .unwrap();
        let (_, rpub) = affinidi_encoding::decode_multikey_with_codec(
            &recipient_secret.get_public_keymultibase().unwrap(),
        )
        .unwrap();
        let recipient_pub = PublicKeyAgreement::from_raw_bytes(Curve::X25519, &rpub).unwrap();

        let jwe = encrypt::authcrypt(
            jws.as_bytes(),
            &format!("{sender_did}#key-2"),
            &sender_priv,
            &[(&format!("{recipient_did}#key-2"), &recipient_pub)],
        )
        .unwrap();

        let (unpacked, meta) = recipient_atm
            .unpack(&jwe)
            .await
            .expect("sign-then-encrypt should decrypt and verify");
        assert_eq!(unpacked.id, "ste-1");
        assert_eq!(unpacked.body, json!({"v": 7}));
        assert!(meta.encrypted);
        assert!(meta.authenticated, "authcrypt => authenticated");
        assert!(
            meta.non_repudiation,
            "inner JWS verified => non_repudiation"
        );
        assert_eq!(meta.sign_from.as_deref(), Some(signer_kid.as_str()));
        assert_eq!(meta.wrapping, MessageWrappingType::AuthcryptSignPlaintext);
    }

    const FORWARD_TYPE: &str = "https://didcomm.org/routing/2.0/forward";

    /// Creates an ATM instance with default config (unpack_forwards=true).
    async fn create_atm() -> ATM {
        // Plaintext + signed only — the wrappings the forward / plaintext /
        // signed tests below exercise (no accept-all preset).
        let config = ATMConfig::builder()
            .with_unpack_policy(UnpackPolicy {
                expected: vec![
                    MessageWrappingType::Plaintext,
                    MessageWrappingType::SignedPlaintext,
                ],
                validate_addressing_consistency: false,
                max_signatures: DEFAULT_MAX_SIGNATURES,
                max_recipients: DEFAULT_MAX_RECIPIENTS,
            })
            .build()
            .unwrap();
        let tdk_cfg = affinidi_tdk_common::config::TDKConfig::headless().unwrap();
        let tdk = Arc::new(TDKSharedState::new(tdk_cfg).await.unwrap());
        ATM::new(config, tdk).await.unwrap()
    }

    /// Creates an ATM instance with unpack_forwards disabled.
    async fn create_atm_no_unpack_forwards() -> ATM {
        let config = ATMConfig::builder()
            .with_unpack_forwards(false)
            .with_unpack_policy(UnpackPolicy {
                expected: vec![MessageWrappingType::Plaintext],
                validate_addressing_consistency: false,
                max_signatures: DEFAULT_MAX_SIGNATURES,
                max_recipients: DEFAULT_MAX_RECIPIENTS,
            })
            .build()
            .unwrap();
        let tdk_cfg = affinidi_tdk_common::config::TDKConfig::headless().unwrap();
        let tdk = Arc::new(TDKSharedState::new(tdk_cfg).await.unwrap());
        ATM::new(config, tdk).await.unwrap()
    }

    /// Builds a simple plaintext test message.
    fn make_inner_message() -> Message {
        Message::build(
            "test-msg-1".to_string(),
            "example/v1".to_string(),
            json!({"hello": "world"}),
        )
        .from("did:example:sender".to_string())
        .to("did:example:recipient".to_string())
        .finalize()
    }

    /// Serializes a Message to a JSON string.
    fn make_plaintext_json(msg: &Message) -> String {
        serde_json::to_string(msg).unwrap()
    }

    /// Wraps inner_json in a forward envelope with a JSON attachment.
    fn wrap_in_forward_json(inner_json: &str, expires_time: Option<u64>) -> Message {
        let inner_value: serde_json::Value = serde_json::from_str(inner_json).unwrap();
        let attachment = Attachment::json(inner_value)
            .id("fwd-1".to_string())
            .finalize();
        let mut builder = Message::build(
            "fwd-msg-1".to_string(),
            FORWARD_TYPE.to_string(),
            json!({"next": "did:example:recipient"}),
        )
        .attachment(attachment);
        if let Some(exp) = expires_time {
            builder = builder.expires_time(exp);
        }
        builder.finalize()
    }

    /// Wraps inner_json in a forward envelope with a Base64 attachment.
    fn wrap_in_forward_base64(inner_json: &str, expires_time: Option<u64>) -> Message {
        let encoded = FORWARD_BASE64.encode(inner_json.as_bytes());
        let attachment = Attachment::base64(encoded)
            .id("fwd-1".to_string())
            .finalize();
        let mut builder = Message::build(
            "fwd-msg-1".to_string(),
            FORWARD_TYPE.to_string(),
            json!({"next": "did:example:recipient"}),
        )
        .attachment(attachment);
        if let Some(exp) = expires_time {
            builder = builder.expires_time(exp);
        }
        builder.finalize()
    }

    // ---- ATM::unpack tests ----

    #[tokio::test]
    async fn unpack_plaintext_message() {
        let atm = create_atm().await;
        let msg = make_inner_message();
        let json_str = make_plaintext_json(&msg);

        let (unpacked, metadata) = atm.unpack(&json_str).await.unwrap();

        assert_eq!(unpacked.id, "test-msg-1");
        assert_eq!(unpacked.typ, "example/v1");
        assert_eq!(unpacked.body, json!({"hello": "world"}));
        assert_eq!(unpacked.from.as_deref(), Some("did:example:sender"));
        assert!(!metadata.encrypted);
        assert!(!metadata.authenticated);
        assert!(!metadata.non_repudiation);
    }

    #[tokio::test]
    async fn unpack_forward_json_attachment() {
        let atm = create_atm().await;
        let inner = make_inner_message();
        let inner_json = make_plaintext_json(&inner);
        let forward = wrap_in_forward_json(&inner_json, None);
        let forward_json = make_plaintext_json(&forward);

        let (unpacked, _metadata) = atm.unpack(&forward_json).await.unwrap();

        assert_eq!(unpacked.id, "test-msg-1");
        assert_eq!(unpacked.typ, "example/v1");
        assert_eq!(unpacked.body, json!({"hello": "world"}));
    }

    #[tokio::test]
    async fn unpack_forward_base64_attachment() {
        let atm = create_atm().await;
        let inner = make_inner_message();
        let inner_json = make_plaintext_json(&inner);
        let forward = wrap_in_forward_base64(&inner_json, None);
        let forward_json = make_plaintext_json(&forward);

        let (unpacked, _metadata) = atm.unpack(&forward_json).await.unwrap();

        assert_eq!(unpacked.id, "test-msg-1");
        assert_eq!(unpacked.typ, "example/v1");
        assert_eq!(unpacked.body, json!({"hello": "world"}));
    }

    #[tokio::test]
    async fn unpack_forward_disabled() {
        let atm = create_atm_no_unpack_forwards().await;
        let inner = make_inner_message();
        let inner_json = make_plaintext_json(&inner);
        let forward = wrap_in_forward_json(&inner_json, None);
        let forward_json = make_plaintext_json(&forward);

        let (unpacked, _metadata) = atm.unpack(&forward_json).await.unwrap();

        // Should return the forward envelope itself, not the inner message
        assert_eq!(unpacked.typ, FORWARD_TYPE);
        assert_eq!(unpacked.id, "fwd-msg-1");
    }

    #[tokio::test]
    async fn unpack_forward_nested() {
        let atm = create_atm().await;
        let inner = make_inner_message();
        let inner_json = make_plaintext_json(&inner);
        let forward1 = wrap_in_forward_json(&inner_json, None);
        let forward1_json = make_plaintext_json(&forward1);
        let forward2 = wrap_in_forward_base64(&forward1_json, None);
        let forward2_json = make_plaintext_json(&forward2);

        let (unpacked, _metadata) = atm.unpack(&forward2_json).await.unwrap();

        assert_eq!(unpacked.id, "test-msg-1");
        assert_eq!(unpacked.typ, "example/v1");
        assert_eq!(unpacked.body, json!({"hello": "world"}));
    }

    #[tokio::test]
    async fn unpack_forward_method() {
        let atm = create_atm().await;
        let inner = make_inner_message();
        let inner_json = make_plaintext_json(&inner);
        let forward = wrap_in_forward_json(&inner_json, None);

        let (unpacked, _metadata) = atm.unpack_forward(&forward).await.unwrap();

        assert_eq!(unpacked.id, "test-msg-1");
        assert_eq!(unpacked.typ, "example/v1");
    }

    #[tokio::test]
    async fn unpack_invalid_message() {
        let atm = create_atm().await;
        let result = atm.unpack("not a valid message").await;

        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), ATMError::DidcommError(_, _)),
            "Expected DidcommError"
        );
    }

    // ---- SharedState::extract_forward_payload tests ----

    #[test]
    fn extract_forward_payload_json() {
        let inner = make_inner_message();
        let inner_json = make_plaintext_json(&inner);
        let forward = wrap_in_forward_json(&inner_json, None);

        let extracted = SharedState::extract_forward_payload(&forward, NOW_SECS).unwrap();

        let extracted_value: serde_json::Value = serde_json::from_str(&extracted).unwrap();
        let inner_value: serde_json::Value = serde_json::from_str(&inner_json).unwrap();
        assert_eq!(extracted_value, inner_value);
    }

    #[test]
    fn extract_forward_payload_base64() {
        let inner = make_inner_message();
        let inner_json = make_plaintext_json(&inner);
        let forward = wrap_in_forward_base64(&inner_json, None);

        let extracted = SharedState::extract_forward_payload(&forward, NOW_SECS).unwrap();

        assert_eq!(extracted, inner_json);
    }

    #[test]
    fn extract_forward_payload_expired() {
        let inner = make_inner_message();
        let inner_json = make_plaintext_json(&inner);
        let forward = wrap_in_forward_json(&inner_json, Some(1));

        let result = SharedState::extract_forward_payload(&forward, NOW_SECS);

        assert!(result.is_err());
        assert!(
            matches!(&result.unwrap_err(), ATMError::MsgReceiveError(msg) if msg.contains("expired")),
            "Expected MsgReceiveError mentioning expiry"
        );
    }

    #[test]
    fn extract_forward_payload_not_expired() {
        let inner = make_inner_message();
        let inner_json = make_plaintext_json(&inner);
        let future = NOW_SECS + 3600;
        let forward = wrap_in_forward_json(&inner_json, Some(future));

        let result = SharedState::extract_forward_payload(&forward, NOW_SECS);

        assert!(result.is_ok());
    }

    #[test]
    fn extract_forward_payload_no_attachments() {
        let msg = Message::build(
            "fwd-no-attach".to_string(),
            FORWARD_TYPE.to_string(),
            json!({"next": "did:example:recipient"}),
        )
        .finalize();

        let result = SharedState::extract_forward_payload(&msg, NOW_SECS);

        assert!(result.is_err());
        assert!(
            matches!(&result.unwrap_err(), ATMError::MsgReceiveError(msg) if msg.contains("no attachments")),
            "Expected MsgReceiveError mentioning no attachments"
        );
    }

    #[test]
    fn extract_forward_payload_empty_attachments() {
        let mut msg = Message::build(
            "fwd-empty-attach".to_string(),
            FORWARD_TYPE.to_string(),
            json!({"next": "did:example:recipient"}),
        )
        .finalize();
        msg.attachments = Some(vec![]);

        let result = SharedState::extract_forward_payload(&msg, NOW_SECS);

        assert!(result.is_err());
        assert!(
            matches!(&result.unwrap_err(), ATMError::MsgReceiveError(msg) if msg.contains("no attachments")),
            "Expected MsgReceiveError mentioning no attachments"
        );
    }

    #[test]
    fn extract_forward_payload_unsupported_format() {
        let attachment = Attachment::links(
            vec!["https://example.com/msg".to_string()],
            "abc123hash".to_string(),
        )
        .id("fwd-link".to_string())
        .finalize();
        let msg = Message::build(
            "fwd-links".to_string(),
            FORWARD_TYPE.to_string(),
            json!({"next": "did:example:recipient"}),
        )
        .attachment(attachment)
        .finalize();

        let result = SharedState::extract_forward_payload(&msg, NOW_SECS);

        assert!(result.is_err());
        assert!(
            matches!(&result.unwrap_err(), ATMError::MsgReceiveError(msg) if msg.contains("not in a supported format")),
            "Expected MsgReceiveError mentioning unsupported format"
        );
    }

    #[test]
    fn extract_forward_payload_invalid_base64() {
        let attachment = Attachment::base64("!!!not-valid-base64!!!".to_string())
            .id("fwd-bad-b64".to_string())
            .finalize();
        let msg = Message::build(
            "fwd-bad-b64".to_string(),
            FORWARD_TYPE.to_string(),
            json!({"next": "did:example:recipient"}),
        )
        .attachment(attachment)
        .finalize();

        let result = SharedState::extract_forward_payload(&msg, NOW_SECS);

        assert!(result.is_err());
        assert!(
            matches!(&result.unwrap_err(), ATMError::MsgReceiveError(msg) if msg.contains("cannot be decoded")),
            "Expected MsgReceiveError mentioning decode failure"
        );
    }

    #[tokio::test]
    async fn unpack_forward_depth_exceeded() {
        let atm = create_atm().await;
        let inner = make_inner_message();
        let mut json_str = make_plaintext_json(&inner);

        // Nest forward messages deeper than the limit
        for _ in 0..=super::MAX_FORWARD_DEPTH {
            let forward = wrap_in_forward_json(&json_str, None);
            json_str = make_plaintext_json(&forward);
        }

        let result = atm.unpack(&json_str).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(&err, ATMError::MsgReceiveError(msg) if msg.contains("nesting depth exceeded")),
            "Expected MsgReceiveError about nesting depth, got: {err:?}"
        );
    }

    #[test]
    fn extract_forward_payload_base64_invalid_utf8() {
        let invalid_utf8: [u8; 4] = [0xFF, 0xFE, 0xFD, 0xFC];
        let encoded = FORWARD_BASE64.encode(invalid_utf8);
        let attachment = Attachment::base64(encoded)
            .id("fwd-bad-utf8".to_string())
            .finalize();
        let msg = Message::build(
            "fwd-bad-utf8".to_string(),
            FORWARD_TYPE.to_string(),
            json!({"next": "did:example:recipient"}),
        )
        .attachment(attachment)
        .finalize();

        let result = SharedState::extract_forward_payload(&msg, NOW_SECS);

        assert!(result.is_err());
        assert!(
            matches!(&result.unwrap_err(), ATMError::MsgReceiveError(msg) if msg.contains("cannot be converted to a UTF-8 string")),
            "Expected MsgReceiveError mentioning UTF-8 conversion failure"
        );
    }

    // ─── Secure-default policy, addressing consistency, and layered envelopes ─

    use crate::config::{MessageWrappingType, UnpackPolicy};
    use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
    use affinidi_messaging_didcomm::jwe::encrypt::{anoncrypt, authcrypt};
    use affinidi_messaging_didcomm::jws::sign::{JwsSigner, sign_multi};

    /// A did:peer:2 whose Ed25519 signing key (#key-1) and X25519 key-agreement
    /// key (#key-2) are both controlled by the test. Returns
    /// (did, ed_signing_secret, x25519_secret).
    fn generate_peer_did_full() -> (String, Secret, Secret) {
        let ed = Secret::generate_ed25519(Some("temp"), None);
        let ed_mb = ed.get_public_keymultibase().unwrap();
        let x = Secret::generate_x25519(Some("temp"), None).unwrap();
        let x_mb = x.get_public_keymultibase().unwrap();
        let keys = vec![
            PeerCreateKey::from_multibase(PeerKeyPurpose::Verification, ed_mb),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, x_mb),
        ];
        let (did, _created) = DID::generate_peer(&keys, None).unwrap();
        let did_string = did.to_string();
        let mut ed = ed;
        ed.id = format!("{did_string}#key-1");
        let mut x = x;
        x.id = format!("{did_string}#key-2");
        (did_string, ed, x)
    }

    /// A did:peer:2 whose verification key is **P-384** — a real, well-formed
    /// key that this build has no JWS verifier for. Used to exercise the
    /// "resolved fine, but unusable here" arm of key resolution, which must be
    /// deterministic rather than retryable.
    fn generate_peer_did_p384() -> (String, Secret) {
        let p384 = Secret::generate_p384(Some("temp"), None).unwrap();
        let p384_mb = p384.get_public_keymultibase().unwrap();
        let x = Secret::generate_x25519(Some("temp"), None).unwrap();
        let x_mb = x.get_public_keymultibase().unwrap();
        let keys = vec![
            PeerCreateKey::from_multibase(PeerKeyPurpose::Verification, p384_mb),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, x_mb),
        ];
        let (did, _created) = DID::generate_peer(&keys, None).unwrap();
        let did_string = did.to_string();
        let mut p384 = p384;
        p384.id = format!("{did_string}#key-1");
        (did_string, p384)
    }

    async fn create_atm_with_policy(secrets: Vec<Secret>, policy: UnpackPolicy) -> ATM {
        use affinidi_tdk_common::config::TDKConfig;
        let config = ATMConfig::builder()
            .with_unpack_policy(policy)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        for s in &secrets {
            tdk.secrets_resolver().insert(s.clone()).await;
        }
        ATM::new(config, tdk).await.unwrap()
    }

    fn x25519_priv(s: &Secret) -> PrivateKeyAgreement {
        PrivateKeyAgreement::from_raw_bytes(Curve::X25519, s.get_private_bytes()).unwrap()
    }
    fn x25519_pub(s: &Secret) -> PublicKeyAgreement {
        PublicKeyAgreement::from_raw_bytes(Curve::X25519, s.get_public_bytes()).unwrap()
    }

    fn build_plaintext(from: &str, to: &str) -> String {
        let msg = DcMessage::build(
            "layered-1".to_string(),
            "example/v1".to_string(),
            json!({"hello": "layered"}),
        )
        .from(from.to_string())
        .to(to.to_string())
        .finalize();
        serde_json::to_string(&msg).unwrap()
    }

    /// The secure default policy accepts an authcrypt message whose inner
    /// `from` matches the authcrypt `skid`, and binds the sender.
    #[tokio::test]
    async fn default_policy_accepts_matching_authcrypt() {
        let (sender_did, _sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();
        let recipient = create_atm_with_policy(vec![rx.clone()], UnpackPolicy::default()).await;

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let jwe = authcrypt(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        let (msg, meta) = recipient.unpack(&jwe).await.expect("authcrypt accepted");
        assert_eq!(meta.wrapping, MessageWrappingType::AuthcryptPlaintext);
        assert!(meta.authenticated);
        assert_eq!(msg.from.as_deref(), Some(sender_did.as_str()));
        assert_eq!(
            meta.encrypted_from_kid.as_deref(),
            Some(format!("{sender_did}#key-2").as_str())
        );
    }

    /// The secure default also accepts `authcrypt(sign(plaintext))` — the second
    /// authenticated wrapping — binding both the authcrypt sender (`skid`) and
    /// the verified signer to the inner `from`.
    #[tokio::test]
    async fn default_policy_accepts_authcrypt_sign() {
        let (sender_did, sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();
        let recipient = create_atm_with_policy(vec![rx.clone()], UnpackPolicy::default()).await;

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{sender_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();
        let jwe = authcrypt(
            signed.as_bytes(),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        let (msg, meta) = recipient
            .unpack(&jwe)
            .await
            .expect("authcrypt(sign) accepted by the default policy");
        assert_eq!(meta.wrapping, MessageWrappingType::AuthcryptSignPlaintext);
        assert!(meta.authenticated && meta.non_repudiation);
        assert_eq!(msg.from.as_deref(), Some(sender_did.as_str()));
        assert_eq!(
            meta.sign_from.as_deref(),
            Some(format!("{sender_did}#key-1").as_str())
        );
        assert_eq!(
            meta.encrypted_from_kid.as_deref(),
            Some(format!("{sender_did}#key-2").as_str())
        );
    }

    /// The forged-sender bypass: authcrypted by one key but the inner `from`
    /// claims a different DID. The secure default must reject it.
    #[tokio::test]
    async fn default_policy_rejects_forged_from_authcrypt() {
        let (sender_did, _sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();
        let (victim_did, _ved, _vx) = generate_peer_did_full();
        let recipient = create_atm_with_policy(vec![rx.clone()], UnpackPolicy::default()).await;

        // Encrypted with the sender's key, but `from` claims the victim.
        let plaintext = build_plaintext(&victim_did, &recipient_did);
        let jwe = authcrypt(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        let err = recipient.unpack(&jwe).await.unwrap_err();
        assert!(
            matches!(err, ATMError::AddressingMismatch(_)),
            "forged `from` must be an AddressingMismatch, got: {err:?}"
        );
    }

    /// An authcrypt JWE whose `skid` and `apu` are written independently, with
    /// the key derivation run over `apu` as the header claims.
    fn authcrypt_with_party_info(
        plaintext: &[u8],
        skid: &str,
        apu: &str,
        sender_private: &PrivateKeyAgreement,
        recipient_kid: &str,
        recipient_public: &PublicKeyAgreement,
    ) -> String {
        use affinidi_crypto::jose::{
            aes_kw, content_encryption, ecdh, key_agreement::EphemeralKeyPair,
        };
        use base64::prelude::BASE64_URL_SAFE_NO_PAD as B64;

        let ephemeral = EphemeralKeyPair::generate(recipient_public.curve());
        let apv = b"apv";
        let header = json!({
            "typ": "application/didcomm-encrypted+json",
            "alg": "ECDH-1PU+A256KW",
            "enc": "A256CBC-HS512",
            "skid": skid,
            "apu": B64.encode(apu),
            "apv": B64.encode(apv),
            "epk": ephemeral.public.to_jwk(),
        });
        let protected = B64.encode(serde_json::to_vec(&header).unwrap());
        let cek = content_encryption::generate_cek();
        let iv = content_encryption::generate_iv();
        let (ciphertext, tag) =
            content_encryption::encrypt(plaintext, &cek, &iv, protected.as_bytes()).unwrap();
        let kek = ecdh::derive_sender_key_1pu(
            &ephemeral,
            sender_private,
            recipient_public,
            apu.as_bytes(),
            apv,
            &tag,
        )
        .unwrap();
        json!({
            "protected": protected,
            "recipients": [{
                "header": { "kid": recipient_kid },
                "encrypted_key": B64.encode(aes_kw::wrap(&kek, &cek).unwrap()),
            }],
            "iv": B64.encode(iv),
            "ciphertext": B64.encode(ciphertext),
            "tag": B64.encode(tag),
        })
        .to_string()
    }

    /// Authcrypted with the sender's own key (`skid`), while `apu` and `from`
    /// name another DID. The message decrypts under the `skid` key, so only
    /// the `skid`/`apu` binding keeps the other DID from being reported as the
    /// authenticated sender. Refused under every policy.
    #[tokio::test]
    async fn authcrypt_apu_naming_another_did_is_rejected() {
        let (sender_did, _sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();
        let (victim_did, _ved, _vx) = generate_peer_did_full();

        let plaintext = build_plaintext(&victim_did, &recipient_did);
        let jwe = authcrypt_with_party_info(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-2"),
            &format!("{victim_did}#key-2"),
            &x25519_priv(&sx),
            &format!("{recipient_did}#key-2"),
            &x25519_pub(&rx),
        );

        for policy in [
            UnpackPolicy::default(),
            UnpackPolicy {
                validate_addressing_consistency: false,
                ..UnpackPolicy::default()
            },
        ] {
            let recipient = create_atm_with_policy(vec![rx.clone()], policy).await;
            let err = recipient.unpack(&jwe).await.unwrap_err();
            assert!(
                matches!(&err, ATMError::DidcommError(_, detail) if detail.contains("apu")),
                "a skid/apu mismatch must be refused, got: {err:?}"
            );
        }
    }

    /// The reverse: `skid` names another DID, `apu` the actual sender.
    #[tokio::test]
    async fn authcrypt_skid_naming_another_did_is_rejected() {
        let (sender_did, _sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();
        let (victim_did, _ved, _vx) = generate_peer_did_full();
        let recipient = create_atm_with_policy(vec![rx.clone()], UnpackPolicy::default()).await;

        let plaintext = build_plaintext(&victim_did, &recipient_did);
        let jwe = authcrypt_with_party_info(
            plaintext.as_bytes(),
            &format!("{victim_did}#key-2"),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &format!("{recipient_did}#key-2"),
            &x25519_pub(&rx),
        );

        let err = recipient.unpack(&jwe).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::DidcommError(_, detail) if detail.contains("apu")),
            "a skid/apu mismatch must be refused, got: {err:?}"
        );
    }

    /// A bare-DID `skid` names no specific key, so no key is resolved for it
    /// and the message is refused rather than decrypted under a guessed key.
    #[tokio::test]
    async fn authcrypt_bare_did_skid_is_rejected() {
        let (sender_did, _sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();
        let recipient = create_atm_with_policy(
            vec![rx.clone()],
            UnpackPolicy {
                validate_addressing_consistency: false,
                ..UnpackPolicy::default()
            },
        )
        .await;

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let jwe = authcrypt(
            plaintext.as_bytes(),
            &sender_did,
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        assert!(recipient.unpack(&jwe).await.is_err());
    }

    /// A `skid` naming a key that is not in the sender's `keyAgreement` is
    /// refused, even when the DID has a verification method by that id.
    #[tokio::test]
    async fn authcrypt_skid_outside_key_agreement_is_rejected() {
        let (sender_did, _sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();
        let recipient = create_atm_with_policy(
            vec![rx.clone()],
            UnpackPolicy {
                validate_addressing_consistency: false,
                ..UnpackPolicy::default()
            },
        )
        .await;

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let jwe = authcrypt(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-1"),
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        assert!(recipient.unpack(&jwe).await.is_err());
    }

    /// The impostor wrapping `sign(authcrypt(plaintext))` — signature *outside*
    /// the encryption — must be rejected, even though `authcrypt(sign(pt))`
    /// (signature inside) is accepted by the same default policy. The two are
    /// not equivalent: with the signature outside, any intermediary can strip
    /// the outer JWS and forward the bare authcrypt. Classification is
    /// layer-order sensitive, so this lands as `UnexpectedEnvelope` (outside the
    /// taxonomy), not as the `AuthcryptSignPlaintext` it superficially resembles.
    #[tokio::test]
    async fn default_policy_rejects_sign_over_authcrypt() {
        let (sender_did, sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();
        let recipient = create_atm_with_policy(vec![rx.clone()], UnpackPolicy::default()).await;

        // authcrypt first, then sign the JWE — i.e. sign(authcrypt(pt)).
        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let jwe = authcrypt(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let outer_signed = sign_multi(
            jwe.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{sender_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();

        let err = recipient.unpack(&outer_signed).await.unwrap_err();
        assert!(
            matches!(err, ATMError::UnexpectedEnvelope(_)),
            "sign-over-authcrypt must be rejected as outside the taxonomy, got: {err:?}"
        );
    }

    /// The secure default rejects anoncrypt, plaintext, and signed-only
    /// (downgrade guard).
    #[tokio::test]
    async fn default_policy_rejects_weaker_wrappings() {
        let (sender_did, sed, _sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();
        let recipient = create_atm_with_policy(vec![rx.clone()], UnpackPolicy::default()).await;
        let plaintext = build_plaintext(&sender_did, &recipient_did);

        // anoncrypt
        let anon = anoncrypt(
            plaintext.as_bytes(),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();
        assert!(matches!(
            recipient.unpack(&anon).await.unwrap_err(),
            ATMError::UnexpectedEnvelope(_)
        ));

        // plaintext
        assert!(matches!(
            recipient.unpack(&plaintext).await.unwrap_err(),
            ATMError::UnexpectedEnvelope(_)
        ));

        // signed-only
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{sender_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();
        assert!(matches!(
            recipient.unpack(&signed).await.unwrap_err(),
            ATMError::UnexpectedEnvelope(_)
        ));
    }

    /// A policy whose `expected` set lists **more than one** wrapping accepts
    /// *any* of the listed wrappings and rejects one that is not listed. Here
    /// the set is `[AnoncryptPlaintext, AuthcryptPlaintext]`: both are accepted
    /// (and classified correctly), while a `sign(plaintext)` — absent from the
    /// set — is rejected.
    #[tokio::test]
    async fn policy_with_multiple_expected_accepts_any_listed() {
        let (sender_did, sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        let policy = UnpackPolicy {
            expected: vec![
                MessageWrappingType::AnoncryptPlaintext,
                MessageWrappingType::AuthcryptPlaintext,
            ],
            validate_addressing_consistency: false,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![rx.clone()], policy).await;

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let recipient_kid = format!("{recipient_did}#key-2");

        // First listed wrapping: anoncrypt(plaintext) is accepted.
        let anon = anoncrypt(plaintext.as_bytes(), &[(&recipient_kid, &x25519_pub(&rx))]).unwrap();
        let (_msg, meta) = recipient
            .unpack(&anon)
            .await
            .expect("anoncrypt is one of the expected wrappings");
        assert_eq!(meta.wrapping, MessageWrappingType::AnoncryptPlaintext);

        // Second listed wrapping: authcrypt(plaintext) is also accepted.
        let auth = authcrypt(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &[(&recipient_kid, &x25519_pub(&rx))],
        )
        .unwrap();
        let (_msg, meta) = recipient
            .unpack(&auth)
            .await
            .expect("authcrypt is one of the expected wrappings");
        assert_eq!(meta.wrapping, MessageWrappingType::AuthcryptPlaintext);

        // A wrapping absent from the set (signed-only) is still rejected.
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{sender_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();
        assert!(
            matches!(
                recipient.unpack(&signed).await.unwrap_err(),
                ATMError::UnexpectedEnvelope(_)
            ),
            "a wrapping not in the expected set must be rejected"
        );
    }

    /// Double encryption `anoncrypt(authcrypt(plaintext))` unpacks under a
    /// policy that accepts it, classifies correctly, and binds the authcrypt
    /// sender across both layers.
    #[tokio::test]
    async fn double_encryption_anoncrypt_authcrypt() {
        let (sender_did, _sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let inner = authcrypt(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();
        let outer = anoncrypt(
            inner.as_bytes(),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::AnoncryptAuthcryptPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![rx.clone()], policy).await;

        let (_msg, meta) = recipient.unpack(&outer).await.expect("double-enc accepted");
        assert_eq!(
            meta.wrapping,
            MessageWrappingType::AnoncryptAuthcryptPlaintext
        );
        assert!(meta.encrypted && meta.authenticated);
        assert_eq!(
            meta.encrypted_from_kid.as_deref(),
            Some(format!("{sender_did}#key-2").as_str())
        );

        // The secure default also accepts it: it is authenticated encryption
        // (the inner authcrypt binds the sender) and strictly more private than
        // bare authcrypt, so it is in the default allow-list.
        let strict = create_atm_with_policy(vec![rx], UnpackPolicy::default()).await;
        let (_msg, meta) = strict
            .unpack(&outer)
            .await
            .expect("anoncrypt(authcrypt) is in the secure default set");
        assert_eq!(
            meta.wrapping,
            MessageWrappingType::AnoncryptAuthcryptPlaintext
        );
    }

    /// `anoncrypt(sign(plaintext))` (a DIDComm-defined wrapping) with two
    /// signatures: every signature verifies, the signer matching `from` is
    /// bound to `sign_from`, and non-repudiation is surfaced. The inner `from`
    /// remains available (it is authenticated by the signature layer, not the
    /// anoncrypt), even though anoncrypt is the outermost wrapping. anoncrypt
    /// has no authenticated sender, so `encrypted_from_kid` is `None`.
    #[tokio::test]
    async fn anoncrypt_sign_multi_sig_consistency() {
        let (sender_did, sed, _sx) = generate_peer_did_full();
        let (cosigner_did, ced, _cx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, &recipient_did);

        // Two signatures: the sender (matches `from`) and a co-signer.
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let ced_priv: [u8; 32] = ced.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[
                JwsSigner::Ed25519 {
                    kid: &format!("{sender_did}#key-1"),
                    private: &sed_priv,
                },
                JwsSigner::Ed25519 {
                    kid: &format!("{cosigner_did}#key-1"),
                    private: &ced_priv,
                },
            ],
        )
        .unwrap();
        let outer = anoncrypt(
            signed.as_bytes(),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::AnoncryptSignPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 2,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![rx], policy).await;

        let (msg, meta) = recipient
            .unpack(&outer)
            .await
            .expect("anoncrypt(sign) accepted");
        assert_eq!(meta.wrapping, MessageWrappingType::AnoncryptSignPlaintext);
        // The signature layer authenticates the sender, so the inner `from`
        // remains available even under the outer anoncrypt wrapping.
        assert_eq!(
            msg.from.as_deref(),
            Some(sender_did.as_str()),
            "the signed `from` must survive the anoncrypt wrapping"
        );
        assert!(meta.encrypted && !meta.authenticated && meta.non_repudiation);
        assert_eq!(meta.signers.len(), 2, "both signatures verified");
        assert!(meta.signers.contains(&format!("{sender_did}#key-1")));
        assert!(meta.signers.contains(&format!("{cosigner_did}#key-1")));
        // The signer matching `from` is bound; the co-signer is not.
        assert_eq!(
            meta.sign_from.as_deref(),
            Some(format!("{sender_did}#key-1").as_str())
        );
        assert!(
            meta.encrypted_from_kid.is_none(),
            "anoncrypt => no authenticated sender key"
        );
    }

    /// `anoncrypt(authcrypt(sign(plaintext)))` is explicitly a MUST NOT in the
    /// DIDComm v2 spec (§IANA Media Types). It is not part of the wrapping
    /// taxonomy, so `unpack` rejects it as an unexpected envelope even under a
    /// policy that accepts layered wrappings.
    #[tokio::test]
    async fn triple_anoncrypt_authcrypt_sign_is_rejected() {
        let (sender_did, sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{sender_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();
        let inner = authcrypt(
            signed.as_bytes(),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();
        let outer = anoncrypt(
            inner.as_bytes(),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        let recipient = create_atm_with_policy(
            vec![rx],
            UnpackPolicy {
                expected: vec![
                    MessageWrappingType::AnoncryptAuthcryptPlaintext,
                    MessageWrappingType::AnoncryptSignPlaintext,
                ],
                validate_addressing_consistency: false,
                max_signatures: 1,
                max_recipients: 2,
            },
        )
        .await;
        let err = recipient.unpack(&outer).await.unwrap_err();
        assert!(
            matches!(err, ATMError::UnexpectedEnvelope(_)),
            "the spec-forbidden triple must be rejected, got: {err:?}"
        );
    }

    /// More than two cryptographic layers (of any kind) is non-conformant and
    /// rejected — here three nested anoncrypt layers. The third layer is refused
    /// *before* it is decrypted (the cap is checked before removal), so only two
    /// decryptions ever run.
    #[tokio::test]
    async fn more_than_two_crypto_layers_is_rejected() {
        let (sender_did, _sed, _sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let rk = format!("{recipient_did}#key-2");
        let l1 = anoncrypt(plaintext.as_bytes(), &[(&rk, &x25519_pub(&rx))]).unwrap();
        let l2 = anoncrypt(l1.as_bytes(), &[(&rk, &x25519_pub(&rx))]).unwrap();
        let l3 = anoncrypt(l2.as_bytes(), &[(&rk, &x25519_pub(&rx))]).unwrap();

        let recipient = create_atm_with_policy(
            vec![rx],
            UnpackPolicy {
                expected: vec![MessageWrappingType::AnoncryptPlaintext],
                validate_addressing_consistency: false,
                max_signatures: 1,
                max_recipients: 2,
            },
        )
        .await;
        let err = recipient.unpack(&l3).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::UnexpectedEnvelope(m) if m.contains("cryptographic layers")),
            "3+ crypto layers must be rejected, got: {err:?}"
        );
    }

    /// The `ATMConfigBuilder` default — when `with_unpack_policy` is *omitted* —
    /// must be the secure authcrypt-only policy: a matching `authcrypt(plaintext)`
    /// is accepted (and binds the sender), while a downgraded `anoncrypt` is
    /// rejected. Guards against the builder default drifting from
    /// `UnpackPolicy::default()`.
    #[tokio::test]
    async fn builder_default_policy_is_secure_authcrypt_only() {
        use affinidi_tdk_common::config::TDKConfig;
        let (sender_did, _sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        // No `with_unpack_policy` call — exercise the builder default.
        let config = ATMConfig::builder().build().unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        tdk.secrets_resolver().insert(rx.clone()).await;
        let recipient = ATM::new(config, tdk).await.unwrap();

        let plaintext = build_plaintext(&sender_did, &recipient_did);

        // authcrypt(plaintext) is accepted by default and binds the sender.
        let jwe = authcrypt(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();
        let (msg, meta) = recipient
            .unpack(&jwe)
            .await
            .expect("builder default must accept authcrypt(plaintext)");
        assert_eq!(meta.wrapping, MessageWrappingType::AuthcryptPlaintext);
        assert!(meta.authenticated);
        assert_eq!(msg.from.as_deref(), Some(sender_did.as_str()));
        assert_eq!(
            meta.encrypted_from_kid.as_deref(),
            Some(format!("{sender_did}#key-2").as_str())
        );

        // A downgraded anoncrypt(plaintext) is rejected by that same default.
        let anon = anoncrypt(
            plaintext.as_bytes(),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();
        assert!(matches!(
            recipient.unpack(&anon).await.unwrap_err(),
            ATMError::UnexpectedEnvelope(_)
        ));
    }

    /// When a signed message's signatures all verify but none matches `from`,
    /// addressing-consistency rejects it.
    #[tokio::test]
    async fn signed_but_no_signer_matches_from_is_rejected() {
        let (sender_did, _sed, _sx) = generate_peer_did_full();
        let (cosigner_did, ced, _cx) = generate_peer_did_full();
        let (recipient_did, _red, _rx) = generate_peer_did_full();

        // `from` is the sender, but only the co-signer signs.
        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let ced_priv: [u8; 32] = ced.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{cosigner_did}#key-1"),
                private: &ced_priv,
            }],
        )
        .unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![], policy).await;

        let err = recipient.unpack(&signed).await.unwrap_err();
        assert!(
            matches!(err, ATMError::AddressingMismatch(_)),
            "signer not matching `from` must be an AddressingMismatch, got: {err:?}"
        );
    }

    /// Addressing consistency (authcrypt branch): an authcrypt message with no
    /// inner `from` has nothing to bind the authcrypt sender (`skid`) to, so it
    /// is rejected as an `AddressingMismatch`.
    #[tokio::test]
    async fn authcrypt_without_from_is_rejected() {
        let (sender_did, _sed, sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        // Plaintext with no `from` — nothing to bind the authcrypt sender to.
        let msg = DcMessage::build(
            "no-from-authcrypt".to_string(),
            "example/v1".to_string(),
            json!({"hello": "layered"}),
        )
        .to(recipient_did.clone())
        .finalize();
        let plaintext = serde_json::to_string(&msg).unwrap();

        let jwe = authcrypt(
            plaintext.as_bytes(),
            &format!("{sender_did}#key-2"),
            &x25519_priv(&sx),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::AuthcryptPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![rx], policy).await;

        let err = recipient.unpack(&jwe).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::AddressingMismatch(m) if m.contains("no `from`")),
            "authcrypt with no `from` must be an AddressingMismatch, got: {err:?}"
        );
    }

    /// Rewrite a `sign_multi` JWS so the signer `kid` appears **only** in the
    /// per-signature *unprotected* header, optionally overriding its value —
    /// i.e. exactly what an intermediary can do in transit, since the
    /// unprotected header is outside the signing input.
    fn strip_kid_to_unprotected(jws_str: &str, override_kid: Option<&str>) -> String {
        use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};

        let mut v: serde_json::Value = serde_json::from_str(jws_str).unwrap();
        let sig = &mut v["signatures"][0];

        let protected_b64 = sig["protected"].as_str().unwrap().to_string();
        let mut protected: serde_json::Value =
            serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(&protected_b64).unwrap())
                .unwrap();
        let original_kid = protected["kid"].as_str().unwrap().to_string();
        protected.as_object_mut().unwrap().remove("kid");
        sig["protected"] = serde_json::Value::String(
            BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).unwrap()),
        );

        let kid = override_kid.unwrap_or(&original_kid);
        sig["header"] = json!({ "kid": kid });
        serde_json::to_string(&v).unwrap()
    }

    /// A signer whose DID resolves but whose key this build cannot verify with
    /// (P-384 here) is a **deterministic** failure: it will fail identically on
    /// every redelivery. It must therefore surface as `VerificationFailed` — the
    /// variant the pickup drain purges — and not as the retryable
    /// `DidcommError` used for a DID that merely didn't resolve. Collapsing the
    /// two is what made an unsupported-curve co-signer poison-loop forever.
    #[tokio::test]
    async fn unsupported_signer_curve_is_deterministic_not_retryable() {
        let (p384_did, _secret) = generate_peer_did_p384();

        // Sign with Ed25519 but *claim* the P-384 DID as the signer, so key
        // resolution reaches a real DID document whose key this build cannot
        // use. The signature never gets verified — resolution fails first.
        let (_sender_did, sed, _sx) = generate_peer_did_full();
        let plaintext = build_plaintext(&p384_did, "did:example:recipient");
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{p384_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 2,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![], policy).await;

        let err = recipient.unpack(&signed).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::VerificationFailed(m) if m.contains("usable by this build")),
            "an unusable signer key must be deterministic (purgeable), got: {err:?}"
        );
    }

    /// DoS control: under the default policy a signed message is only accepted
    /// if a *verified* signer matches the inner `from`, so when that
    /// authoritative signature fails the message is rejected regardless of the
    /// others. Visiting `from`-matching signatures first therefore means a
    /// stuffed multi-signature message costs one resolution rather than
    /// `max_signatures`.
    ///
    /// The two orderings are distinguished by *which failure surfaces*. The
    /// co-signer is placed first in wire order and given an unresolvable DID, so
    /// resolving it yields the retryable `DidcommError`; the `from`-matching
    /// signature resolves fine but fails verification, yielding
    /// `VerificationFailed`. Wire order would produce the former, authoritative
    /// -first produces the latter — so the assertion cannot pass by accident.
    #[tokio::test]
    async fn authoritative_signature_is_resolved_before_the_others() {
        let (from_did, _fed, _fx) = generate_peer_did_full();
        let (_other_did, oed, _ox) = generate_peer_did_full();

        let plaintext = build_plaintext(&from_did, "did:example:recipient");
        let oed_priv: [u8; 32] = oed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[
                // Co-signer, first on the wire, DID cannot be resolved at all.
                JwsSigner::Ed25519 {
                    kid: "did:example:unresolvable-cosigner#key-1",
                    private: &oed_priv,
                },
                // Authoritative signer (matches `from`), last on the wire, but
                // signed with the wrong key so verification fails.
                JwsSigner::Ed25519 {
                    kid: &format!("{from_did}#key-1"),
                    private: &oed_priv,
                },
            ],
        )
        .unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 5,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![], policy).await;

        let err = recipient.unpack(&signed).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::VerificationFailed(m) if m.contains(&from_did)),
            "the from-matching signature must be resolved first — wire order would have \
             hit the unresolvable co-signer and produced a retryable DidcommError \
             instead, got: {err:?}"
        );
    }

    /// SSRF guard: the per-signature *unprotected* header is outside the signing
    /// input, so any intermediary can rewrite the signer `kid` in transit
    /// without invalidating the signature. If `unpack` resolved it, that
    /// intermediary could aim an outbound `did:web` fetch at a host of its
    /// choosing — an SSRF primitive available to a party that cannot forge a
    /// signature at all.
    ///
    /// So an unprotected `kid` is only resolved when its DID matches the signed
    /// payload's `from` (which *is* inside the signing input). Here the rewritten
    /// kid names an unrelated DID, so it must be refused as `UnexpectedEnvelope`
    /// — the *pre-resolution* rejection — rather than reaching verification.
    #[tokio::test]
    async fn unprotected_kid_not_matching_from_is_refused_before_resolution() {
        let (sender_did, sed, _sx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, "did:example:recipient");
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{sender_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();

        // The intermediary's rewrite: kid only in the unprotected header, and
        // pointed at an attacker-controlled `did:web` host.
        let tampered =
            strip_kid_to_unprotected(&signed, Some("did:web:attacker.example.com#key-1"));

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![], policy).await;

        let err = recipient.unpack(&tampered).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::UnexpectedEnvelope(m)
                if m.contains("unprotected") && m.contains("refusing to resolve")),
            "a rewritten unprotected kid must be refused before any resolution, got: {err:?}"
        );
    }

    /// The converse of the guard above: an unprotected-only `kid` that *does*
    /// name the same DID as the signed `from` is still accepted for resolution,
    /// so the credo-ts / didcomm-python interop the fallback exists for keeps
    /// working. (The signature itself no longer verifies here because rewriting
    /// the protected header changes the signing input — the point is that the
    /// failure is a *verification* failure, i.e. the guard let it through, not
    /// the pre-resolution `UnexpectedEnvelope` refusal.)
    #[tokio::test]
    async fn unprotected_kid_matching_from_is_still_resolved() {
        let (sender_did, sed, _sx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, "did:example:recipient");
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{sender_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();

        // kid moved to the unprotected header but left naming the real sender.
        let moved = strip_kid_to_unprotected(&signed, None);

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![], policy).await;

        let err = recipient.unpack(&moved).await.unwrap_err();
        assert!(
            !matches!(&err, ATMError::UnexpectedEnvelope(m) if m.contains("refusing to resolve")),
            "a from-matching unprotected kid must not hit the SSRF guard, got: {err:?}"
        );
        assert!(
            matches!(&err, ATMError::VerificationFailed(_)),
            "it should proceed to verification and fail there instead, got: {err:?}"
        );
    }

    /// Addressing consistency (signed branch): a signed message with no inner
    /// `from` has no address for any signer to match, so it is rejected as an
    /// `AddressingMismatch`.
    #[tokio::test]
    async fn signed_without_from_is_rejected() {
        let (sender_did, sed, _sx) = generate_peer_did_full();

        // Signed plaintext with no `from` — no signer can be bound to it.
        let msg = DcMessage::build(
            "no-from-signed".to_string(),
            "example/v1".to_string(),
            json!({"signed": true}),
        )
        .to("did:example:recipient".to_string())
        .finalize();
        let plaintext = serde_json::to_string(&msg).unwrap();

        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{sender_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![], policy).await;

        let err = recipient.unpack(&signed).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::AddressingMismatch(m) if m.contains("no signature matches")),
            "signed with no `from` must be an AddressingMismatch, got: {err:?}"
        );
    }

    /// Addressing consistency (anoncrypt branch, negative): a pure anoncrypt
    /// message is anonymous — it carries no authenticated sender — so a non-null
    /// inner `from` cannot be backed and is rejected as an `AddressingMismatch`.
    #[tokio::test]
    async fn anoncrypt_with_from_is_rejected() {
        let (sender_did, _sed, _sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        // Pure anoncrypt, but the inner plaintext declares a `from`.
        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let anon = anoncrypt(
            plaintext.as_bytes(),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::AnoncryptPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![rx], policy).await;

        let err = recipient.unpack(&anon).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::AddressingMismatch(m) if m.contains("anoncrypt")),
            "anoncrypt declaring a `from` must be an AddressingMismatch, got: {err:?}"
        );
    }

    /// Addressing consistency (anoncrypt branch, positive): a pure anoncrypt
    /// message with no `from` is anonymous and accepted under a
    /// consistency-enforcing policy.
    #[tokio::test]
    async fn anoncrypt_without_from_is_accepted() {
        let (recipient_did, _red, rx) = generate_peer_did_full();

        // Anonymous plaintext (no `from`).
        let msg = DcMessage::build(
            "anon-no-from".to_string(),
            "example/v1".to_string(),
            json!({"hello": "anonymous"}),
        )
        .to(recipient_did.clone())
        .finalize();
        let plaintext = serde_json::to_string(&msg).unwrap();
        let anon = anoncrypt(
            plaintext.as_bytes(),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::AnoncryptPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![rx], policy).await;

        let (msg, meta) = recipient
            .unpack(&anon)
            .await
            .expect("anonymous anoncrypt (no `from`) is accepted");
        assert_eq!(meta.wrapping, MessageWrappingType::AnoncryptPlaintext);
        assert!(meta.anonymous_sender);
        assert!(msg.from.is_none());
    }

    /// A did:peer:2 whose signing key (#key-1) is of the requested type
    /// (Ed25519 / P-256 / secp256k1). Returns (did, signing_secret).
    fn generate_peer_did_signing(sign_type: PeerKeyType) -> (String, Secret) {
        let signing = match sign_type {
            PeerKeyType::Ed25519 => Secret::generate_ed25519(Some("temp"), None),
            PeerKeyType::P256 => Secret::generate_p256(Some("temp"), None).unwrap(),
            PeerKeyType::Secp256k1 => Secret::generate_secp256k1(Some("temp"), None).unwrap(),
        };
        let sign_mb = signing.get_public_keymultibase().unwrap();
        let x = Secret::generate_x25519(Some("temp"), None).unwrap();
        let x_mb = x.get_public_keymultibase().unwrap();
        let keys = vec![
            PeerCreateKey::from_multibase(PeerKeyPurpose::Verification, sign_mb),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, x_mb),
        ];
        let (did, _created) = DID::generate_peer(&keys, None).unwrap();
        let did_string = did.to_string();
        let mut signing = signing;
        signing.id = format!("{did_string}#key-1");
        (did_string, signing)
    }

    /// End-to-end signer verification through `atm.unpack` for every supported
    /// signing curve (Ed25519 / P-256 / secp256k1) — exercises
    /// `resolve_verify_key`'s per-curve arms and the `ES256`/`ES256K` verify
    /// paths, not just the didcomm-primitive unit tests.
    #[tokio::test]
    async fn signed_verifies_across_all_signer_curves() {
        for sign_type in [
            PeerKeyType::Ed25519,
            PeerKeyType::P256,
            PeerKeyType::Secp256k1,
        ] {
            let (signer_did, signer_secret) = generate_peer_did_signing(sign_type);
            let signer_kid = format!("{signer_did}#key-1");
            let priv32: [u8; 32] = signer_secret.get_private_bytes().try_into().unwrap();

            let plaintext = build_plaintext(&signer_did, "did:example:recipient");
            let jws_signer = match sign_type {
                PeerKeyType::Ed25519 => JwsSigner::Ed25519 {
                    kid: &signer_kid,
                    private: &priv32,
                },
                PeerKeyType::P256 => JwsSigner::P256 {
                    kid: &signer_kid,
                    private: &priv32,
                },
                PeerKeyType::Secp256k1 => JwsSigner::Secp256k1 {
                    kid: &signer_kid,
                    private: &priv32,
                },
            };
            let signed = sign_multi(plaintext.as_bytes(), &[jws_signer]).unwrap();

            let policy = UnpackPolicy {
                expected: vec![MessageWrappingType::SignedPlaintext],
                validate_addressing_consistency: true,
                max_signatures: 1,
                max_recipients: 2,
            };
            let recipient = create_atm_with_policy(vec![], policy).await;

            let (_msg, meta) = recipient
                .unpack(&signed)
                .await
                .unwrap_or_else(|e| panic!("{sign_type:?} signer should verify: {e:?}"));
            assert_eq!(meta.wrapping, MessageWrappingType::SignedPlaintext);
            assert_eq!(meta.signers, vec![signer_kid.clone()]);
            assert_eq!(meta.sign_from.as_deref(), Some(signer_kid.as_str()));
        }
    }

    /// A signature by a key the signer's DID document lists only under
    /// `assertionMethod` is refused, deterministically, however valid it is; the
    /// same key under `authentication` is accepted. By fragment in both cases.
    #[tokio::test]
    async fn a_signature_by_a_key_not_under_authentication_is_refused() {
        let (key_did, secret) = generate_peer_did_signing(PeerKeyType::Ed25519);
        let signing = key_did
            .strip_prefix("did:peer:2.V")
            .and_then(|rest| rest.split('.').next())
            .expect("a did:peer:2 whose first key is the signing key");
        let (_, other_ed, _) = generate_peer_did_full();
        let other = other_ed.get_public_keymultibase().unwrap();
        let private: [u8; 32] = secret.get_private_bytes().try_into().unwrap();
        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 1,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![], policy).await;

        for (purpose, accepted) in [("V", true), ("A", false)] {
            // `#key-1` is the signer; the DID has another authentication key.
            let did = format!("did:peer:2.{purpose}{signing}.V{other}");
            let kid = format!("{did}#key-1");
            let signed = sign_multi(
                build_plaintext(&did, "did:example:recipient").as_bytes(),
                &[JwsSigner::Ed25519 {
                    kid: &kid,
                    private: &private,
                }],
            )
            .unwrap();
            let result = recipient.unpack(&signed).await;
            if accepted {
                assert_eq!(result.unwrap().1.signers, vec![kid]);
            } else {
                let err = result.unwrap_err();
                assert!(matches!(err, ATMError::VerificationFailed(_)), "{err:?}");
            }
        }
    }

    /// Strict "verify all": in a multi-signature message where every signer
    /// resolves but ONE signature is corrupted, the whole unpack must fail
    /// (no partial trust). Consistency is off to isolate signature validity.
    #[tokio::test]
    async fn multi_sig_one_invalid_signature_rejects_whole_unpack() {
        let (sender_did, sed, _sx) = generate_peer_did_full();
        let (cosigner_did, ced, _cx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, "did:example:recipient");
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let ced_priv: [u8; 32] = ced.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[
                JwsSigner::Ed25519 {
                    kid: &format!("{sender_did}#key-1"),
                    private: &sed_priv,
                },
                JwsSigner::Ed25519 {
                    kid: &format!("{cosigner_did}#key-1"),
                    private: &ced_priv,
                },
            ],
        )
        .unwrap();

        // Corrupt the SECOND signature's bytes (keep it valid base64url length).
        let mut v: serde_json::Value = serde_json::from_str(&signed).unwrap();
        let sig = v["signatures"][1]["signature"]
            .as_str()
            .unwrap()
            .to_string();
        let first = sig.chars().next().unwrap();
        let replacement = if first == 'A' { 'B' } else { 'A' };
        let corrupted: String = std::iter::once(replacement)
            .chain(sig.chars().skip(1))
            .collect();
        v["signatures"][1]["signature"] = serde_json::Value::String(corrupted);
        let tampered = serde_json::to_string(&v).unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: false,
            max_signatures: 2,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![], policy).await;

        let err = recipient.unpack(&tampered).await.unwrap_err();
        assert!(
            matches!(err, ATMError::VerificationFailed(_)),
            "one invalid signature must fail the whole unpack as a \
             (deterministic) VerificationFailed, got: {err:?}"
        );
    }

    /// Build a `sign(sender) + sign(cosigner)` plaintext, then corrupt one of the
    /// two signatures. `corrupt_index` selects which (0 = the `from` signer).
    fn signed_with_one_corrupt_signature(
        sender_did: &str,
        sed_priv: &[u8; 32],
        cosigner_did: &str,
        ced_priv: &[u8; 32],
        corrupt_index: usize,
    ) -> String {
        let plaintext = build_plaintext(sender_did, "did:example:recipient");
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[
                JwsSigner::Ed25519 {
                    kid: &format!("{sender_did}#key-1"),
                    private: sed_priv,
                },
                JwsSigner::Ed25519 {
                    kid: &format!("{cosigner_did}#key-1"),
                    private: ced_priv,
                },
            ],
        )
        .unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&signed).unwrap();
        let sig = v["signatures"][corrupt_index]["signature"]
            .as_str()
            .unwrap()
            .to_string();
        let first = sig.chars().next().unwrap();
        let repl = if first == 'A' { 'B' } else { 'A' };
        let corrupted: String = std::iter::once(repl).chain(sig.chars().skip(1)).collect();
        v["signatures"][corrupt_index]["signature"] = serde_json::Value::String(corrupted);
        serde_json::to_string(&v).unwrap()
    }

    /// An ATM built with the given policy and `allow_invalid_signatures`.
    async fn atm_with_policy_and_tolerance(policy: UnpackPolicy, tolerate: bool) -> ATM {
        use affinidi_tdk_common::config::TDKConfig;
        let config = ATMConfig::builder()
            .with_unpack_policy(policy)
            .with_allow_invalid_signatures(tolerate)
            .build()
            .unwrap();
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        ATM::new(config, tdk).await.unwrap()
    }

    /// `allow_invalid_signatures = true` tolerates a *supplementary* co-signature
    /// that doesn't verify: the message still unpacks, the valid `from` signer is
    /// bound to `sign_from`, and the bad co-signer is recorded in
    /// `metadata.unverified_signers` (not `signers`). The default (strict) mode
    /// rejects the same message.
    #[tokio::test]
    async fn allow_invalid_signatures_tolerates_a_bad_cosignature() {
        let (sender_did, sed, _sx) = generate_peer_did_full();
        let (cosigner_did, ced, _cx) = generate_peer_did_full();
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let ced_priv: [u8; 32] = ced.get_private_bytes().try_into().unwrap();

        // The co-signer (signature #1) is corrupt; the `from` signer (#0) is fine.
        let tampered =
            signed_with_one_corrupt_signature(&sender_did, &sed_priv, &cosigner_did, &ced_priv, 1);

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 2,
            max_recipients: 2,
        };

        // Strict (default): the bad co-signature fails the whole unpack.
        let strict = create_atm_with_policy(vec![], policy.clone()).await;
        assert!(
            matches!(
                strict.unpack(&tampered).await.unwrap_err(),
                ATMError::VerificationFailed(_)
            ),
            "strict mode must reject a message with any invalid signature"
        );

        // Tolerant: unpacks, binds the valid `from` signer, records the co-signer.
        let lenient = atm_with_policy_and_tolerance(policy, true).await;
        let (msg, meta) = lenient
            .unpack(&tampered)
            .await
            .expect("a bad co-signature is tolerated when allow_invalid_signatures is set");
        assert_eq!(msg.from.as_deref(), Some(sender_did.as_str()));
        assert_eq!(meta.signers, vec![format!("{sender_did}#key-1")]);
        assert_eq!(
            meta.unverified_signers,
            vec![format!("{cosigner_did}#key-1")]
        );
        assert_eq!(
            meta.sign_from.as_deref(),
            Some(format!("{sender_did}#key-1").as_str()),
            "sign_from is bound to the verified `from` signer, never an unverified one"
        );
    }

    /// Even with `allow_invalid_signatures = true`, the **authoritative**
    /// (`from`-matching) signature must still verify: if it is the one that's
    /// bad, addressing consistency has no verified signer matching `from`, so the
    /// message is rejected. Tolerance only ever relaxes co-signatures.
    #[tokio::test]
    async fn allow_invalid_signatures_still_requires_the_authoritative_signature() {
        let (sender_did, sed, _sx) = generate_peer_did_full();
        let (cosigner_did, ced, _cx) = generate_peer_did_full();
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let ced_priv: [u8; 32] = ced.get_private_bytes().try_into().unwrap();

        // This time the `from` signer's own signature (#0) is corrupt.
        let tampered =
            signed_with_one_corrupt_signature(&sender_did, &sed_priv, &cosigner_did, &ced_priv, 0);

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: true,
            max_signatures: 2,
            max_recipients: 2,
        };
        let lenient = atm_with_policy_and_tolerance(policy, true).await;

        let err = lenient.unpack(&tampered).await.unwrap_err();
        assert!(
            matches!(err, ATMError::AddressingMismatch(_)),
            "the authoritative `from` signature must verify even in tolerant mode, got: {err:?}"
        );
    }

    /// DoS guard: a JWS carrying more signatures than the policy allows is
    /// rejected *before* any signer's DID is resolved, so an attacker cannot
    /// amplify resolution work by stuffing signature entries. The policy cap is
    /// the single effective bound — there is no separate absolute ceiling.
    #[tokio::test]
    async fn too_many_signatures_are_rejected() {
        let (sender_did, sed, _sx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, "did:example:recipient");
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[JwsSigner::Ed25519 {
                kid: &format!("{sender_did}#key-1"),
                private: &sed_priv,
            }],
        )
        .unwrap();

        // Stuff duplicate signature entries past the policy cap. The bound is
        // checked on the entry count before verification, so the duplicates
        // never need to be resolved or re-verified.
        let cap = 5;
        let mut v: serde_json::Value = serde_json::from_str(&signed).unwrap();
        let entry = v["signatures"][0].clone();
        let sigs = v["signatures"].as_array_mut().unwrap();
        while sigs.len() <= cap {
            sigs.push(entry.clone());
        }
        let stuffed = serde_json::to_string(&v).unwrap();

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::SignedPlaintext],
            validate_addressing_consistency: false,
            max_signatures: cap,
            max_recipients: 2,
        };
        let recipient = create_atm_with_policy(vec![], policy).await;

        let err = recipient.unpack(&stuffed).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::UnexpectedEnvelope(m) if m.contains("policy maximum")),
            "too many signatures must be rejected on count, got: {err:?}"
        );
    }

    /// The `max_signatures` policy cap (default 1) rejects a message carrying
    /// more verified signers than allowed; raising the cap accepts it. Every
    /// signature is still verified — this only bounds how many are permitted.
    #[tokio::test]
    async fn max_signatures_policy_caps_signer_count() {
        let (sender_did, sed, _sx) = generate_peer_did_full();
        let (cosigner_did, ced, _cx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, "did:example:recipient");
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let ced_priv: [u8; 32] = ced.get_private_bytes().try_into().unwrap();
        let signed = sign_multi(
            plaintext.as_bytes(),
            &[
                JwsSigner::Ed25519 {
                    kid: &format!("{sender_did}#key-1"),
                    private: &sed_priv,
                },
                JwsSigner::Ed25519 {
                    kid: &format!("{cosigner_did}#key-1"),
                    private: &ced_priv,
                },
            ],
        )
        .unwrap();

        // A cap of 1 (the default) rejects the two-signer message — after both
        // signatures verified, before it is handed back.
        let strict = create_atm_with_policy(
            vec![],
            UnpackPolicy {
                expected: vec![MessageWrappingType::SignedPlaintext],
                validate_addressing_consistency: false,
                max_signatures: 1,
                max_recipients: 2,
            },
        )
        .await;
        let err = strict.unpack(&signed).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::UnexpectedEnvelope(m) if m.contains("policy maximum")),
            "two signers must exceed a max_signatures=1 policy, got: {err:?}"
        );

        // Raising the cap to 2 accepts the same message (both verified).
        let lenient = create_atm_with_policy(
            vec![],
            UnpackPolicy {
                expected: vec![MessageWrappingType::SignedPlaintext],
                validate_addressing_consistency: false,
                max_signatures: 2,
                max_recipients: 2,
            },
        )
        .await;
        let (_msg, meta) = lenient
            .unpack(&signed)
            .await
            .expect("a cap of 2 accepts two signers");
        assert_eq!(meta.signers.len(), 2);
    }

    /// DoS guard: a JWE addressing more recipients than the policy allows is
    /// rejected before the recipient-matching loop, so an attacker cannot force
    /// unbounded parsing/allocation. The policy cap is the single effective
    /// bound — there is no separate absolute ceiling.
    #[tokio::test]
    async fn too_many_recipients_are_rejected() {
        let (sender_did, _sed, _sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let anon = anoncrypt(
            plaintext.as_bytes(),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        // Stuff duplicate recipient entries past the policy cap. The bound is
        // checked on the entry count before the match loop, so the duplicates
        // never need to be usable.
        let cap = super::DEFAULT_MAX_RECIPIENTS;
        let mut v: serde_json::Value = serde_json::from_str(&anon).unwrap();
        let entry = v["recipients"][0].clone();
        let recips = v["recipients"].as_array_mut().unwrap();
        while recips.len() <= cap {
            recips.push(entry.clone());
        }
        let stuffed = serde_json::to_string(&v).unwrap();

        let recipient = create_atm_with_policy(
            vec![rx],
            UnpackPolicy {
                expected: vec![MessageWrappingType::AnoncryptPlaintext],
                validate_addressing_consistency: false,
                max_signatures: 1,
                max_recipients: cap,
            },
        )
        .await;

        let err = recipient.unpack(&stuffed).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::UnexpectedEnvelope(m) if m.contains("policy maximum")),
            "too many recipients must be rejected on count, got: {err:?}"
        );
    }

    /// The `max_recipients` policy cap rejects a JWE addressing more recipients
    /// than allowed; raising the cap accepts and decrypts it.
    #[tokio::test]
    async fn max_recipients_policy_caps_count() {
        let (sender_did, _sed, _sx) = generate_peer_did_full();
        let (recipient_did, _red, rx) = generate_peer_did_full();

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        let anon = anoncrypt(
            plaintext.as_bytes(),
            &[(&format!("{recipient_did}#key-2"), &x25519_pub(&rx))],
        )
        .unwrap();

        // Duplicate the (valid) recipient entry so the JWE lists two recipients.
        let mut v: serde_json::Value = serde_json::from_str(&anon).unwrap();
        let entry = v["recipients"][0].clone();
        v["recipients"].as_array_mut().unwrap().push(entry);
        let two_recipients = serde_json::to_string(&v).unwrap();

        // A cap of 1 rejects the two-recipient message.
        let strict = create_atm_with_policy(
            vec![rx.clone()],
            UnpackPolicy {
                expected: vec![MessageWrappingType::AnoncryptPlaintext],
                validate_addressing_consistency: false,
                max_signatures: 1,
                max_recipients: 1,
            },
        )
        .await;
        let err = strict.unpack(&two_recipients).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::UnexpectedEnvelope(m) if m.contains("policy maximum")),
            "two recipients must exceed a max_recipients=1 policy, got: {err:?}"
        );

        // Raising the cap to 2 accepts and decrypts the same message.
        let lenient = create_atm_with_policy(
            vec![rx],
            UnpackPolicy {
                expected: vec![MessageWrappingType::AnoncryptPlaintext],
                validate_addressing_consistency: false,
                max_signatures: 1,
                max_recipients: 2,
            },
        )
        .await;
        let (_msg, meta) = lenient
            .unpack(&two_recipients)
            .await
            .expect("a cap of 2 accepts two recipients");
        assert_eq!(meta.wrapping, MessageWrappingType::AnoncryptPlaintext);
    }

    /// Per-message DID-resolution budget: a rejected frame cannot drive
    /// unbounded outbound resolution across forward hops. Each hop here is
    /// `sign(sign(forward(..)))` — two signer resolutions per hop — so with
    /// `max_signatures = 1` (budget `1 + MAX_CRYPTO_LAYERS + MAX_FORWARD_DEPTH =
    /// 13`) the chain is refused on the budget after ~7 hops, well within
    /// `MAX_FORWARD_DEPTH`, rather than resolving all 16 signer DIDs.
    #[tokio::test]
    async fn resolution_budget_caps_cross_hop_amplification() {
        let (signer_did, sed, _sx) = generate_peer_did_full();
        let sed_priv: [u8; 32] = sed.get_private_bytes().try_into().unwrap();
        let sign_kid = format!("{signer_did}#key-1");

        // One hop = sign(sign(forward(inner))): two JWS layers wrapping a
        // forward envelope, each layer a separate signer resolution.
        let hop = |inner: String| -> String {
            let forward = wrap_in_forward_json(&inner, None);
            let forward_json = serde_json::to_string(&forward).unwrap();
            let s1 = sign_multi(
                forward_json.as_bytes(),
                &[JwsSigner::Ed25519 {
                    kid: &sign_kid,
                    private: &sed_priv,
                }],
            )
            .unwrap();
            sign_multi(
                s1.as_bytes(),
                &[JwsSigner::Ed25519 {
                    kid: &sign_kid,
                    private: &sed_priv,
                }],
            )
            .unwrap()
        };

        // Final delivered payload wrapped in 8 double-signed forward hops.
        let mut current = build_plaintext(&signer_did, "did:example:recipient");
        for _ in 0..8 {
            current = hop(current);
        }

        let policy = UnpackPolicy {
            expected: vec![MessageWrappingType::Plaintext],
            validate_addressing_consistency: false,
            max_signatures: 1,
            max_recipients: 2,
        };
        let atm = create_atm_with_policy(vec![], policy).await;

        let err = atm.unpack(&current).await.unwrap_err();
        assert!(
            matches!(&err, ATMError::UnexpectedEnvelope(m) if m.contains("resolution budget")),
            "cross-hop resolution amplification must hit the per-message budget, got: {err:?}"
        );
    }

    /// EXPERIMENT (not committed): unpack Dart-generated messages for every
    /// IANA wrapping type. Requires files under /tmp/didcomm-interop produced
    /// by the Dart `tool/interop_gen.dart`. Run with:
    ///   cargo test -p affinidi-messaging-sdk dart_interop_unpack_all -- --nocapture --ignored
    #[tokio::test]
    #[ignore = "manual cross-impl interop experiment"]
    async fn dart_interop_unpack_all() {
        use std::fs;
        let dir = "/tmp/didcomm-interop";
        let keys: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(format!("{dir}/keys.json")).unwrap()).unwrap();
        let kid = keys["recipient_ka_kid"].as_str().unwrap();
        let jwk = &keys["recipient_private_jwk"];
        let secret = Secret::from_jwk_value(kid, jwk).expect("import recipient JWK");
        println!("imported recipient secret id={}", secret.id);

        // Cross-impl *crypto* interop: accept every wrapping so this exercises
        // decrypt/verify for all 7 IANA types (the secure default's wrapping
        // allow-list is covered by dedicated tests, not this experiment).
        let atm = create_atm_with_policy(
            vec![secret],
            UnpackPolicy {
                expected: vec![
                    MessageWrappingType::Plaintext,
                    MessageWrappingType::SignedPlaintext,
                    MessageWrappingType::AnoncryptPlaintext,
                    MessageWrappingType::AuthcryptPlaintext,
                    MessageWrappingType::AnoncryptSignPlaintext,
                    MessageWrappingType::AuthcryptSignPlaintext,
                    MessageWrappingType::AnoncryptAuthcryptPlaintext,
                ],
                validate_addressing_consistency: false,
                max_signatures: 5,
                max_recipients: 100,
            },
        )
        .await;

        let files = [
            "1_plaintext",
            "2_signed",
            "3_anoncrypt",
            "4_authcrypt",
            "5_anoncrypt_sign",
            "6_authcrypt_sign",
            "7_anoncrypt_authcrypt",
        ];
        let mut ok = 0;
        for f in files {
            let msg = fs::read_to_string(format!("{dir}/{f}.json")).unwrap();
            match atm.unpack(&msg).await {
                Ok((m, meta)) => {
                    ok += 1;
                    println!(
                        "OK   {f:22} wrapping={:?} enc={} auth={} non_repud={} anon_sender={} signers={:?} body={}",
                        meta.wrapping,
                        meta.encrypted,
                        meta.authenticated,
                        meta.non_repudiation,
                        meta.anonymous_sender,
                        meta.signers,
                        m.body,
                    );
                }
                Err(e) => println!("FAIL {f:22} {e}"),
            }
        }
        println!("=== {ok}/{} unpacked ===", files.len());
    }

    /// EXPERIMENT (not committed): Rust generates one DIDComm message per IANA
    /// wrapping type addressed to a Dart-generated recipient did:peer, for
    /// cross-validation by the Dart lib. Reads /tmp/didcomm-interop-rev/
    /// recipient.json (written by the Dart `tool/interop_rev.dart gen`) and
    /// writes the packed messages + sender_did back to the same directory.
    /// Run with:
    ///   cargo test -p affinidi-messaging-sdk rust_interop_generate_all -- --nocapture --ignored
    #[tokio::test]
    #[ignore = "manual cross-impl interop experiment"]
    async fn rust_interop_generate_all() {
        use affinidi_did_common::DocumentExt;
        use std::fs;

        let dir = "/tmp/didcomm-interop-rev";
        let recipient: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(format!("{dir}/recipient.json")).unwrap())
                .unwrap();
        let recipient_did = recipient["recipient_did"].as_str().unwrap().to_string();

        // Resolve the recipient's P-256 key-agreement key from its DID document.
        let recipient_doc = recipient_did.parse::<DID>().unwrap().resolve().unwrap();
        let recipient_kid = recipient_doc
            .find_key_agreement(None)
            .first()
            .copied()
            .expect("recipient has a key-agreement key")
            .to_string();
        let recipient_vm = recipient_doc
            .get_verification_method(&recipient_kid)
            .unwrap();
        let recipient_mb = recipient_vm
            .property_set
            .get("publicKeyMultibase")
            .unwrap()
            .as_str()
            .unwrap();
        let (codec, recipient_key_bytes) =
            affinidi_encoding::decode_multikey_with_codec(recipient_mb).unwrap();
        assert_eq!(
            codec,
            affinidi_encoding::P256_PUB,
            "recipient KA must be P-256"
        );
        let recipient_pub =
            PublicKeyAgreement::from_raw_bytes(Curve::P256, &recipient_key_bytes).unwrap();

        // Generate a P-256 sender did:peer: V (#key-1, ES256 signing) +
        // E (#key-2, ECDH key agreement).
        let v = Secret::generate_p256(Some("temp"), None).unwrap();
        let e = Secret::generate_p256(Some("temp"), None).unwrap();
        let keys = vec![
            PeerCreateKey::from_multibase(
                PeerKeyPurpose::Verification,
                v.get_public_keymultibase().unwrap(),
            ),
            PeerCreateKey::from_multibase(
                PeerKeyPurpose::Encryption,
                e.get_public_keymultibase().unwrap(),
            ),
        ];
        let (sender_did_parsed, _) = DID::generate_peer(&keys, None).unwrap();
        let sender_did = sender_did_parsed.to_string();
        let sign_kid = format!("{sender_did}#key-1");
        let skid = format!("{sender_did}#key-2");
        let sender_ka_priv =
            PrivateKeyAgreement::from_raw_bytes(Curve::P256, e.get_private_bytes()).unwrap();
        let sign_priv: [u8; 32] = v.get_private_bytes().try_into().unwrap();
        let signer = JwsSigner::P256 {
            kid: &sign_kid,
            private: &sign_priv,
        };

        let plaintext = build_plaintext(&sender_did, &recipient_did);
        // Anoncrypt is anonymous: the DIDComm spec (and the Dart lib) require
        // the inner plaintext `from` to be absent for a pure anoncrypt wrapping.
        let plaintext_anon = {
            let msg = DcMessage::build(
                "layered-1".to_string(),
                "example/v1".to_string(),
                json!({"hello": "layered"}),
            )
            .to(recipient_did.clone())
            .finalize();
            serde_json::to_string(&msg).unwrap()
        };
        let recips: &[(&str, &PublicKeyAgreement)] = &[(&recipient_kid, &recipient_pub)];

        let write = |name: &str, contents: &str| {
            fs::write(format!("{dir}/{name}.json"), contents).unwrap();
            println!("wrote {name}");
        };

        // 1. plaintext
        write("1_plaintext", &plaintext);
        // 2. signed(plaintext) — `sign_multi` now emits `kid` in both the
        // protected and the unprotected header, so the Dart lib (which reads
        // the unprotected `header.kid`) can attribute the signer with no
        // post-processing.
        let signed = sign_multi(plaintext.as_bytes(), &[signer]).unwrap();
        write("2_signed", &signed);
        // 3. anoncrypt(plaintext) — anonymous, so `from` is omitted.
        write(
            "3_anoncrypt",
            &anoncrypt(plaintext_anon.as_bytes(), recips).unwrap(),
        );
        // 4. authcrypt(plaintext)
        write(
            "4_authcrypt",
            &authcrypt(plaintext.as_bytes(), &skid, &sender_ka_priv, recips).unwrap(),
        );
        // 5. anoncrypt(sign(plaintext))
        write(
            "5_anoncrypt_sign",
            &anoncrypt(signed.as_bytes(), recips).unwrap(),
        );
        // 6. authcrypt(sign(plaintext))
        write(
            "6_authcrypt_sign",
            &authcrypt(signed.as_bytes(), &skid, &sender_ka_priv, recips).unwrap(),
        );
        // 7. anoncrypt(authcrypt(plaintext))
        let inner = authcrypt(plaintext.as_bytes(), &skid, &sender_ka_priv, recips).unwrap();
        write(
            "7_anoncrypt_authcrypt",
            &anoncrypt(inner.as_bytes(), recips).unwrap(),
        );

        fs::write(
            format!("{dir}/sender.json"),
            serde_json::to_string(&json!({"sender_did": sender_did})).unwrap(),
        )
        .unwrap();
        println!("sender_did={sender_did}");
        println!("recipient_kid={recipient_kid}");
        println!("GENERATE DONE");
    }
}
