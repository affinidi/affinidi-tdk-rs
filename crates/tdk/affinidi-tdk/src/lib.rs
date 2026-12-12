/*!
 * Affinidi Trust Development Kit
 *
 * Umbrella crate that wires together [`affinidi_tdk_common::TDKSharedState`]
 * (DID resolver, secrets resolver, HTTPS client, authentication cache) with
 * the optional Affinidi Messaging SDK ([`messaging::ATM`]) and Meeting Place
 * client (`meeting_place::MeetingPlace`, behind the non-default
 * `meeting-place` feature).
 *
 * Construct with [`TDK::new`]; the heavy lifting is delegated to
 * [`TDKSharedState::new`].
 */

#![forbid(unsafe_code)]

#[cfg(feature = "data-integrity")]
use affinidi_data_integrity::{
    DataIntegrityError, DataIntegrityProof, VerifyOptions, verification_proof::VerificationProof,
};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
#[cfg(feature = "messaging")]
use affinidi_messaging_sdk::{ATM, config::ATMConfigBuilder};
use affinidi_tdk_common::{
    TDKSharedState, config::TDKConfig, errors::Result, profiles::TDKProfile,
};
#[cfg(feature = "data-integrity")]
use serde::Serialize;
use std::sync::Arc;

pub mod dids;

// Re-exports for application convenience.
#[cfg(feature = "meeting-place")]
pub use affinidi_meeting_place as meeting_place;

pub use affinidi_messaging_didcomm as didcomm;
#[cfg(feature = "messaging")]
pub use affinidi_messaging_sdk as messaging;

#[cfg(feature = "data-integrity")]
pub use affinidi_data_integrity as data_integrity;

// ── Credentials ──────────────────────────────────────────────────────────
#[cfg(feature = "mdoc")]
pub use affinidi_mdoc as mdoc;
#[cfg(feature = "sd-jwt")]
pub use affinidi_sd_jwt as sd_jwt;
// SD-JWT VC merged into affinidi-vc; re-export the module from its new home so
// the `affinidi_tdk::sd_jwt_vc` path is unchanged for facade users.
#[cfg(feature = "status-list")]
pub use affinidi_status_list as status_list;
#[cfg(feature = "vc")]
pub use affinidi_vc as vc;
#[cfg(feature = "sd-jwt-vc")]
pub use affinidi_vc::sd_jwt_vc;

// ── Protocols ────────────────────────────────────────────────────────────
#[cfg(feature = "oid4vc-core")]
pub use affinidi_oid4vc_core as oid4vc_core;
#[cfg(feature = "openid4vci")]
pub use affinidi_openid4vci as openid4vci;
#[cfg(feature = "openid4vp")]
pub use affinidi_openid4vp as openid4vp;
#[cfg(feature = "siopv2")]
pub use affinidi_siopv2 as siopv2;

// ── DID methods ──────────────────────────────────────────────────────────
#[cfg(feature = "did-web")]
pub use affinidi_did_web as did_web;
#[cfg(feature = "did-webs")]
pub use affinidi_did_webs as did_webs;
#[cfg(feature = "did-ebsi")]
pub use did_ebsi;
#[cfg(feature = "did-scid")]
pub use did_scid;

// ── Trust + TSP ──────────────────────────────────────────────────────────
#[cfg(feature = "trust")]
pub use affinidi_trust_lists as trust_lists;
#[cfg(feature = "tsp")]
pub use affinidi_tsp as tsp;

pub use affinidi_crypto;
pub use affinidi_did_authentication as did_authentication;
pub use affinidi_did_common as did_common;
pub use affinidi_did_resolver_cache_sdk as did_resolver;
pub use affinidi_secrets_resolver as secrets_resolver;
pub use affinidi_tdk_common as common;

/// TDK instance — a thin orchestrator over [`TDKSharedState`] plus optional
/// messaging and meeting-place clients.
///
/// Cloning is cheap; the inner shared state is `Arc`-backed.
#[derive(Clone)]
pub struct TDK {
    inner: Arc<TDKSharedState>,
    #[cfg(feature = "messaging")]
    pub atm: Option<ATM>,
    #[cfg(feature = "meeting-place")]
    pub meeting_place: Option<meeting_place::MeetingPlace>,
}

impl TDK {
    /// Build a new `TDK` from the supplied configuration.
    ///
    /// Delegates state construction to [`TDKSharedState::new`] (which loads
    /// the on-disk environment when `config.load_environment()` is `true`),
    /// then loads each profile's secrets into the shared resolver and
    /// optionally instantiates [`ATM`] when `config.use_atm()` is set.
    ///
    /// Pass `Some(atm)` to bring a pre-built `ATM` instance (the config's
    /// `use_atm` is still honoured — it gates whether `atm` is retained at
    /// all). Pass `None` to let `TDK` construct one for you.
    pub async fn new(
        config: TDKConfig,
        #[cfg(feature = "messaging")] atm: Option<ATM>,
    ) -> Result<Self> {
        let shared = Arc::new(TDKSharedState::new(config).await?);

        // Hand each environment profile's secrets to the shared resolver so
        // signing/auth flows can find them. The environment retains the
        // canonical copy on disk; this is the in-memory load step.
        for profile in shared.environment().profiles().values() {
            shared.add_profile(profile).await;
        }

        #[cfg(feature = "messaging")]
        let atm = if shared.config().use_atm() {
            Some(match atm {
                Some(atm) => atm,
                None => ATM::new(ATMConfigBuilder::default().build()?, shared.clone()).await?,
            })
        } else {
            None
        };

        Ok(TDK {
            inner: shared,
            #[cfg(feature = "messaging")]
            atm,
            #[cfg(feature = "meeting-place")]
            meeting_place: None,
        })
    }

    /// Shared state handle. Cheap to clone.
    pub fn get_shared_state(&self) -> Arc<TDKSharedState> {
        self.inner.clone()
    }

    /// Borrow the shared state without bumping its refcount.
    pub fn shared(&self) -> &TDKSharedState {
        &self.inner
    }

    /// Add a [`TDKProfile`]'s secrets to the shared resolver. Convenience
    /// passthrough to [`TDKSharedState::add_profile`].
    pub async fn add_profile(&self, profile: &TDKProfile) {
        self.inner.add_profile(profile).await;
    }

    /// Borrow the shared DID resolver.
    pub fn did_resolver(&self) -> &DIDCacheClient {
        self.inner.did_resolver()
    }

    /// Verify a Data Integrity proof, resolving the public key from the
    /// `proof.verification_method` DID URL.
    ///
    /// The verification method must be listed in the resolved DID Document
    /// under the verification relationship the proof's `proofPurpose` names:
    /// `assertionMethod`, `authentication`, `capabilityInvocation` or
    /// `capabilityDelegation`. A key the controller listed only under another
    /// relationship is refused, and so is any other `proofPurpose`,
    /// `keyAgreement` included. A caller that expects one purpose, such as
    /// `assertionMethod` for a credential, should use
    /// [`TDK::verify_data_for_purpose`], which also refuses a proof made for
    /// a different purpose.
    ///
    /// If you already hold the public key bytes, prefer
    /// [`DataIntegrityProof::verify_with_public_key`] to skip the resolver
    /// hop. The `context` argument, when set, is checked against the proof's
    /// `@context` array.
    ///
    /// `signed_doc` must already have its `proof` field stripped — the proof
    /// is supplied separately.
    #[cfg(feature = "data-integrity")]
    pub async fn verify_data<S>(
        &self,
        signed_doc: &S,
        context: Option<Vec<String>>,
        proof: &DataIntegrityProof,
    ) -> Result<VerificationProof>
    where
        S: Serialize,
    {
        use affinidi_did_common::document::{DocumentExt, absolutize_reference};
        use affinidi_did_common::scid::same_reference;
        use affinidi_tdk_common::errors::TDKError;

        let (did, _) = proof.verification_method.split_once('#').ok_or_else(|| {
            TDKError::DataIntegrity(DataIntegrityError::MalformedProof(
                "Invalid proof:verificationMethod. Must be DID#key-id format".to_string(),
            ))
        })?;

        let resolved = self.inner.did_resolver().resolve(did).await?;
        let vm = resolved
            .doc
            .get_verification_method(&proof.verification_method)
            .ok_or_else(|| {
                TDKError::DataIntegrity(DataIntegrityError::MalformedProof(format!(
                    "Couldn't find key-id ({}) in resolved DID Document",
                    proof.verification_method
                )))
            })?;

        // The controller authorises a key for a purpose by listing it under
        // that verification relationship. A key listed only for
        // authentication cannot make an assertion, and keyAgreement, or a
        // purpose that names no relationship here, authorises no proof.
        let relationship = match proof.proof_purpose.as_str() {
            "assertionMethod" => &resolved.doc.assertion_method,
            "authentication" => &resolved.doc.authentication,
            "capabilityInvocation" => &resolved.doc.capability_invocation,
            "capabilityDelegation" => &resolved.doc.capability_delegation,
            other => {
                return Err(TDKError::DataIntegrity(DataIntegrityError::Conformance(
                    format!("proofPurpose {other} names no relationship a proof can be made under"),
                )));
            }
        };
        // DID Core lets a relationship refer to its method by a relative DID
        // URL (`#key-1`). Not every resolver makes those absolute (did:webvh
        // documents are deserialized as published), so resolve one against
        // the DID before comparing, or a correctly listed key is refused.
        let listed = |reference: &str| {
            same_reference(reference, &proof.verification_method)
                || absolutize_reference(reference, did)
                    .is_some_and(|absolute| same_reference(&absolute, &proof.verification_method))
        };
        if !relationship.iter().any(|entry| listed(entry.get_id())) {
            return Err(TDKError::DataIntegrity(DataIntegrityError::Conformance(
                format!(
                    "{} is not listed under {} in the resolved DID Document",
                    proof.verification_method, proof.proof_purpose
                ),
            )));
        }

        let public_bytes =
            vm.get_public_key_bytes()
                .map_err(|e| DataIntegrityError::InvalidPublicKey {
                    codec: None,
                    len: 0,
                    reason: format!("Failed to get public key bytes from verification method: {e}"),
                })?;

        let mut options = VerifyOptions::new();
        if let Some(ctx) = context {
            options = options.with_expected_context(ctx);
        }
        proof
            .verify_with_public_key(signed_doc, public_bytes.as_slice(), options)
            .map_err(TDKError::DataIntegrity)?;

        Ok(VerificationProof {
            verified: true,
            verified_document: None,
        })
    }

    /// Verify a Data Integrity proof that must have been made for
    /// `expected_purpose`, such as `"assertionMethod"` for a credential or
    /// `"authentication"` for a presentation.
    ///
    /// A proof whose `proofPurpose` is anything else is refused before any
    /// DID is resolved. Otherwise this is [`TDK::verify_data`], so the key
    /// must also be listed under that relationship in the resolved DID
    /// Document.
    #[cfg(feature = "data-integrity")]
    pub async fn verify_data_for_purpose<S>(
        &self,
        signed_doc: &S,
        context: Option<Vec<String>>,
        proof: &DataIntegrityProof,
        expected_purpose: &str,
    ) -> Result<VerificationProof>
    where
        S: Serialize,
    {
        use affinidi_tdk_common::errors::TDKError;

        if proof.proof_purpose != expected_purpose {
            return Err(TDKError::DataIntegrity(DataIntegrityError::Conformance(
                format!(
                    "proofPurpose is {}, expected {expected_purpose}",
                    proof.proof_purpose
                ),
            )));
        }
        self.verify_data(signed_doc, context, proof).await
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "data-integrity")]
    mod data_integrity {
        use std::collections::HashMap;

        use affinidi_data_integrity::{DataIntegrityError, crypto_suites::CryptoSuite};
        use affinidi_tdk_common::{config::TDKConfig, errors::TDKError};

        use crate::{DataIntegrityProof, TDK};

        async fn tdk() -> TDK {
            TDK::new(
                TDKConfig::headless().expect("config builds"),
                #[cfg(feature = "messaging")]
                None,
            )
            .await
            .expect("tdk builds")
        }

        fn proof_with_vm(verification_method: &str) -> DataIntegrityProof {
            DataIntegrityProof::new(
                CryptoSuite::EddsaJcs2022,
                verification_method.to_string(),
                "assertionMethod".to_string(),
                Some(
                    "z2RPk8MWLoULfcbtpULoEsgfDsaAvyfD1PvQC2v3BjqqNtzGu8YJ4Nxq8CmJCZpPqA49uJhkxmxSztUQhBxqnVrYj"
                        .to_string(),
                ),
                Some("2025-01-01T00:00:00Z".to_string()),
                None,
            )
        }

        #[tokio::test]
        async fn verify_rejects_vm_without_fragment() {
            let proof = proof_with_vm("test");
            let result = tdk()
                .await
                .verify_data(&HashMap::<String, String>::new(), None, &proof)
                .await;
            match result {
                Err(TDKError::DataIntegrity(DataIntegrityError::MalformedProof(txt))) => {
                    assert_eq!(
                        txt,
                        "Invalid proof:verificationMethod. Must be DID#key-id format"
                    );
                }
                other => panic!("expected MalformedProof, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn verify_rejects_did_without_fragment_separator() {
            let proof = proof_with_vm("did:key:not_a_key");
            let result = tdk()
                .await
                .verify_data(&HashMap::<String, String>::new(), None, &proof)
                .await;
            match result {
                Err(TDKError::DataIntegrity(DataIntegrityError::MalformedProof(txt))) => {
                    assert_eq!(
                        txt,
                        "Invalid proof:verificationMethod. Must be DID#key-id format"
                    );
                }
                other => panic!("expected MalformedProof, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn verify_propagates_resolver_error_on_invalid_did() {
            let proof = proof_with_vm("did:key:test#test");
            let result = tdk()
                .await
                .verify_data(&HashMap::<String, String>::new(), None, &proof)
                .await;
            assert!(
                matches!(result, Err(TDKError::DIDResolver(_))),
                "expected DIDResolver error, got {result:?}"
            );
        }

        /// A key may only make a proof for a purpose its controller listed it
        /// under. These sign real proofs with `key-1` of `did:example:alice`,
        /// whose DID Document lists that key under the given relationships.
        mod proof_purpose {
            use affinidi_data_integrity::{DataIntegrityError, SignOptions};
            use affinidi_did_common::Document;
            use affinidi_secrets_resolver::secrets::Secret;
            use affinidi_tdk_common::errors::TDKError;
            use serde_json::{Value, json};

            use super::tdk;
            use crate::{DataIntegrityProof, TDK};

            const ALICE: &str = "did:example:alice";
            const KEY: &str = "did:example:alice#key-1";

            /// A TDK whose resolver holds Alice's DID Document, with `key-1`
            /// listed under exactly `relationships`, and the secret of `key-1`.
            async fn alice(relationships: &[&str]) -> (TDK, Secret) {
                alice_listing(relationships, KEY).await
            }

            /// As [`alice`], listing `key-1` under each relationship as
            /// `reference` (absolute, or a relative DID URL such as `#key-1`).
            async fn alice_listing(relationships: &[&str], reference: &str) -> (TDK, Secret) {
                let tdk = tdk().await;
                let secret = Secret::generate_ed25519(Some(KEY), Some(&[7u8; 32]));
                let mut doc = json!({
                    "@context": ["https://www.w3.org/ns/did/v1"],
                    "id": ALICE,
                    "verificationMethod": [{
                        "id": KEY,
                        "type": "Multikey",
                        "controller": ALICE,
                        "publicKeyMultibase": secret.get_public_keymultibase().expect("multibase key"),
                    }],
                });
                for relationship in relationships {
                    doc[*relationship] = json!([reference]);
                }
                let doc: Document = serde_json::from_value(doc).expect("DID Document");
                let mut resolver = tdk.did_resolver().clone();
                resolver.add_did_document(ALICE, doc).await;
                (tdk, secret)
            }

            async fn signed(secret: &Secret, purpose: &str) -> (Value, DataIntegrityProof) {
                let doc = json!({ "claim": "Alice holds a membership credential" });
                let proof = DataIntegrityProof::sign(
                    &doc,
                    secret,
                    SignOptions::new().with_proof_purpose(purpose),
                )
                .await
                .expect("signs");
                (doc, proof)
            }

            fn assert_refused<T: std::fmt::Debug>(result: crate::Result<T>, wanted: &str) {
                match result {
                    Err(TDKError::DataIntegrity(DataIntegrityError::Conformance(reason))) => {
                        assert!(reason.contains(wanted), "unexpected reason: {reason}");
                    }
                    other => panic!("expected a Conformance refusal, got {other:?}"),
                }
            }

            #[tokio::test]
            async fn a_key_listed_for_the_purpose_verifies() {
                let (tdk, secret) = alice(&["assertionMethod"]).await;
                let (doc, proof) = signed(&secret, "assertionMethod").await;
                let verified = tdk.verify_data(&doc, None, &proof).await.expect("verifies");
                assert!(verified.verified);
            }

            /// A relationship may name its method by a relative DID URL, and
            /// not every resolver makes it absolute (did:webvh documents are
            /// deserialized as published).
            #[tokio::test]
            async fn a_key_listed_by_a_relative_reference_verifies() {
                for reference in ["#key-1", "key-1"] {
                    let (tdk, secret) = alice_listing(&["assertionMethod"], reference).await;
                    let (doc, proof) = signed(&secret, "assertionMethod").await;
                    tdk.verify_data(&doc, None, &proof)
                        .await
                        .unwrap_or_else(|e| panic!("{reference}: {e:?}"));
                }
                let (tdk, secret) = alice_listing(&["authentication"], "#key-1").await;
                let (doc, proof) = signed(&secret, "assertionMethod").await;
                assert_refused(
                    tdk.verify_data(&doc, None, &proof).await,
                    "is not listed under assertionMethod",
                );
            }

            #[tokio::test]
            async fn a_key_listed_only_for_authentication_cannot_make_an_assertion() {
                let (tdk, secret) = alice(&["authentication"]).await;
                let (doc, proof) = signed(&secret, "assertionMethod").await;
                assert_refused(
                    tdk.verify_data(&doc, None, &proof).await,
                    "is not listed under assertionMethod",
                );
            }

            #[tokio::test]
            async fn key_agreement_and_unknown_purposes_authorise_no_proof() {
                let all = [
                    "authentication",
                    "assertionMethod",
                    "keyAgreement",
                    "capabilityInvocation",
                    "capabilityDelegation",
                ];
                let (tdk, secret) = alice(&all).await;
                for purpose in ["keyAgreement", "contentSigning"] {
                    let (doc, proof) = signed(&secret, purpose).await;
                    assert_refused(
                        tdk.verify_data(&doc, None, &proof).await,
                        "names no relationship",
                    );
                }
            }

            #[tokio::test]
            async fn each_signing_relationship_authorises_its_own_purpose() {
                for purpose in [
                    "authentication",
                    "assertionMethod",
                    "capabilityInvocation",
                    "capabilityDelegation",
                ] {
                    let (tdk, secret) = alice(&[purpose]).await;
                    let (doc, proof) = signed(&secret, purpose).await;
                    tdk.verify_data(&doc, None, &proof)
                        .await
                        .unwrap_or_else(|e| panic!("{purpose}: {e:?}"));
                }
            }

            #[tokio::test]
            async fn verify_data_for_purpose_refuses_a_proof_made_for_another_purpose() {
                let (tdk, secret) = alice(&["authentication", "assertionMethod"]).await;
                let (doc, proof) = signed(&secret, "authentication").await;
                assert_refused(
                    tdk.verify_data_for_purpose(&doc, None, &proof, "assertionMethod")
                        .await,
                    "expected assertionMethod",
                );
                let verified = tdk
                    .verify_data_for_purpose(&doc, None, &proof, "authentication")
                    .await
                    .expect("verifies for its own purpose");
                assert!(verified.verified);
            }

            #[tokio::test]
            async fn verify_data_for_purpose_still_needs_the_key_listed() {
                let (tdk, secret) = alice(&["authentication"]).await;
                let (doc, proof) = signed(&secret, "assertionMethod").await;
                assert_refused(
                    tdk.verify_data_for_purpose(&doc, None, &proof, "assertionMethod")
                        .await,
                    "is not listed under assertionMethod",
                );
            }
        }
    }
}
