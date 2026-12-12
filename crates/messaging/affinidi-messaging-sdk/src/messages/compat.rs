//! Compatibility types for the migration from `affinidi-messaging-didcomm` (legacy) to `affinidi-messaging-didcomm` (new).
//!
//! These types replicate the legacy API surface so that callers of the SDK
//! (e.g. WebSocket cache, protocol handlers) continue to work without changes.

/// Compatibility type matching the legacy `UnpackMetadata`.
///
/// The new `affinidi_messaging_didcomm` crate returns structured `UnpackResult` variants
/// instead of a flat metadata struct. This shim is populated from those variants
/// so that existing SDK callers can keep working.
///
/// **Sealed (`#[non_exhaustive]`).** This is a *returned* value — the SDK
/// constructs it, downstream code only reads its (public) fields — so it is
/// sealed to allow future fields to be added without a breaking change.
/// External crates cannot build it with a struct literal; workspace crates that
/// do produce it (the mediator's `didcomm_compat`) use `UnpackMetadata::default()`
/// followed by field assignment.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct UnpackMetadata {
    pub encrypted: bool,
    pub authenticated: bool,
    pub non_repudiation: bool,
    pub anonymous_sender: bool,
    pub re_wrapped_in_forward: bool,
    pub encrypted_from_kid: Option<String>,
    pub encrypted_to_kids: Vec<String>,
    pub sign_from: Option<String>,
    /// SHA-256 hash of the packed message (computed by the SDK before unpacking)
    pub sha256_hash: String,
    /// The classified envelope wrapping type of the unpacked message
    /// (authcrypt / anoncrypt / signed / layered combinations). Populated by
    /// `unpack`; defaults to [`MessageWrappingType::Plaintext`].
    #[serde(default)]
    pub wrapping: crate::messages::wrapping::MessageWrappingType,
    /// Every verified signer `kid` found across all JWS signature layers
    /// (a signed message may carry multiple signatures). Empty for unsigned
    /// messages.
    #[serde(default)]
    pub signers: Vec<String>,
    /// Signer `kid`s whose signature could **not** be verified (missing `kid`,
    /// unresolvable signer DID, unsupported curve, or an invalid signature),
    /// recorded only when [`crate::config::ATMConfig::allow_invalid_signatures`]
    /// tolerated them instead of failing the unpack. Empty in the default
    /// (strict) mode. The authoritative (`from`-matching) signature is never
    /// here when addressing consistency is enforced: it must verify.
    #[serde(default)]
    pub unverified_signers: Vec<String>,
    /// `true` when every encryption layer of the message used the opt-in
    /// hybrid post-quantum envelope (`ECDH-1PU+MLKEM{768,1024}+A256KW` or
    /// `ECDH-ES+MLKEM{768,1024}+A256KW`). `false` for unencrypted messages and for
    /// standard DIDComm v2.1 encryption.
    #[serde(default)]
    pub post_quantum: bool,
}

/// Compatibility type for the legacy `PackEncryptedMetadata`.
///
/// Most callers discard this value; it exists only to keep return signatures compatible.
#[derive(Debug, Default, Clone)]
pub struct PackEncryptedMetadata {
    pub from_kid: Option<String>,
    pub sign_by_kid: Option<String>,
    pub to_kids: Vec<String>,
}
