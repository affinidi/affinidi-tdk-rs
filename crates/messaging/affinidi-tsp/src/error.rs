use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TspError {
    #[error("HPKE error: {0}")]
    Hpke(String),

    /// A libsodium sealed box failed to seal or open (Rev 3 §8.3).
    ///
    /// Kept apart from [`TspError::Hpke`] because the two schemes fail for
    /// different reasons and an operator reading a log needs to know which one
    /// a peer was using — the ciphertext code says which, and this preserves it.
    #[error("sealed box error: {0}")]
    SealedBox(String),

    #[error("signing error: {0}")]
    Signing(String),

    #[error("verification failed: {0}")]
    Verification(String),

    #[error("invalid message: {0}")]
    InvalidMessage(String),

    /// The message was well-formed and authentic but is being discarded by a
    /// protocol rule — no relationship with the sender, a cancellation naming a
    /// relationship we do not hold, or a losing side of the invite race.
    ///
    /// Rev 3 §3.7 requires a receiver to discard silently and send nothing in
    /// response, so a caller must not turn this into a distinguishable answer:
    /// any response tells whoever sent it which check failed.
    #[error("message discarded: {0}")]
    Discarded(String),

    /// The bytes are not a TSP message at all — no `-E` frame, or no `YTSP`
    /// genus code. Kept distinct from [`TspError::VersionMismatch`], which
    /// means "TSP, but a version this build cannot process" (Rev 3 §9.1).
    #[error("not a TSP message: {0}")]
    NotTsp(String),

    /// A well-formed TSP message whose MAJOR version this build cannot
    /// process. MINOR and PATCH differences are carried, not rejected.
    #[error("unsupported TSP major version {found} (this build speaks {supported})")]
    VersionMismatch { found: u16, supported: u16 },

    /// A TSP message whose version names a different revision, and which then
    /// failed to parse — including a draft (`0.x`) message refused on MAJOR,
    /// which is carried as the `source` [`TspError::VersionMismatch`].
    ///
    /// §9.1 uses MINOR to track the CESR code table a revision pins, so a
    /// differing MINOR means the frame was built against a table this build does
    /// not have — which is very likely why the parse failed. It is not certain,
    /// so this is raised only once parsing has actually failed, and it carries
    /// the underlying error rather than replacing it.
    ///
    /// Worth the extra variant because of how the failure presents otherwise. A
    /// Rev 2 frame reaches a Rev 3 build with a version marker that passes, both
    /// VIDs parsing cleanly, and dies at the ciphertext selector — "missing F
    /// ciphertext field", which points an implementer at the crypto layer for a
    /// problem that is nothing of the sort.
    #[error(
        "TSP revision mismatch: message is {found_major}.{found_minor}, this build speaks {supported_major}.{supported_minor} ({source})"
    )]
    RevisionMismatch {
        found_major: u16,
        found_minor: u16,
        supported_major: u16,
        supported_minor: u16,
        source: Box<TspError>,
    },

    #[error("VID error: {0}")]
    Vid(String),

    /// A message refused because its receiver requires post-quantum protection
    /// (cryptographic posture `pq`, `vta/dids/_shared/0.5` §21.5 and §21.6) and
    /// the message is not protected that way: sealed or signed classically.
    #[error("post-quantum protection required: {0}")]
    PqRequired(String),

    #[error("VID not found: {0}")]
    VidNotFound(String),

    #[error("relationship error: {0}")]
    Relationship(String),

    #[error("no encryption key available for VID: {0}")]
    NoEncryptionKey(String),

    #[error("no signing key available for VID: {0}")]
    NoSigningKey(String),

    #[error("store error: {0}")]
    Store(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("DID resolution error: {0}")]
    DidResolution(String),

    /// The sender's key state could not be confirmed, for a reason that may
    /// clear: a refresh of it failed, is in flight, or is rate-limited after
    /// one failed (Rev 3 §7.4.2). Not a property of the message — the same
    /// bytes may verify once a refresh succeeds — so a receiver that can
    /// leave the message queued should, rather than discard it.
    ///
    /// `verification` is the verification failure that prompted the refresh,
    /// when there was one (a message that did not verify against the cached
    /// key state, inside a relationship). Only [`crate::receive::receive`]
    /// returns this; [`crate::TspAgent::receive`] reports it as before
    /// ([`TspError::Discarded`], or the verification failure).
    #[error("key state not confirmed: {reason}")]
    KeyStateUnconfirmed {
        reason: String,
        verification: Option<Box<TspError>>,
    },
}

impl TspError {
    /// Is this a failure that may clear if the same message is received again
    /// later ([`TspError::KeyStateUnconfirmed`])?
    pub fn is_transient(&self) -> bool {
        matches!(self, TspError::KeyStateUnconfirmed { .. })
    }

    /// Whether a signature, or a digest, did not verify.
    pub(crate) fn is_verification(&self) -> bool {
        match self {
            TspError::Verification(_) => true,
            TspError::RevisionMismatch { source, .. } => source.is_verification(),
            _ => false,
        }
    }
}
