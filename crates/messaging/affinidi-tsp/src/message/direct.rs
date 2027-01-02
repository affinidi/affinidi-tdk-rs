//! TSP direct mode messaging — seal, sign, and CESR-encode a message.
//!
//! Direct mode is the simplest TSP message mode: one sender, one receiver, no
//! intermediaries. The message is HPKE-Base sealed and then signed with the
//! sender's Ed25519 key, per spec Rev 3.
//!
//! Wire format:
//! ```text
//! -E<count>                       one frame; count covers everything below
//!   YTSP <version>                  `YTSP-BAA`
//!   <var-data B> sender-VID
//!   <var-data B> receiver-VID       `4BAA` when absent
//!   <var-data F> enc ‖ ct         HPKE-Base ciphertext, AEAD tag inside ct
//! -C23 -K22 B0 sig(64)            indexed Ed25519 signature over the above
//! ```
//!
//! The encrypted plaintext is itself a CESR payload frame, and every layout has
//! the same shape: type code, ESSR sender VID, type-specific fields, padding
//! last (§9.2). For a generic message:
//! ```text
//! -Z<count> XSCS <var-data B> sender-VID <var-data B> pad -A<n> <var-data B> body
//! ```
//!
//! # What Rev 3 changed here
//!
//! * **HPKE-Base, not HPKE-Auth.** The sender's KEM key no longer participates,
//!   so packing and unpacking take one fewer secret than they did.
//! * **The crypto binding moved.** Rev 2 passed the envelope as HPKE `info` with
//!   an empty AAD. Rev 3 passes `TSP_Version ‖ VID_sndr ‖ VID_rcvr` as real AAD
//!   and the fixed code `YTSP-` as `info`. The AAD is what carries the ESSR
//!   sender binding now that the KEM does not.
//! * **`TSP_Digest` is on the wire.** Rev 2 correlated relationships on a hash
//!   of the payload frame that was never transmitted, so a receiver could not
//!   check it. Rev 3 embeds a self-addressing digest in the payload and the
//!   receiver recomputes it. See [`derive_said`].
//! * **The `-E` count covers the ciphertext**, so the frame is finalized after
//!   sealing rather than built before it.

use crate::crypto::{hpke, signing};
use crate::error::TspError;
use crate::message::MessageType;
use crate::message::control::{ControlMessage, ControlType, DIGEST_LEN, NONCE_LEN, Referral};
use crate::message::envelope::{self, Envelope};
use crate::message::wire;

/// Maximum allowed ciphertext size, kept in lock-step with the variable-data
/// field cap. The ciphertext is itself an `F` variable-data field, so this
/// matches what the wire layer accepts.
const MAX_MESSAGE_SIZE: usize = crate::message::wire::MAX_FIELD_SIZE;

/// X25519 encapsulated-key length, which prefixes the ciphertext.
const ENC_LEN: usize = 32;
/// ChaCha20Poly1305 authentication tag length.
const TAG_LEN: usize = 16;
/// Ed25519 signature length.
const SIG_LEN: usize = 64;

/// Length of a CESR-encoded SHA-256 digest: the one-character `I` code plus 32
/// bytes. This is the width the SAID dummy occupies during derivation.
const ENCODED_DIGEST_LEN: usize = 33;

/// The dummy byte the SAID derivation writes into the digest's own slot
/// (Rev 3 §7.2.1). `0x23` is `#`.
const SAID_DUMMY: u8 = 0x23;

/// Index of the signing key within the VID's key list, carried in the indexed
/// signature code `B#`. Every VID this crate produces has a single signing key,
/// so the index is always 0; multi-key VIDs are a VID-type concern.
const SIG_INDEX: u8 = 0;

/// Encoded length of an empty padding field, `4BAA`: a three-byte header and no
/// data.
const EMPTY_PADDING_FIELD_LEN: usize = 3;

/// Quadlet count of the `-K` indexed-signature group: one 66-byte signature.
const SIG_GROUP_QUADLETS: u32 = 22;
/// Quadlet count of the `-C` attachment group: the `-K` header plus its content.
const ATTACH_GROUP_QUADLETS: u32 = SIG_GROUP_QUADLETS + 1;

/// A packed (sealed + signed) TSP direct message ready for transport.
#[derive(Debug, Clone)]
pub struct PackedMessage {
    /// The raw wire-format bytes.
    pub bytes: Vec<u8>,
    /// The relationship thread id.
    ///
    /// For a control message this is the Rev 3 `TSP_Digest` — for an invite or
    /// an accept, the self-addressing digest embedded in and transmitted with
    /// the message; for a cancel, the digest of the relationship-forming
    /// message it names. For every other message type there is no digest field
    /// on the wire and this is a local `SHA256` of the plaintext payload frame,
    /// useful for correlation but never transmitted or checked.
    pub thread_digest: [u8; DIGEST_LEN],
}

/// Result of unpacking a TSP message.
#[derive(Debug, Clone)]
pub struct UnpackedMessage {
    /// The decrypted payload. For Direct/Control this is the message body; for
    /// Nested it is the opaque inner packed message; for Routed it is the opaque
    /// inner message (the route travels in [`UnpackedMessage::hops`]).
    pub payload: Vec<u8>,
    /// The remaining hop list for a Routed message (empty for Direct, Nested and
    /// Control).
    pub hops: Vec<String>,
    /// The sender's VID.
    pub sender: String,
    /// The receiver's VID.
    pub receiver: String,
    /// The message type, recovered from the encrypted payload frame.
    pub message_type: MessageType,
    /// The relationship thread id — see [`PackedMessage::thread_digest`]. For an
    /// invite or an accept this value has been recomputed from the received
    /// bytes and checked against the digest the sender embedded.
    pub thread_digest: [u8; DIGEST_LEN],
    /// For a [`MessageType::Control`] message, the decoded control payload
    /// (invite / accept / cancel). `None` for all other message types.
    pub control: Option<ControlMessage>,
    /// Whether the payload arrived encrypted.
    ///
    /// Rev 3 §3.5 makes a message "entirely confidential, or entirely
    /// non-confidential (signed only), but never mixed", so this is a property
    /// of the whole message rather than of any field. A receiver that acts on a
    /// payload without checking it cannot tell one the sender protected from
    /// one the sender published — both are equally authentic, and only one is
    /// private.
    pub confidential: bool,
}

/// Payload-type markers (Rev 3 §9.2).
mod payload_marker {
    /// Generic upper-layer message (Direct).
    pub const DIRECT: [u8; 3] = crate::message::wire::XSCS;
    /// Hop-carrying payload (Nested when the hop list is empty, Routed when not).
    pub const HOP: [u8; 3] = crate::message::wire::XHOP;
    /// Relationship-forming invite.
    pub const INVITE: [u8; 3] = crate::message::wire::XRFI;
    /// Relationship-forming accept.
    pub const ACCEPT: [u8; 3] = crate::message::wire::XRFA;
    /// Relationship cancel.
    pub const CANCEL: [u8; 3] = crate::message::wire::XRFD;
    /// Generic control payload for the layer above TSP.
    pub const GENERIC_CONTROL: [u8; 3] = crate::message::wire::XCTL;
    /// Padding-only message.
    pub const PADDING_ONLY: [u8; 3] = crate::message::wire::XPAD;
}

/// Encode a digest as a CESR fixed-data field under the scheme's code — `I` for
/// SHA-256 under HPKE-Base, `F` for Blake2b-256 under the sealed box.
fn encode_digest(scheme: PkaeScheme, digest: &[u8; DIGEST_LEN], out: &mut Vec<u8>) {
    wire::encode_fixed_data(scheme.digest_code(), digest, out);
}

/// Decode a digest field, requiring the code the scheme in use calls for.
///
/// Both digests are 32 bytes, so the code is the only thing separating them. A
/// mismatch is refused here rather than at the digest comparison further on,
/// where it would read as a tampered message rather than as the wrong scheme.
fn decode_digest(
    scheme: PkaeScheme,
    frame: &[u8],
    pos: &mut usize,
) -> Result<[u8; DIGEST_LEN], TspError> {
    wire::decode_fixed_data::<DIGEST_LEN>(scheme.digest_code(), frame, pos).ok_or_else(|| {
        TspError::InvalidMessage(format!(
            "missing digest field, or one not coded for {scheme:?}"
        ))
    })
}

/// Encode the ESSR sender-VID payload field.
///
/// 1.0 requires it in every confidential payload, under HPKE-Base as under the
/// sealed box (§3.2, §3.7 step 7), and a receiver MUST check it against the
/// envelope. Rev 3 let HPKE-Base write the NULL VID instead, since the AAD
/// already binds the sender; we carried it anyway, so the rule changed the
/// receive side here and not the send side. The two bindings are independent,
/// which matters because our HPKE is hand-rolled: the sender binding does not
/// rest on a single mechanism.
fn encode_sender_field(sender_vid: &str, out: &mut Vec<u8>) {
    wire::encode_variable_data(wire::TSP_VID, sender_vid.as_bytes(), out);
}

/// Which PKAE scheme seals a message's payload (Rev 3 §8).
///
/// Carried on the wire only as the ciphertext field's code — `F` for HPKE-Base,
/// `C` for the sealed box — so a receiver reads it off the envelope and a
/// sender chooses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum PkaeScheme {
    /// HPKE-Base (§8.2): DHKEM(X25519, HKDF-SHA256) with ChaCha20Poly1305.
    /// What §8 requires of every implementation, and what to use.
    #[default]
    HpkeBase,
    /// The libsodium sealed box (§8.3).
    ///
    /// Supported to read messages from peers that still send them. §8 tells new
    /// implementations otherwise — "implementors SHOULD consider migrating to
    /// the HPKE option specified in this document. We MAY remove this option in
    /// the future" — so sending one is a compatibility decision, not a default.
    SealedBox,
}

impl PkaeScheme {
    /// The CESR identifier of this scheme's ciphertext field.
    fn ciphertext_code(self) -> u32 {
        match self {
            PkaeScheme::HpkeBase => wire::TSP_HPKE_BASE_CIPHERTEXT,
            PkaeScheme::SealedBox => wire::TSP_SEALED_BOX_CIPHERTEXT,
        }
    }

    /// The CESR identifier of the digest this scheme's payloads carry.
    fn digest_code(self) -> u32 {
        match self {
            PkaeScheme::HpkeBase => wire::TSP_SHA256,
            PkaeScheme::SealedBox => wire::TSP_BLAKE2B256,
        }
    }

    /// Hash a `TSP_Digest` derivation input under this scheme's algorithm.
    fn digest(self, input: &[u8]) -> [u8; DIGEST_LEN] {
        match self {
            PkaeScheme::HpkeBase => sha256(input),
            PkaeScheme::SealedBox => blake2b256(input),
        }
    }
}

/// Blake2b-256, the digest the sealed-box scheme pairs with (§8.3).
fn blake2b256(input: &[u8]) -> [u8; DIGEST_LEN] {
    use blake2::Blake2b;
    use blake2::digest::{Digest, consts::U32};
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(input);
    hasher.finalize().into()
}

/// How much padding to put in a message's padding field (Rev 3 §9.2).
///
/// Every payload layout carries the field whether or not it carries anything,
/// so the choice is only what goes in it. Size survives encryption, nesting and
/// routing alike — §11: "Timing, size, and frequency survive encryption,
/// nesting, and routing" — and padding is the mechanism the specification gives
/// for doing something about it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Padding {
    /// No padding: the field is present but empty, encoded `4BAA`.
    #[default]
    None,
    /// Pad the payload frame out to the next multiple of this many bytes.
    ///
    /// The form that does what padding is for: it replaces a continuum of
    /// observable sizes with a handful of buckets, so an observer learns which
    /// bucket a message fell into rather than how long it was.
    ///
    /// Sizing lands on a three-byte granularity, since CESR frames are
    /// quadlet-aligned, so a bucket is rounded up to a multiple of three. It
    /// sizes the *payload frame*; the message carries a constant overhead of
    /// envelope, ciphertext expansion and signature on top of it.
    ToMultipleOf(usize),
    /// Exactly these bytes. The receiver discards them.
    Exact(Vec<u8>),
}

/// Encode the padding field. Rev 3 ends every payload layout with one; an
/// absent padding is the empty field `4BAA`.
fn encode_padding(bytes: &[u8], out: &mut Vec<u8>) {
    wire::encode_variable_data(wire::TSP_PLAINTEXT, bytes, out);
}

/// The bytes a [`Padding`] contributes, given how long the frame body would be
/// without any padding field at all.
///
/// The field itself costs `3 + ceil(len / 3) * 3` bytes — three for its header,
/// then the data rounded up to a quadlet — so an empty field is not free, and a
/// bucket has to be measured against the frame *including* it.
fn padding_bytes(padding: &Padding, body_len_without_field: usize) -> Vec<u8> {
    match padding {
        Padding::None => Vec::new(),
        Padding::Exact(bytes) => bytes.clone(),
        Padding::ToMultipleOf(bucket) => {
            let bucket = (*bucket).max(1).next_multiple_of(3);
            let with_empty_field = body_len_without_field + 3;
            let target = with_empty_field.next_multiple_of(bucket);
            vec![0u8; target - with_empty_field]
        }
    }
}

/// Encode the `Referral_Field` (Rev 3 §9.2): a `-J` group holding `VID_new`
/// followed by `Signature_new`, or `-JAA` when the invite introduces nothing.
///
/// The signature uses the same attachment encoding as a message signature.
fn encode_referral(referral: Option<&Referral>, out: &mut Vec<u8>) {
    let Some(referral) = referral else {
        wire::encode_count(wire::TSP_HOP_LIST, 0, out);
        return;
    };

    let mut body = Vec::new();
    wire::encode_variable_data(wire::TSP_VID, referral.new_vid.as_bytes(), &mut body);
    encode_signature_frame(&referral.signature, &mut body);

    debug_assert!(body.len().is_multiple_of(3));
    wire::encode_count(wire::TSP_HOP_LIST, (body.len() / 3) as u32, out);
    out.extend_from_slice(&body);
}

/// Decode a `Referral_Field`. `None` for the empty `-JAA` form.
fn decode_referral(frame: &[u8], pos: &mut usize) -> Result<Option<Referral>, TspError> {
    let quadlets = wire::decode_count(wire::TSP_HOP_LIST, frame, pos)
        .ok_or_else(|| TspError::InvalidMessage("missing referral field".into()))?;
    if quadlets == 0 {
        return Ok(None);
    }
    let group_end = (quadlets as usize)
        .checked_mul(3)
        .and_then(|len| pos.checked_add(len))
        .filter(|end| *end <= frame.len())
        .ok_or_else(|| TspError::InvalidMessage("referral field overruns the payload".into()))?;

    let new_vid = wire::decode_variable_data(wire::TSP_VID, frame, pos)
        .ok_or_else(|| TspError::InvalidMessage("malformed VID in referral field".into()))?;
    let new_vid = String::from_utf8(new_vid)
        .map_err(|_| TspError::InvalidMessage("referral VID is not UTF-8".into()))?;
    if new_vid.is_empty() {
        return Err(TspError::InvalidMessage(
            "referral field names the NULL VID".into(),
        ));
    }
    let signature = decode_signature_frame(frame, pos)?;
    if *pos != group_end {
        return Err(TspError::InvalidMessage(
            "referral field does not fill its own count".into(),
        ));
    }
    Ok(Some(Referral { new_vid, signature }))
}

/// Build the bytes `Signature_new` is made over (Rev 3 §9.3).
///
/// "`Signature_new` within the `Referral_Field` is made by `VID_new`'s key over
/// {`XRFI`, `VID_sndr`, `Digest`, `Nonce`, `Reply_Path`, `VID_new`}. The
/// referral field's own code and count are not covered; the message signature
/// covers them."
///
/// So `VID_new` contributes as a bare VID field here, without the enclosing
/// `-J` group it sits inside on the wire.
fn referral_signed_data(
    scheme: PkaeScheme,
    sender_field: &[u8],
    digest: &[u8; DIGEST_LEN],
    nonce: &[u8; NONCE_LEN],
    reply_path: &[String],
    new_vid: &str,
) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&payload_marker::INVITE);
    data.extend_from_slice(sender_field);
    encode_digest(scheme, digest, &mut data);
    wire::encode_fixed_data(wire::TSP_NONCE, nonce, &mut data);
    wire::encode_hops(reply_path, &mut data);
    wire::encode_variable_data(wire::TSP_VID, new_vid.as_bytes(), &mut data);
    data
}

/// Verify the `Signature_new` carried by a referral invite (Rev 3 §7.2.5).
///
/// Not done during [`unpack`], and deliberately so: checking it needs
/// `VID_new`'s public key, and `VID_new` is exactly the identifier the invite
/// exists to introduce — so it has to be resolved first, which this crate's
/// key-in-hand unpacking cannot do. [`unpack`] therefore returns the referral
/// unverified and a caller that can resolve calls this.
///
/// Until it does, the referral is a claim: it says the sender wishes to
/// introduce `VID_new`, and nothing about whether whoever controls `VID_new`
/// agreed. That is the whole point of the signature, so an application that
/// acts on a referral without calling this has skipped the check.
pub fn verify_referral(
    scheme: PkaeScheme,
    control: &ControlMessage,
    sender_vid: &str,
    new_vid_signing_key: &[u8; 32],
) -> Result<(), TspError> {
    let Some(referral) = control.referral.as_ref() else {
        return Err(TspError::InvalidMessage(
            "control message carries no referral to verify".into(),
        ));
    };
    let digest = control.digest.ok_or_else(|| {
        TspError::InvalidMessage("a referral invite must carry its digest".into())
    })?;
    let nonce = control.require_nonce()?;

    let mut sender_field = Vec::new();
    encode_sender_field(sender_vid, &mut sender_field);
    let signed = referral_signed_data(
        scheme,
        &sender_field,
        &digest,
        nonce,
        &control.route,
        &referral.new_vid,
    );
    signing::verify(&signed, &referral.signature, new_vid_signing_key)
}

/// Derive a self-addressing `TSP_Digest` (Rev 3 §7.2.1).
///
/// The digest covers the message's own envelope fields (version and both VIDs)
/// and its payload fields, with the digest's own slot filled with
/// [`SAID_DUMMY`] over its full encoded width. The `-E` and `-Z` framing tags
/// and the padding field are excluded; the payload type code is included.
///
/// `before` and `after` are the encoded payload fields that precede and follow
/// the digest slot, padding excluded. Verification reverses the derivation:
/// rebuild the same input from the received bytes and compare.
fn derive_said(
    scheme: PkaeScheme,
    envelope_fields: &[u8],
    type_code: &[u8; 3],
    before: &[u8],
    after: &[u8],
) -> [u8; DIGEST_LEN] {
    let mut input = Vec::with_capacity(
        envelope_fields.len() + 3 + before.len() + ENCODED_DIGEST_LEN + after.len(),
    );
    input.extend_from_slice(envelope_fields);
    input.extend_from_slice(type_code);
    input.extend_from_slice(before);
    input.extend_from_slice(&[SAID_DUMMY; ENCODED_DIGEST_LEN]);
    input.extend_from_slice(after);
    scheme.digest(&input)
}

/// The inputs packing otherwise draws or decides for itself.
///
/// Every public packing function uses [`FixedInputs::FRESH`]: fresh ephemeral
/// keys, fresh nonces, and the ESSR sender VID carried. Only the
/// `test-vectors` feature's [`insecure_deterministic`] module constructs
/// anything else, to reproduce the specification's vectors byte for byte.
#[derive(Debug, Clone, Copy)]
struct FixedInputs {
    /// Under HPKE-Base, `ikmE` (RFC 9180 `DeriveKeyPair` input); under the
    /// sealed box, the ephemeral X25519 secret `skEm`.
    ephemeral: Option<[u8; 32]>,
    /// An `XPAD` message's nonce.
    pad_nonce: Option<[u8; NONCE_LEN]>,
    /// Write the NULL VID `4BAA` in the ESSR sender field rather than the
    /// sender VID, as §3.7 permits for a non-confidential payload and the
    /// signed-only vector does.
    null_payload_sender: bool,
}

impl FixedInputs {
    const FRESH: FixedInputs = FixedInputs {
        ephemeral: None,
        pad_nonce: None,
        null_payload_sender: false,
    };
}

/// Build the CESR payload frame that is encrypted (the HPKE plaintext), and
/// return it with the message's thread digest.
///
/// Layouts (Rev 3 §9.2/§9.3), all beginning with the type code and the ESSR
/// sender VID and ending with the padding field:
/// ```text
/// Direct  -Z<n> XSCS  sndr  pad  -A<n> body
/// Nested  -Z<n> XHOP  sndr  -JAA        pad  <raw inner message>
/// Routed  -Z<n> XHOP  sndr  -J<n> hops  pad  <raw inner message>
/// Invite  -Z<n> XRFI  sndr  Digest  Nonce  Reply_Path  Referral  pad
/// Accept  -Z<n> XRFA  sndr  Digest  Reply_Digest              pad
/// Cancel  -Z<n> XRFD  sndr  Digest                            pad
/// ```
#[cfg(any(test, feature = "pq"))]
#[allow(clippy::too_many_arguments)]
fn encode_payload_frame(
    scheme: PkaeScheme,
    body: &[u8],
    kind: MessageType,
    hops: &[String],
    sender_vid: &str,
    envelope_fields: &[u8],
    referral_signing_key: Option<&[u8; 32]>,
    padding: &Padding,
) -> Result<(Vec<u8>, [u8; DIGEST_LEN]), TspError> {
    encode_payload_frame_with(
        scheme,
        body,
        kind,
        hops,
        sender_vid,
        envelope_fields,
        referral_signing_key,
        padding,
        &FixedInputs::FRESH,
    )
}

/// [`encode_payload_frame`] with the nonce and sender field taken from `fixed`.
#[allow(clippy::too_many_arguments)]
fn encode_payload_frame_with(
    scheme: PkaeScheme,
    body: &[u8],
    kind: MessageType,
    hops: &[String],
    sender_vid: &str,
    envelope_fields: &[u8],
    referral_signing_key: Option<&[u8; 32]>,
    padding: &Padding,
    fixed: &FixedInputs,
) -> Result<(Vec<u8>, [u8; DIGEST_LEN]), TspError> {
    let mut sender_field = Vec::new();
    if fixed.null_payload_sender {
        wire::encode_variable_data(wire::TSP_VID, &[], &mut sender_field);
    } else {
        encode_sender_field(sender_vid, &mut sender_field);
    }

    let mut frame_body = Vec::new();
    let mut said: Option<[u8; DIGEST_LEN]> = None;
    // Where the layout put its padding field. Every layout has one, but not
    // always last — `XSCS` and `XHOP` both carry content after it — so its size
    // cannot be known when it is written. It goes in empty and is spliced to
    // its real width once the rest of the body exists.
    let padding_at;

    match kind {
        MessageType::Direct => {
            frame_body.extend_from_slice(&payload_marker::DIRECT);
            frame_body.extend_from_slice(&sender_field);
            padding_at = Some(frame_body.len());
            encode_padding(&[], &mut frame_body);
            // §9.2.3: the upper-layer payload is a generic CESR stream holding
            // a Bytes primitive. TSP carries its content opaquely — "the upper
            // layer parses its content. TSP itself does not interpret it."
            //
            // A Bytes primitive sitting directly in the `-A` stream is the
            // "native CESR" arm of §9.2.3's grammar, which the specification's
            // own `direct-hpke-base` vector confirms: its payload is
            // `-AAF 5BAE <"hello world">`, with no enclosing group.
            //
            // What this deliberately does *not* do is wrap the payload in the
            // non-native message group `-H##`. §9.2.3 requires that group for a
            // JSON, CBOR or MsgPak serialization, and that requirement binds the
            // upper layer, not this one: a caller handing us opaque bytes has
            // not told us it is sending JSON, and guessing would be wrong in
            // both directions. A caller that wants conformant interleaving must
            // build the `-H` group itself and pass the result here.
            let mut stream = Vec::new();
            wire::encode_variable_data(wire::TSP_PLAINTEXT, body, &mut stream);
            wire::encode_count(
                wire::TSP_GENERIC_STREAM,
                (stream.len() / 3) as u32,
                &mut frame_body,
            );
            frame_body.extend_from_slice(&stream);
        }
        MessageType::GenericControl => {
            // Same shape as `XSCS`: the difference is what the type code tells
            // the upper layer, not how the bytes are carried.
            frame_body.extend_from_slice(&payload_marker::GENERIC_CONTROL);
            frame_body.extend_from_slice(&sender_field);
            padding_at = Some(frame_body.len());
            encode_padding(&[], &mut frame_body);
            let mut stream = Vec::new();
            wire::encode_variable_data(wire::TSP_PLAINTEXT, body, &mut stream);
            wire::encode_count(
                wire::TSP_GENERIC_STREAM,
                (stream.len() / 3) as u32,
                &mut frame_body,
            );
            frame_body.extend_from_slice(&stream);
        }
        MessageType::PaddingOnly => {
            // Carries no payload at all, so anything the caller passed is a
            // mistake worth naming rather than silently dropping.
            if !body.is_empty() {
                return Err(TspError::InvalidMessage(
                    "a padding message carries no payload".into(),
                ));
            }
            frame_body.extend_from_slice(&payload_marker::PADDING_ONLY);
            frame_body.extend_from_slice(&sender_field);
            // A fresh nonce per message. Without it two padding messages
            // between the same pair would be identical on the wire, which would
            // make them recognisable as padding — the opposite of the point.
            let nonce = fixed
                .pad_nonce
                .unwrap_or_else(crate::message::control::generate_nonce);
            wire::encode_fixed_data(wire::TSP_NONCE, &nonce, &mut frame_body);
            padding_at = Some(frame_body.len());
            encode_padding(&[], &mut frame_body);
        }
        MessageType::Nested | MessageType::Routed => {
            frame_body.extend_from_slice(&payload_marker::HOP);
            frame_body.extend_from_slice(&sender_field);
            if matches!(kind, MessageType::Nested) {
                let no_hops: [&[u8]; 0] = [];
                wire::encode_hops(&no_hops, &mut frame_body);
            } else {
                wire::encode_hops(hops, &mut frame_body);
            }
            padding_at = Some(frame_body.len());
            encode_padding(&[], &mut frame_body);
            // The inner message is self-framing and carried raw — Rev 3 drops
            // Rev 2's enclosing `B` var-data field. Every TSP message is
            // quadlet-aligned, so this keeps the frame aligned.
            if !body.len().is_multiple_of(3) {
                return Err(TspError::InvalidMessage(
                    "nested inner message is not quadlet-aligned".into(),
                ));
            }
            frame_body.extend_from_slice(body);
        }
        MessageType::Control => {
            let control = ControlMessage::decode(body)?;
            match control.control_type {
                ControlType::RelationshipFormingInvite => {
                    let nonce = *control.require_nonce()?;

                    // The digest covers the payload fields, and the referral's
                    // contribution to that input is a bare `VID_new` — not the
                    // `-J` group it sits inside on the wire, whose "own code and
                    // count are not covered" (§9.3).
                    let mut digest_after = Vec::new();
                    wire::encode_fixed_data(wire::TSP_NONCE, &nonce, &mut digest_after);
                    wire::encode_hops(&control.route, &mut digest_after);
                    match control.referral.as_ref() {
                        Some(referral) => wire::encode_variable_data(
                            wire::TSP_VID,
                            referral.new_vid.as_bytes(),
                            &mut digest_after,
                        ),
                        None => wire::encode_count(wire::TSP_HOP_LIST, 0, &mut digest_after),
                    }

                    let digest = derive_said(
                        scheme,
                        envelope_fields,
                        &payload_marker::INVITE,
                        &sender_field,
                        &digest_after,
                    );

                    // `Signature_new` covers the digest, so it can only be made
                    // once the digest exists — which is why a referral invite
                    // needs the new VID's signing key at pack time rather than
                    // being signable by the caller beforehand.
                    let referral = match (control.referral.as_ref(), referral_signing_key) {
                        (Some(referral), Some(key)) => {
                            let signed = referral_signed_data(
                                scheme,
                                &sender_field,
                                &digest,
                                &nonce,
                                &control.route,
                                &referral.new_vid,
                            );
                            Some(Referral {
                                new_vid: referral.new_vid.clone(),
                                signature: signing::sign(&signed, key)?,
                            })
                        }
                        (Some(_), None) => {
                            return Err(TspError::Signing(
                                "a referral invite needs the introduced VID's signing key".into(),
                            ));
                        }
                        (None, _) => None,
                    };

                    frame_body.extend_from_slice(&payload_marker::INVITE);
                    frame_body.extend_from_slice(&sender_field);
                    encode_digest(scheme, &digest, &mut frame_body);
                    wire::encode_fixed_data(wire::TSP_NONCE, &nonce, &mut frame_body);
                    wire::encode_hops(&control.route, &mut frame_body);
                    encode_referral(referral.as_ref(), &mut frame_body);
                    padding_at = Some(frame_body.len());
                    encode_padding(&[], &mut frame_body);
                    said = Some(digest);
                }
                ControlType::RelationshipFormingAccept => {
                    // An accept carries two digests, and which is which is easy
                    // to get backwards. `Digest` is the *invite's* digest,
                    // echoed verbatim; `Reply_Digest` is this reply's own
                    // self-addressing digest, and so is the slot the derivation
                    // dummies out. Both fields sit before the padding, so the
                    // echoed digest is part of the derivation input.
                    let mut before = sender_field.clone();
                    encode_digest(scheme, control.require_reply()?, &mut before);

                    let digest = derive_said(
                        scheme,
                        envelope_fields,
                        &payload_marker::ACCEPT,
                        &before,
                        &[],
                    );
                    frame_body.extend_from_slice(&payload_marker::ACCEPT);
                    frame_body.extend_from_slice(&before);
                    encode_digest(scheme, &digest, &mut frame_body);
                    padding_at = Some(frame_body.len());
                    encode_padding(&[], &mut frame_body);
                    said = Some(digest);
                }
                ControlType::RelationshipCancel => {
                    // A cancel's Digest names the relationship-forming message
                    // it ends; it is a reference, not a digest of this message,
                    // so it is echoed rather than derived.
                    let reference = *control.require_reply()?;
                    frame_body.extend_from_slice(&payload_marker::CANCEL);
                    frame_body.extend_from_slice(&sender_field);
                    encode_digest(scheme, &reference, &mut frame_body);
                    padding_at = Some(frame_body.len());
                    encode_padding(&[], &mut frame_body);
                    said = Some(reference);
                }
            }
        }
    }

    // Widen the padding field. Safe to do after the digest: §7.2.1 excludes the
    // padding field from the derivation, so this cannot change what was signed.
    let padding_at = padding_at.expect("every payload layout emits a padding field");
    let bytes = padding_bytes(padding, frame_body.len() - EMPTY_PADDING_FIELD_LEN);
    if !bytes.is_empty() {
        let mut field = Vec::new();
        encode_padding(&bytes, &mut field);
        frame_body.splice(padding_at..padding_at + EMPTY_PADDING_FIELD_LEN, field);
    }

    if !frame_body.len().is_multiple_of(3) {
        return Err(TspError::InvalidMessage(
            "payload frame not a multiple of 3 bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(6 + frame_body.len());
    wire::encode_count(wire::TSP_PAYLOAD, (frame_body.len() / 3) as u32, &mut out);
    out.extend_from_slice(&frame_body);

    let digest = said.unwrap_or_else(|| sha256(&out));
    Ok((out, digest))
}

/// A decoded payload frame: its message kind, the remaining hop list (Routed
/// only), the plaintext body, the structured control (Control only), and the
/// thread digest.
struct DecodedFrame {
    kind: MessageType,
    hops: Vec<String>,
    body: Vec<u8>,
    control: Option<ControlMessage>,
    thread_digest: [u8; DIGEST_LEN],
}

/// Decode hop VID byte vectors into UTF-8 VID strings.
fn hops_to_strings(hop_bytes: Vec<Vec<u8>>) -> Result<Vec<String>, TspError> {
    hop_bytes
        .into_iter()
        .map(|h| {
            String::from_utf8(h).map_err(|_| TspError::InvalidMessage("hop VID not UTF-8".into()))
        })
        .collect()
}
/// Decodes an XSCS/XCTL body: a `-A##` stream that ends the payload frame and
/// holds exactly one Bytes primitive, the form the specification's vectors and
/// the ToIP reference use. Anything else — an `-H##` group, a second primitive,
/// data after the stream — is refused rather than truncated to the first
/// primitive (<https://github.com/trustoverip/tswg-tsp-specification/issues/77>).
fn decode_app_stream(frame: &[u8], pos: &mut usize, frame_end: usize) -> Result<Vec<u8>, TspError> {
    let stream_quadlets = wire::decode_count(wire::TSP_GENERIC_STREAM, frame, pos)
        .ok_or_else(|| TspError::InvalidMessage("missing -A payload stream".into()))?;
    let stream_end = (stream_quadlets as usize)
        .checked_mul(3)
        .and_then(|len| pos.checked_add(len))
        .filter(|end| *end == frame_end)
        .ok_or_else(|| {
            TspError::InvalidMessage("-A stream does not end the payload frame".into())
        })?;
    let body = wire::decode_variable_data(wire::TSP_PLAINTEXT, frame, pos)
        .ok_or_else(|| TspError::InvalidMessage("missing payload body".into()))?;
    if *pos != stream_end {
        return Err(TspError::InvalidMessage(
            "-A stream must hold exactly one Bytes primitive".into(),
        ));
    }
    Ok(body)
}

/// Decode a CESR payload frame.
///
/// `envelope_fields` and `envelope_sender` come from the message's envelope and
/// are needed to recompute a control message's `TSP_Digest` and to check the
/// ESSR sender field against the envelope.
///
/// `confidential` says whether the frame was sealed: only a non-confidential
/// payload may carry the NULL VID in its ESSR sender field.
fn decode_payload_frame(
    scheme: PkaeScheme,
    frame: &[u8],
    envelope_fields: &[u8],
    envelope_sender: &str,
    confidential: bool,
) -> Result<DecodedFrame, TspError> {
    let mut pos = 0usize;
    let quadlets = wire::decode_count(wire::TSP_PAYLOAD, frame, &mut pos)
        .ok_or_else(|| TspError::InvalidMessage("missing -Z payload frame".into()))?;
    let frame_end = (quadlets as usize)
        .checked_mul(3)
        .and_then(|len| pos.checked_add(len))
        .filter(|end| *end <= frame.len())
        .ok_or_else(|| {
            TspError::InvalidMessage("-Z frame declares more content than the payload".into())
        })?;
    // Every field lies inside the extent the `-Z` count declares, so decode
    // from that extent alone: a field that runs past it is truncated, not read
    // from bytes beyond the frame.
    let frame = &frame[..frame_end];

    let type_code: [u8; 3] = frame
        .get(pos..pos + 3)
        .ok_or_else(|| TspError::InvalidMessage("truncated payload type code".into()))?
        .try_into()
        .expect("3-byte slice");
    pos += 3;

    // Every layout carries the ESSR sender field next. A confidential payload
    // MUST name the sender (§3.7 step 7); a non-confidential one MAY carry the
    // NULL VID. Whenever it names a VID, it MUST equal the envelope sender.
    let sender_field_begin = pos;
    let sender_bytes = wire::decode_variable_data(wire::TSP_VID, frame, &mut pos)
        .ok_or_else(|| TspError::InvalidMessage("missing ESSR sender VID field".into()))?;
    let sender_field = &frame[sender_field_begin..pos];
    if sender_bytes.is_empty() {
        if confidential {
            return Err(TspError::Verification(
                "ESSR sender VID is the NULL VID; a confidential payload must name its sender"
                    .into(),
            ));
        }
    } else {
        let payload_sender = std::str::from_utf8(&sender_bytes)
            .map_err(|_| TspError::InvalidMessage("ESSR sender VID is not UTF-8".into()))?;
        if payload_sender != envelope_sender {
            return Err(TspError::Verification(
                "ESSR sender VID does not match the envelope sender".into(),
            ));
        }
    }

    if type_code == payload_marker::DIRECT {
        let _pad = wire::decode_variable_data(wire::TSP_PLAINTEXT, frame, &mut pos)
            .ok_or_else(|| TspError::InvalidMessage("missing padding field".into()))?;
        let body = decode_app_stream(frame, &mut pos, frame_end)?;
        Ok(DecodedFrame {
            kind: MessageType::Direct,
            hops: Vec::new(),
            body,
            control: None,
            thread_digest: sha256(frame),
        })
    } else if type_code == payload_marker::GENERIC_CONTROL {
        let _pad = wire::decode_variable_data(wire::TSP_PLAINTEXT, frame, &mut pos)
            .ok_or_else(|| TspError::InvalidMessage("missing padding field".into()))?;
        let body = decode_app_stream(frame, &mut pos, frame_end)?;
        Ok(DecodedFrame {
            kind: MessageType::GenericControl,
            hops: Vec::new(),
            body,
            control: None,
            thread_digest: sha256(frame),
        })
    } else if type_code == payload_marker::PADDING_ONLY {
        let _nonce = wire::decode_fixed_data::<NONCE_LEN>(wire::TSP_NONCE, frame, &mut pos)
            .ok_or_else(|| TspError::InvalidMessage("missing or malformed nonce".into()))?;
        let _pad = wire::decode_variable_data(wire::TSP_PLAINTEXT, frame, &mut pos)
            .ok_or_else(|| TspError::InvalidMessage("missing padding field".into()))?;
        Ok(DecodedFrame {
            kind: MessageType::PaddingOnly,
            hops: Vec::new(),
            body: Vec::new(),
            control: None,
            thread_digest: sha256(frame),
        })
    } else if type_code == payload_marker::HOP {
        let hops = hops_to_strings(wire::decode_hops(frame, &mut pos)?)?;
        let _pad = wire::decode_variable_data(wire::TSP_PLAINTEXT, frame, &mut pos)
            .ok_or_else(|| TspError::InvalidMessage("missing padding field".into()))?;
        // The inner message runs to the end of the frame.
        let body = frame
            .get(pos..)
            .ok_or_else(|| TspError::InvalidMessage("truncated payload frame".into()))?
            .to_vec();
        let kind = if hops.is_empty() {
            MessageType::Nested
        } else {
            MessageType::Routed
        };
        Ok(DecodedFrame {
            kind,
            hops,
            body,
            control: None,
            thread_digest: sha256(frame),
        })
    } else if type_code == payload_marker::INVITE
        || type_code == payload_marker::ACCEPT
        || type_code == payload_marker::CANCEL
    {
        // The first digest field means different things per type: an invite's
        // is its own self-addressing digest, an accept's and a cancel's is a
        // reference to an earlier message.
        let first_digest = decode_digest(scheme, frame, &mut pos)?;

        let mut referral = None;
        let (control_type, nonce, reply, route) = if type_code == payload_marker::INVITE {
            let nonce = wire::decode_fixed_data::<NONCE_LEN>(wire::TSP_NONCE, frame, &mut pos)
                .ok_or_else(|| TspError::InvalidMessage("missing or malformed nonce".into()))?;
            let reply_path = hops_to_strings(wire::decode_hops(frame, &mut pos)?)?;
            referral = decode_referral(frame, &mut pos)?;
            (
                ControlType::RelationshipFormingInvite,
                Some(nonce),
                None,
                reply_path,
            )
        } else if type_code == payload_marker::ACCEPT {
            // An accept's second digest is its own; the first, already read, is
            // the invite it answers.
            let own = decode_digest(scheme, frame, &mut pos)?;
            (
                ControlType::RelationshipFormingAccept,
                None,
                Some(own),
                Vec::new(),
            )
        } else {
            (ControlType::RelationshipCancel, None, None, Vec::new())
        };

        // Which slot the derivation dummies out, and therefore what counts as
        // "before" and "after" it, differs by type.
        let thread_digest = match control_type {
            // The digest slot is first: everything after it is derivation input.
            ControlType::RelationshipFormingInvite => {
                // Rebuild the derivation input rather than slicing the frame:
                // §9.3 puts a bare `VID_new` in it, not the `-J` group the
                // referral occupies on the wire, so the bytes here and the bytes
                // there are deliberately different.
                let mut after = Vec::new();
                if let Some(n) = nonce {
                    wire::encode_fixed_data(wire::TSP_NONCE, &n, &mut after);
                }
                wire::encode_hops(&route, &mut after);
                match referral.as_ref() {
                    Some(r) => {
                        wire::encode_variable_data(wire::TSP_VID, r.new_vid.as_bytes(), &mut after)
                    }
                    None => wire::encode_count(wire::TSP_HOP_LIST, 0, &mut after),
                }

                let recomputed =
                    derive_said(scheme, envelope_fields, &type_code, sender_field, &after);
                if recomputed != first_digest {
                    return Err(TspError::Verification(
                        "TSP_Digest does not match the message it identifies".into(),
                    ));
                }
                first_digest
            }
            // The digest slot is last, and the echoed invite digest before it is
            // part of the input.
            ControlType::RelationshipFormingAccept => {
                let own = reply.expect("accept always decodes its own digest");
                let mut before = sender_field.to_vec();
                encode_digest(scheme, &first_digest, &mut before);
                let recomputed = derive_said(scheme, envelope_fields, &type_code, &before, &[]);
                if recomputed != own {
                    return Err(TspError::Verification(
                        "TSP_Digest does not match the message it identifies".into(),
                    ));
                }
                own
            }
            // A cancel's only digest references another message, so there is
            // nothing self-addressing to recompute.
            ControlType::RelationshipCancel => first_digest,
        };

        let _pad = wire::decode_variable_data(wire::TSP_PLAINTEXT, frame, &mut pos)
            .ok_or_else(|| TspError::InvalidMessage("missing padding field".into()))?;

        let control = ControlMessage {
            control_type,
            digest: Some(thread_digest),
            nonce,
            // `reply` is always the digest of the earlier message this one
            // refers to: for an accept and a cancel, the first digest field.
            reply: match control_type {
                ControlType::RelationshipFormingInvite => None,
                ControlType::RelationshipFormingAccept | ControlType::RelationshipCancel => {
                    Some(first_digest)
                }
            },
            route,
            referral,
        };
        Ok(DecodedFrame {
            kind: MessageType::Control,
            hops: Vec::new(),
            body: control.encode(),
            control: Some(control),
            thread_digest,
        })
    } else {
        Err(TspError::InvalidMessage(
            "unsupported TSP payload type marker".into(),
        ))
    }
}

/// Encode the signature attachment: `-C23 -K22 B0 sig(64)`.
///
/// Rev 3 §9.5: the counts are length-based — the `-C` group holds the `-K`
/// header plus its content — and the signature uses the *indexed* code `B#`,
/// not Rev 2's non-indexed `0B`.
fn encode_signature_frame(signature: &[u8; SIG_LEN], out: &mut Vec<u8>) {
    wire::encode_count(wire::TSP_ATTACH_GRP, ATTACH_GROUP_QUADLETS, out);
    wire::encode_count(wire::TSP_INDEX_SIG_GRP, SIG_GROUP_QUADLETS, out);
    wire::encode_indexed_ed25519_signature(SIG_INDEX, signature, out);
}

/// An outer signature, in whichever scheme the sender's VID signs with.
///
/// §8.1 makes this a property of the sender's key type rather than of the
/// message, so nothing negotiates it and nothing in the envelope declares it —
/// the CESR code inside the `-K` group is the only thing on the wire that says
/// which, exactly as the ciphertext code is the only thing that says which
/// PKAE scheme sealed a message.
#[derive(Debug, Clone)]
pub enum Signature {
    /// A 64-byte Ed25519 signature, carried under the indexed code `B#`.
    Ed25519([u8; SIG_LEN]),
    /// A 3309-byte ML-DSA-65 signature, carried under `1AAQ` (provisional).
    #[cfg(feature = "pq")]
    MlDsa65(Box<[u8; crate::crypto::ml_dsa::SIG_LEN]>),
}

impl Signature {
    fn is_of_scheme(&self, key: &VerifyingKey<'_>) -> bool {
        match (self, key) {
            (Signature::Ed25519(_), VerifyingKey::Ed25519(_)) => true,
            #[cfg(feature = "pq")]
            (Signature::MlDsa65(_), VerifyingKey::MlDsa65(_)) => true,
            #[cfg(feature = "pq")]
            _ => false,
        }
    }
}

/// Decode the signature attachment at `pos`, accepting either scheme.
///
/// Same rejection discipline as [`decode_signature_frame`]: an attachment that
/// will not parse is a rejection, never "this message is unsigned". The extra
/// care here is that trying a second code after the first fails must not turn a
/// malformed Ed25519 attachment into a silently unsigned message — so both
/// attempts start from the same position and a failure of both is an error, not
/// a fall-through.
#[cfg(not(feature = "pq"))]
fn decode_any_signature_frame(data: &[u8], pos: &mut usize) -> Result<Signature, TspError> {
    decode_signature_frame(data, pos).map(Signature::Ed25519)
}

#[cfg(feature = "pq")]
fn decode_any_signature_frame(data: &[u8], pos: &mut usize) -> Result<Signature, TspError> {
    let start = *pos;
    match decode_signature_frame(data, pos) {
        Ok(sig) => Ok(Signature::Ed25519(sig)),
        Err(ed25519) => {
            *pos = start;
            decode_ml_dsa_signature_frame(data, pos)
                .map(Signature::MlDsa65)
                // Report the Ed25519 failure, not the ML-DSA one: almost every
                // message is Ed25519, so that is the error an operator needs,
                // and "missing 1AAQ" would describe a code the sender never
                // meant to write.
                .map_err(|_| ed25519)
        }
    }
}

/// Decode an ML-DSA-65 signature attachment: `-C## -K## 1AAQ sig(3309)`.
///
/// The group framing is the Ed25519 one; only the primitive inside it differs.
/// Note that `1AAQ` is *not* an indexed code — where Ed25519 moved to `B#` in
/// Rev 3, ML-DSA-65 sits in the same `-K` group under a plain fixed-data code,
/// so there is no index to check and no index to forge.
#[cfg(feature = "pq")]
fn decode_ml_dsa_signature_frame(
    data: &[u8],
    pos: &mut usize,
) -> Result<Box<[u8; crate::crypto::ml_dsa::SIG_LEN]>, TspError> {
    let attach = wire::decode_count(wire::TSP_ATTACH_GRP, data, pos)
        .ok_or_else(|| TspError::InvalidMessage("missing -C signature attachment".into()))?;
    let group_end = (attach as usize)
        .checked_mul(3)
        .and_then(|len| pos.checked_add(len))
        .filter(|end| *end <= data.len())
        .ok_or_else(|| {
            TspError::InvalidMessage("-C attachment declares more content than the message".into())
        })?;

    let indexed = wire::decode_count(wire::TSP_INDEX_SIG_GRP, data, pos)
        .ok_or_else(|| TspError::InvalidMessage("missing -K indexed signature group".into()))?;
    let sig_group_end = (indexed as usize)
        .checked_mul(3)
        .and_then(|len| pos.checked_add(len))
        .filter(|end| *end <= group_end)
        .ok_or_else(|| TspError::InvalidMessage("-K group overruns the -C attachment".into()))?;

    let signature = wire::decode_fixed_data::<{ crate::crypto::ml_dsa::SIG_LEN }>(
        wire::ML_DSA_65_SIGNATURE,
        data,
        pos,
    )
    .ok_or_else(|| TspError::InvalidMessage("missing 1AAQ ML-DSA-65 signature".into()))?;
    expect_single_signature(*pos, sig_group_end, group_end)?;

    Ok(Box::new(signature))
}

/// Encode an ML-DSA-65 signature attachment: `-C## -K## 1AAQ sig(3309)`.
#[cfg(feature = "pq")]
fn encode_ml_dsa_signature_frame(
    signature: &[u8; crate::crypto::ml_dsa::SIG_LEN],
    out: &mut Vec<u8>,
) {
    // The `1AAQ` code is 3 bytes and the signature 3309, so the `-K` group is
    // 3312 bytes = 1104 quadlets and the `-C` group is that plus its own `-K`
    // header: 1105.
    const SIG_GROUP: u32 = (3 + crate::crypto::ml_dsa::SIG_LEN as u32) / 3;
    const ATTACH_GROUP: u32 = SIG_GROUP + 1;
    wire::encode_count(wire::TSP_ATTACH_GRP, ATTACH_GROUP, out);
    wire::encode_count(wire::TSP_INDEX_SIG_GRP, SIG_GROUP, out);
    wire::encode_fixed_data(wire::ML_DSA_65_SIGNATURE, signature, out);
}

/// Decode the signature attachment at `pos`, returning the Ed25519 signature.
///
/// A signature attachment is mandatory. An attachment that will not parse is a
/// rejection, never "this message is unsigned" — treating it as the latter is a
/// verification bypass, since corrupting the attachment code would then skip the
/// check entirely.
fn decode_signature_frame(data: &[u8], pos: &mut usize) -> Result<[u8; SIG_LEN], TspError> {
    let attach = wire::decode_count(wire::TSP_ATTACH_GRP, data, pos)
        .ok_or_else(|| TspError::InvalidMessage("missing -C signature attachment".into()))?;
    let group_begin = *pos;
    let group_end = (attach as usize)
        .checked_mul(3)
        .and_then(|len| group_begin.checked_add(len))
        .filter(|end| *end <= data.len())
        .ok_or_else(|| {
            TspError::InvalidMessage("-C attachment declares more content than the message".into())
        })?;

    let indexed = wire::decode_count(wire::TSP_INDEX_SIG_GRP, data, pos)
        .ok_or_else(|| TspError::InvalidMessage("missing -K indexed signature group".into()))?;
    let sig_group_end = (indexed as usize)
        .checked_mul(3)
        .and_then(|len| pos.checked_add(len))
        .filter(|end| *end <= group_end)
        .ok_or_else(|| TspError::InvalidMessage("-K group overruns the -C attachment".into()))?;

    let (index, signature) = wire::decode_indexed_ed25519_signature(data, pos)
        .ok_or_else(|| TspError::InvalidMessage("missing indexed Ed25519 signature".into()))?;
    expect_single_signature(*pos, sig_group_end, group_end)?;

    // §9.5 allows any index: it selects among a VID's signing keys, and §3
    // leaves their order to the VID type. No DID method TSP uses states that
    // order, and every sender known writes 0 whichever key it signs with, so a
    // receiver tries the keys its sender lists ([`signing_key_index`]) instead
    // of reading one off the index.
    //
    // Any other index is rejected rather than ignored: the index lives
    // in the signature attachment, which the message signature does not cover,
    // so ignoring it would let anyone flip those bits and produce a second byte
    // sequence that verifies identically. The mediator keys message storage and
    // idempotency on a digest of the whole wire bytes, so that would be a dedup
    // bypass.
    if index != SIG_INDEX {
        return Err(TspError::Verification(format!(
            "signature names key index {index}, but only index {SIG_INDEX} is accepted"
        )));
    }

    Ok(signature)
}

/// Require the `-C` attachment to hold exactly one signature: the `-K` group
/// ends where the signature ends, and the `-C` group ends where the `-K` group
/// ends.
///
/// Neither count is covered by the message signature. If the groups could
/// declare room for more than the one signature we verify, any bytes could be
/// placed there and the message would still verify, so one signed message
/// would have many accepted encodings, each with its own wire digest. We
/// resolve one key per VID, so a second signature could not be checked anyway;
/// this needs revisiting together with the key index if multi-key VIDs are
/// modelled.
fn expect_single_signature(
    signature_end: usize,
    sig_group_end: usize,
    group_end: usize,
) -> Result<(), TspError> {
    if signature_end > sig_group_end {
        return Err(TspError::InvalidMessage(
            "signature overruns the -K group".into(),
        ));
    }
    if signature_end != sig_group_end || sig_group_end != group_end {
        return Err(TspError::InvalidMessage(
            "signature attachment must hold exactly one signature".into(),
        ));
    }
    Ok(())
}

/// Pack a direct TSP message.
pub fn pack(
    payload: &[u8],
    message_type: MessageType,
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; 32],
    receiver_encryption_key: &[u8; 32],
) -> Result<PackedMessage, TspError> {
    pack_with_hops(
        payload,
        message_type,
        &[],
        sender_vid,
        receiver_vid,
        sender_signing_key,
        receiver_encryption_key,
    )
}

/// Pack a direct TSP message under the **libsodium sealed box** (§8.3) rather
/// than HPKE-Base.
///
/// For talking to a peer that has not migrated. §8 tells new implementations to
/// use HPKE-Base and reserves the right to remove this scheme, so reach for
/// [`pack`] unless a specific peer requires otherwise — the receiver reads the
/// scheme off the ciphertext code, so nothing needs to be agreed in advance.
///
/// The two payload rules §8 attaches to this scheme are handled by the packing
/// code, not the caller: the sender VID travels inside the encrypted payload
/// (there is no AAD to bind it to), and control messages carry a Blake2b-256
/// digest under CESR code `F` rather than SHA-256 under `I`.
pub fn pack_sealed_box(
    payload: &[u8],
    message_type: MessageType,
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; 32],
    receiver_encryption_key: &[u8; 32],
) -> Result<PackedMessage, TspError> {
    pack_inner(
        payload,
        message_type,
        &[],
        sender_vid,
        receiver_vid,
        sender_signing_key,
        receiver_encryption_key,
        None,
        &Padding::None,
        true,
        PkaeScheme::SealedBox,
    )
}

/// Like [`pack`] but carries a routing `hops` list in the payload frame (used by
/// [`crate::message::routed::pack_routed`] for [`MessageType::Routed`]). For all
/// other kinds `hops` must be empty.
///
/// Note that HPKE-Base does not use the sender's encryption key at all, so —
/// unlike Rev 2 — packing needs only the sender's *signing* secret.
pub fn pack_with_hops(
    body: &[u8],
    message_type: MessageType,
    hops: &[String],
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; 32],
    receiver_encryption_key: &[u8; 32],
) -> Result<PackedMessage, TspError> {
    pack_inner(
        body,
        message_type,
        hops,
        sender_vid,
        receiver_vid,
        sender_signing_key,
        receiver_encryption_key,
        None,
        &Padding::None,
        true,
        PkaeScheme::HpkeBase,
    )
}

/// Pack a padding message (`XPAD`) — one that carries nothing but its own
/// metadata (Rev 3 §9.3).
///
/// Two uses, both from the specification.
///
/// Traffic shaping: §11 observes that "timing, size, and frequency survive
/// encryption, nesting, and routing alike", so an observer of a hop learns when
/// a relationship is busy even when it learns nothing else. A message with no
/// content still occupies all three, so padding messages let an endpoint spend
/// them deliberately. Combine with a [`Padding`] to choose the size.
///
/// Prompting a peer to notice a rotation: §7.4.3 has an endpoint that rotated
/// because its keys may have been compromised send one to each peer, since "a
/// peer holding stale key state will fail to verify it and will therefore
/// obtain the new key state, whereas a peer that receives nothing has no
/// occasion to". Because it is signed with the new keys, an adversary holding
/// the old ones cannot produce it.
///
/// Each message carries a fresh nonce, so two between the same pair do not look
/// alike on the wire.
pub fn pack_padding_message(
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; 32],
    receiver_encryption_key: &[u8; 32],
    padding: &Padding,
) -> Result<PackedMessage, TspError> {
    pack_inner(
        &[],
        MessageType::PaddingOnly,
        &[],
        sender_vid,
        receiver_vid,
        sender_signing_key,
        receiver_encryption_key,
        None,
        padding,
        true,
        PkaeScheme::HpkeBase,
    )
}

/// Pack a message that is signed but **not** encrypted (Rev 3 §3.5).
///
/// The payload travels in the clear, so anyone who handles the message can read
/// it. It is still signed — §5.4: "Signing at this layer is required in either
/// case, as it is for all TSP messages" — so what is given up is privacy, not
/// authenticity or the sender binding.
///
/// For a payload meant to be public. §5.4 gives the case: a source that does
/// not require confidentiality with respect to the intermediaries "MAY send the
/// endpoint-to-endpoint message as a non-confidential (signed-only) message,
/// and the intermediaries will be able to read it".
///
/// Refused for a nested or routed message. §4 requires the *outer* message of a
/// nesting to be confidential, because it is that encryption which conceals the
/// inner message's metadata — a signed-only outer would carry the inner in
/// plain view and defeat the arrangement. An inner message may be signed-only,
/// and this packs one; it is the wrapper that may not be.
pub fn pack_signed_only(
    payload: &[u8],
    message_type: MessageType,
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; 32],
) -> Result<PackedMessage, TspError> {
    if matches!(message_type, MessageType::Nested | MessageType::Routed) {
        return Err(TspError::InvalidMessage(
            "a nested or routed message must be confidential: its encryption is what conceals \
             the inner message's metadata"
                .into(),
        ));
    }
    pack_inner(
        payload,
        message_type,
        &[],
        sender_vid,
        receiver_vid,
        sender_signing_key,
        // Unused: nothing is sealed, so there is no recipient key to seal to.
        &[0u8; 32],
        None,
        &Padding::None,
        false,
        PkaeScheme::HpkeBase,
    )
}

/// Like [`pack`], but pads the payload so the message's size carries less
/// information (Rev 3 §9.2, §11).
///
/// A message's size survives encryption, nesting and routing alike, so an
/// observer of any hop learns it whatever else is concealed.
/// [`Padding::ToMultipleOf`] replaces a continuum of sizes with buckets.
pub fn pack_padded(
    payload: &[u8],
    message_type: MessageType,
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; 32],
    receiver_encryption_key: &[u8; 32],
    padding: &Padding,
) -> Result<PackedMessage, TspError> {
    pack_inner(
        payload,
        message_type,
        &[],
        sender_vid,
        receiver_vid,
        sender_signing_key,
        receiver_encryption_key,
        None,
        padding,
        true,
        PkaeScheme::HpkeBase,
    )
}

/// Pack an invite that introduces `new_vid` over this relationship (Rev 3
/// §7.2.5, parallel relationship forming).
///
/// `new_vid_signing_key` signs `Signature_new`, which covers the message's
/// digest and so cannot be produced before packing — which is why the key is
/// needed here rather than the caller signing beforehand.
#[allow(clippy::too_many_arguments)]
pub fn pack_referral_invite(
    control: &ControlMessage,
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; 32],
    new_vid_signing_key: &[u8; 32],
    receiver_encryption_key: &[u8; 32],
) -> Result<PackedMessage, TspError> {
    if control.referral.is_none() {
        return Err(TspError::InvalidMessage(
            "pack_referral_invite needs a control message carrying a referral".into(),
        ));
    }
    pack_inner(
        &control.encode(),
        MessageType::Control,
        &[],
        sender_vid,
        receiver_vid,
        sender_signing_key,
        receiver_encryption_key,
        Some(new_vid_signing_key),
        &Padding::None,
        true,
        PkaeScheme::HpkeBase,
    )
}

#[allow(clippy::too_many_arguments)]
fn pack_inner(
    body: &[u8],
    message_type: MessageType,
    hops: &[String],
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; 32],
    receiver_encryption_key: &[u8; 32],
    referral_signing_key: Option<&[u8; 32]>,
    padding: &Padding,
    confidential: bool,
    scheme: PkaeScheme,
) -> Result<PackedMessage, TspError> {
    pack_inner_with(
        body,
        message_type,
        hops,
        sender_vid,
        receiver_vid,
        sender_signing_key,
        receiver_encryption_key,
        referral_signing_key,
        padding,
        confidential,
        scheme,
        &FixedInputs::FRESH,
    )
}

#[allow(clippy::too_many_arguments)]
fn pack_inner_with(
    body: &[u8],
    message_type: MessageType,
    hops: &[String],
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; 32],
    receiver_encryption_key: &[u8; 32],
    referral_signing_key: Option<&[u8; 32]>,
    padding: &Padding,
    confidential: bool,
    scheme: PkaeScheme,
    fixed: &FixedInputs,
) -> Result<PackedMessage, TspError> {
    // 1. Envelope fields. These are the HPKE-Base AAD.
    let envelope = Envelope::new(message_type, sender_vid, receiver_vid);
    let envelope_fields = envelope.encode_fields()?;

    // 2. Plaintext payload frame, and the thread digest it carries.
    let (payload_frame, thread_digest) = encode_payload_frame_with(
        scheme,
        body,
        message_type,
        hops,
        sender_vid,
        &envelope_fields,
        referral_signing_key,
        padding,
        fixed,
    )?;

    // 3. Either seal the payload, or carry it in the clear.
    //
    // Rev 3 §3.5: a message is "entirely confidential, or entirely
    // non-confidential (signed only), but never mixed". A signed-only message
    // is an `-E` frame whose payload sits where the ciphertext field would be;
    // Rev 2's separate `-S` wrapper is gone. It is still signed — §5.4:
    // "Signing at this layer is required in either case, as it is for all TSP
    // messages" — so what it gives up is privacy, not authenticity.
    let body = if confidential {
        let ciphertext = match scheme {
            PkaeScheme::HpkeBase => {
                // `aad` binds the ciphertext to the version and both VIDs;
                // `info` is the fixed protocol code.
                let sealed = match &fixed.ephemeral {
                    None => hpke::seal(
                        &payload_frame,
                        &envelope_fields,
                        receiver_encryption_key,
                        wire::TSP_INFO,
                    )?,
                    Some(ikm_e) => hpke::seal_with_ikm_e(
                        &payload_frame,
                        &envelope_fields,
                        receiver_encryption_key,
                        wire::TSP_INFO,
                        ikm_e,
                    )?,
                };

                // Ciphertext field: `enc ‖ ct`, with the AEAD tag inside `ct`.
                // Rev 2 put `enc` at the end.
                let mut ciphertext = Vec::with_capacity(ENC_LEN + sealed.ciphertext.len());
                ciphertext.extend_from_slice(&sealed.enc);
                ciphertext.extend_from_slice(&sealed.ciphertext);
                ciphertext
            }
            // A sealed box takes no associated data — there is nowhere to bind
            // the envelope — which is why §8 requires the sender VID inside the
            // payload instead. The field is `ephemeral_pk ‖ MAC ‖ ct`.
            PkaeScheme::SealedBox => match &fixed.ephemeral {
                None => crate::crypto::sealed_box::seal(&payload_frame, receiver_encryption_key)?,
                Some(sk_em) => crate::crypto::sealed_box::seal_with_ephemeral(
                    &payload_frame,
                    receiver_encryption_key,
                    sk_em,
                )?,
            },
        };

        let mut field = Vec::new();
        wire::encode_variable_data(scheme.ciphertext_code(), &ciphertext, &mut field);
        field
    } else {
        payload_frame
    };

    // 4. Close the `-E` frame over the fields and the body, then sign it.
    let mut wire_bytes = envelope::finalize_frame(&envelope_fields, &body)?;
    let signature = signing::sign(&wire_bytes, sender_signing_key)?;
    encode_signature_frame(&signature, &mut wire_bytes);

    Ok(PackedMessage {
        bytes: wire_bytes,
        thread_digest,
    })
}

/// Byte-reproducible packing, for regenerating the specification's test
/// vectors. **Never use it to send a message.**
///
/// Behind the non-default `test-vectors` feature and hidden from the docs.
///
/// # Why this is unsafe outside a test
///
/// Both PKAE schemes get their confidentiality from an ephemeral X25519 key
/// that is fresh for every message. Fixing it — which is the only way to make
/// the output reproducible — breaks that:
///
/// * **HPKE-Base.** The key and the AEAD nonce derive from the ephemeral key
///   and the recipient's key alone. Two messages to one recipient under the
///   same `ikm_e` use the same ChaCha20 key *and* nonce, so XORing their
///   ciphertexts yields the XOR of their plaintexts, and the Poly1305 key is
///   reused too, which lets an observer forge.
/// * **Sealed box.** The same holds for XSalsa20-Poly1305, and the shared
///   ephemeral public key, which travels in the clear, links every such message
///   to one sender: the anonymity the scheme exists for is gone.
///
/// And `ikm_e` or `skEm` taken from a published vector is public, so anyone can
/// open a message packed with it.
///
/// The specification's Appendix A publishes exactly this material (`ikmE`,
/// `skEm`) so an implementation can prove it produces the vector's bytes, not
/// only that it opens them. That is the only use this module has.
#[cfg(feature = "test-vectors")]
#[doc(hidden)]
pub mod insecure_deterministic {
    use super::{FixedInputs, NONCE_LEN, PackedMessage, Padding, PkaeScheme};
    use crate::error::TspError;
    use crate::message::MessageType;

    /// How the payload is protected, with the ephemeral material each scheme
    /// takes. The pairing is fixed by the type, so an `ikmE` cannot be handed to
    /// the sealed box or the reverse.
    #[derive(Debug, Clone, Copy)]
    pub enum Protection {
        /// HPKE-Base, with the ephemeral key `DeriveKeyPair(ikm_e)` (RFC 9180
        /// §7.1.3) — Appendix A's `ikmE`.
        HpkeBase {
            /// The `DeriveKeyPair` input.
            ikm_e: [u8; 32],
        },
        /// The libsodium sealed box, with this ephemeral X25519 secret —
        /// Appendix A's `skEm`.
        SealedBox {
            /// The ephemeral secret key.
            ephemeral_secret: [u8; 32],
        },
        /// Signed only (§3.5). Ed25519 is deterministic, so there is nothing
        /// to fix; offered here so every vector goes through one entry point.
        SignedOnly,
    }

    /// What the ESSR sender field carries.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum PayloadSender {
        /// The sender VID — what every public packing function writes.
        #[default]
        Present,
        /// The NULL VID `4BAA`. §3.7 permits it only in a non-confidential
        /// payload, and the signed-only vector uses it. Refused for a sealed
        /// payload under either scheme: Rev 3 allowed it under HPKE-Base, 1.0
        /// does not.
        Null,
    }

    /// Everything a vector fixes besides its keys and payload.
    #[derive(Debug, Clone, Default)]
    pub struct Options<'a> {
        /// The ESSR sender field.
        pub payload_sender: PayloadSender,
        /// The padding field.
        pub padding: Padding,
        /// The route of a [`MessageType::Routed`] message; empty otherwise.
        pub hops: &'a [String],
        /// The nonce of a [`MessageType::PaddingOnly`] message. An invite's
        /// nonce is already the caller's, in [`ControlMessage::nonce`].
        ///
        /// [`ControlMessage::nonce`]: crate::message::control::ControlMessage::nonce
        pub pad_nonce: Option<[u8; NONCE_LEN]>,
        /// The introduced VID's signing key, for a referral invite.
        pub referral_signing_key: Option<&'a [u8; 32]>,
    }

    /// Pack a message whose every byte is determined by the arguments. See the
    /// module documentation for why this must never carry a real message.
    ///
    /// `body` is what the public functions take: application bytes, an
    /// encoded [`ControlMessage`](crate::message::control::ControlMessage), or
    /// the raw inner message of a nested or routed message.
    /// `receiver_encryption_key` is ignored under [`Protection::SignedOnly`].
    #[allow(clippy::too_many_arguments)]
    pub fn pack_insecure_deterministic(
        body: &[u8],
        message_type: MessageType,
        sender_vid: &str,
        receiver_vid: &str,
        sender_signing_key: &[u8; 32],
        receiver_encryption_key: &[u8; 32],
        protection: Protection,
        options: &Options<'_>,
    ) -> Result<PackedMessage, TspError> {
        let (scheme, confidential, ephemeral) = match protection {
            Protection::HpkeBase { ikm_e } => (PkaeScheme::HpkeBase, true, Some(ikm_e)),
            Protection::SealedBox { ephemeral_secret } => {
                (PkaeScheme::SealedBox, true, Some(ephemeral_secret))
            }
            Protection::SignedOnly => (PkaeScheme::HpkeBase, false, None),
        };
        if !confidential && matches!(message_type, MessageType::Nested | MessageType::Routed) {
            return Err(TspError::InvalidMessage(
                "a nested or routed message must be confidential".into(),
            ));
        }
        if confidential && options.payload_sender == PayloadSender::Null {
            return Err(TspError::InvalidMessage(
                "a confidential payload must name its sender".into(),
            ));
        }
        match (message_type, options.hops.len()) {
            (MessageType::Routed, 0) => {
                return Err(TspError::InvalidMessage(
                    "a routed message requires at least one hop".into(),
                ));
            }
            (MessageType::Routed, n) if n > crate::message::routed::MAX_HOPS => {
                return Err(TspError::InvalidMessage(format!(
                    "route has {n} hops, exceeds maximum of {}",
                    crate::message::routed::MAX_HOPS
                )));
            }
            (MessageType::Routed, _) | (_, 0) => {}
            _ => {
                return Err(TspError::InvalidMessage(
                    "only a routed message carries hops".into(),
                ));
            }
        }

        super::pack_inner_with(
            body,
            message_type,
            options.hops,
            sender_vid,
            receiver_vid,
            sender_signing_key,
            receiver_encryption_key,
            options.referral_signing_key,
            &options.padding,
            confidential,
            scheme,
            &FixedInputs {
                ephemeral,
                pad_nonce: options.pad_nonce,
                null_payload_sender: options.payload_sender == PayloadSender::Null,
            },
        )
    }
}

/// Pack a direct TSP message between two endpoints whose VIDs declare
/// post-quantum key types (§8.1, §8.2.1).
///
/// Deliberately narrower than [`pack`]: direct messages only, no hops, no
/// padding, no referral. Those all sit in the payload frame, which is identical
/// across key types — what differs here is only the KEM and the signature — so
/// widening this is plumbing rather than protocol. It is kept narrow until the
/// VID model carries keys of these sizes and there is something to plumb it to;
/// see `docs/tsp/post-quantum.md`.
///
/// Both key types must be post-quantum together, which is not a limitation of
/// this function but of the specification's vector suite and of §8.1: an
/// endpoint signs with the key type its VID declares, and a VID declaring
/// ML-DSA-65 for signing and X25519 for encryption is a shape nothing tests.
#[cfg(feature = "pq")]
pub fn pack_pq(
    payload: &[u8],
    message_type: MessageType,
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: &[u8; crate::crypto::ml_dsa::SK_LEN],
    receiver_encryption_key: &[u8; crate::crypto::hpke_pq::PK_LEN],
) -> Result<PackedMessage, TspError> {
    use crate::crypto::{hpke_pq, ml_dsa};

    let envelope = Envelope::new(message_type, sender_vid, receiver_vid);
    let envelope_fields = envelope.encode_fields()?;

    let (payload_frame, thread_digest) = encode_payload_frame(
        PkaeScheme::HpkeBase,
        payload,
        message_type,
        &[],
        sender_vid,
        &envelope_fields,
        None,
        &Padding::None,
    )?;

    let sealed = hpke_pq::seal(
        &payload_frame,
        &envelope_fields,
        receiver_encryption_key,
        wire::TSP_INFO,
    )?;

    let mut ciphertext = Vec::with_capacity(hpke_pq::ENC_LEN + sealed.ciphertext.len());
    ciphertext.extend_from_slice(sealed.enc.as_slice());
    ciphertext.extend_from_slice(&sealed.ciphertext);

    let mut body = Vec::new();
    wire::encode_variable_data(wire::TSP_HPKE_BASE_CIPHERTEXT, &ciphertext, &mut body);

    let mut wire_bytes = envelope::finalize_frame(&envelope_fields, &body)?;
    let signature = ml_dsa::sign(&wire_bytes, sender_signing_key)?;
    encode_ml_dsa_signature_frame(&signature, &mut wire_bytes);

    Ok(PackedMessage {
        bytes: wire_bytes,
        thread_digest,
    })
}

/// The sender's private signing key, tagged with its signature scheme (§8.1).
///
/// Which one a message carries is the sender's choice among the keys its VID
/// publishes; [`crate::vid::sender_signing_scheme`] gives the rule.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum SigningKey<'a> {
    /// Ed25519, the 32-byte private key.
    Ed25519(&'a [u8; 32]),
    /// ML-DSA-65 from its 32-byte seed, the form a key store holds.
    #[cfg(feature = "pq")]
    MlDsa65Seed(&'a [u8; crate::crypto::ml_dsa::SEED_LEN]),
    /// ML-DSA-65 from its 4032-byte expanded key, the form the specification's
    /// vectors publish.
    #[cfg(feature = "pq")]
    MlDsa65Expanded(&'a [u8; crate::crypto::ml_dsa::SK_LEN]),
}

impl std::fmt::Debug for SigningKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = match self {
            SigningKey::Ed25519(_) => "Ed25519",
            #[cfg(feature = "pq")]
            SigningKey::MlDsa65Seed(_) => "MlDsa65Seed",
            #[cfg(feature = "pq")]
            SigningKey::MlDsa65Expanded(_) => "MlDsa65Expanded",
        };
        f.debug_tuple(scheme).field(&"[REDACTED]").finish()
    }
}

impl SigningKey<'_> {
    /// The scheme this key signs under.
    pub fn scheme(&self) -> SignatureScheme {
        match self {
            SigningKey::Ed25519(_) => SignatureScheme::Ed25519,
            #[cfg(feature = "pq")]
            SigningKey::MlDsa65Seed(_) | SigningKey::MlDsa65Expanded(_) => SignatureScheme::MlDsa65,
        }
    }
}

/// The receiver's public encryption key, tagged with its KEM (§8.2).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum EncryptionKey<'a> {
    /// `DHKEM(X25519, HKDF-SHA256)`, KEM `0x0020`: a 32-byte key.
    X25519(&'a [u8; 32]),
    /// The `MLKEM768-X25519` hybrid, KEM `0x647a`: a 1216-byte key.
    #[cfg(feature = "pq")]
    MlKem768X25519(&'a [u8; crate::crypto::hpke_pq::PK_LEN]),
}

/// A TSP signature scheme (§8.1), as a message's signature attachment says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureScheme {
    /// Ed25519, under the indexed code `B#`.
    Ed25519,
    /// ML-DSA-65, under `1AAQ` (provisional).
    MlDsa65,
}

/// Which scheme signed `wire_bytes`, read from its signature attachment
/// without verifying anything.
///
/// For a receiver whose sender publishes keys of both schemes: it picks the
/// verifying key of the scheme the message names, then verifies with it. That
/// is safe because both keys belong to the sender's VID; what it must not do
/// is accept a scheme its policy refuses, which is what `require_pq` on
/// [`unpack_trying`] is for. A frame that does not parse is an error.
pub fn signature_scheme(wire_bytes: &[u8]) -> Result<SignatureScheme, TspError> {
    let decoded = Envelope::decode_full(wire_bytes)?;
    let mut pos = decoded.content_end;
    match decode_any_signature_frame(wire_bytes, &mut pos)? {
        Signature::Ed25519(_) => Ok(SignatureScheme::Ed25519),
        #[cfg(feature = "pq")]
        Signature::MlDsa65(_) => Ok(SignatureScheme::MlDsa65),
    }
}

/// The bytes that looking for the key of one message may hash: each key tried
/// hashes the whole message. A message larger than this has one key tried.
const SEARCH_BYTES: usize = 2 * 1024 * 1024;
/// The keys tried for a small message: as many as a DID document may list
/// under `authentication` (`affinidi_did_common::key_limits`).
const MAX_KEYS_TRIED: usize = 64;

/// How many keys are tried for a signature over `len` bytes.
pub(crate) fn keys_tried(len: usize) -> usize {
    (SEARCH_BYTES / len.max(1)).clamp(1, MAX_KEYS_TRIED)
}

/// The position in `keys` of the key that signed `wire_bytes`, or `None`.
/// Nothing is decrypted.
///
/// For a sender whose VID lists several signing keys, as it does while a key
/// is being replaced: the message does not say which of them signed it (an
/// index other than 0 is refused, and 0 is what every sender writes). Pass the
/// keys the VID lists now and no other. Keys of another scheme than the
/// signature's are skipped.
///
/// Keys are tried in order, as many as the size of the message allows: 64 up to
/// 32 KiB, 4 at 512 KiB, 2 at 1 MiB, and one above that.
pub fn signing_key_index(wire_bytes: &[u8], keys: &[VerifyingKey<'_>]) -> Option<usize> {
    let decoded = Envelope::decode_full(wire_bytes).ok()?;
    let mut pos = decoded.content_end;
    let signature = decode_any_signature_frame(wire_bytes, &mut pos).ok()?;
    let signable = wire_bytes.get(..decoded.content_end)?;
    keys.iter()
        .enumerate()
        .filter(|(_, key)| signature.is_of_scheme(key))
        .take(keys_tried(signable.len()))
        .find(|(_, key)| verify_signature(signable, &signature, **key).is_ok())
        .map(|(index, _)| index)
}

/// Pack a direct TSP message with keys of any supported type: an Ed25519 or
/// ML-DSA-65 signature, sealed under HPKE-Base to an X25519 or
/// `MLKEM768-X25519` key.
///
/// The general form of [`pack`] (Ed25519 and X25519) and [`pack_pq`] (ML-DSA-65
/// and the hybrid), including the mixed shapes a VID with both kinds of keys
/// produces. No hops and no padding, like [`pack_pq`]; a routed layer is
/// [`crate::message::routed::pack_routed_with_keys`].
///
/// Choose the signing key with [`crate::vid::sender_signing_scheme`] and the
/// encryption key with [`crate::vid::tsp_encryption_key`].
pub fn pack_with_keys(
    payload: &[u8],
    message_type: MessageType,
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: SigningKey<'_>,
    receiver_encryption_key: EncryptionKey<'_>,
) -> Result<PackedMessage, TspError> {
    pack_with_keys_and_hops(
        payload,
        message_type,
        &[],
        sender_vid,
        receiver_vid,
        sender_signing_key,
        receiver_encryption_key,
    )
}

/// [`pack_with_keys`] carrying a routing `hops` list in the payload frame, as
/// [`pack_with_hops`] does for [`pack`]. The hop list sits in the payload
/// frame, which is the same whatever the key types, so this is the routed
/// layer of [`crate::message::routed::pack_routed_with_keys`].
pub(crate) fn pack_with_keys_and_hops(
    payload: &[u8],
    message_type: MessageType,
    hops: &[String],
    sender_vid: &str,
    receiver_vid: &str,
    sender_signing_key: SigningKey<'_>,
    receiver_encryption_key: EncryptionKey<'_>,
) -> Result<PackedMessage, TspError> {
    let envelope = Envelope::new(message_type, sender_vid, receiver_vid);
    let envelope_fields = envelope.encode_fields()?;

    let (payload_frame, thread_digest) = encode_payload_frame_with(
        PkaeScheme::HpkeBase,
        payload,
        message_type,
        hops,
        sender_vid,
        &envelope_fields,
        None,
        &Padding::None,
        &FixedInputs::FRESH,
    )?;

    let ciphertext = match receiver_encryption_key {
        EncryptionKey::X25519(key) => {
            let sealed = hpke::seal(&payload_frame, &envelope_fields, key, wire::TSP_INFO)?;
            let mut ciphertext = Vec::with_capacity(ENC_LEN + sealed.ciphertext.len());
            ciphertext.extend_from_slice(&sealed.enc);
            ciphertext.extend_from_slice(&sealed.ciphertext);
            ciphertext
        }
        #[cfg(feature = "pq")]
        EncryptionKey::MlKem768X25519(key) => {
            use crate::crypto::hpke_pq;
            let sealed = hpke_pq::seal(&payload_frame, &envelope_fields, key, wire::TSP_INFO)?;
            let mut ciphertext = Vec::with_capacity(hpke_pq::ENC_LEN + sealed.ciphertext.len());
            ciphertext.extend_from_slice(sealed.enc.as_slice());
            ciphertext.extend_from_slice(&sealed.ciphertext);
            ciphertext
        }
    };

    let mut body = Vec::new();
    wire::encode_variable_data(wire::TSP_HPKE_BASE_CIPHERTEXT, &ciphertext, &mut body);

    let mut wire_bytes = envelope::finalize_frame(&envelope_fields, &body)?;
    match sender_signing_key {
        SigningKey::Ed25519(key) => {
            let signature = signing::sign(&wire_bytes, key)?;
            encode_signature_frame(&signature, &mut wire_bytes);
        }
        #[cfg(feature = "pq")]
        SigningKey::MlDsa65Seed(seed) => {
            let signature = crate::crypto::ml_dsa::sign_with_seed(&wire_bytes, seed)?;
            encode_ml_dsa_signature_frame(&signature, &mut wire_bytes);
        }
        #[cfg(feature = "pq")]
        SigningKey::MlDsa65Expanded(key) => {
            let signature = crate::crypto::ml_dsa::sign(&wire_bytes, key)?;
            encode_ml_dsa_signature_frame(&signature, &mut wire_bytes);
        }
    }

    Ok(PackedMessage {
        bytes: wire_bytes,
        thread_digest,
    })
}

/// The receiver's private key, tagged with the KEM it belongs to.
///
/// The tag is not redundant with the key bytes: both KEMs take a 32-byte
/// private key — `draft-ietf-hpke-pq` defines the hybrid's as a seed —  so
/// nothing about the value says which one it is, and choosing wrong is a
/// decapsulation failure that reads as a bad key. §8.2.1 settles it from the
/// recipient VID's declared key type, which is where a caller gets this from.
#[derive(Debug, Clone, Copy)]
pub enum DecryptionKey<'a> {
    /// `DHKEM(X25519, HKDF-SHA256)`, KEM `0x0020`.
    X25519(&'a [u8; 32]),
    /// The `MLKEM768-X25519` hybrid, KEM `0x647a`. The key is a 32-byte seed.
    #[cfg(feature = "pq")]
    MlKem768X25519(&'a [u8; crate::crypto::hpke_pq::SK_LEN]),
}

/// The sender's public verification key, tagged with its signature scheme.
#[derive(Debug, Clone, Copy)]
pub enum VerifyingKey<'a> {
    /// Ed25519, 32 bytes.
    Ed25519(&'a [u8; 32]),
    /// ML-DSA-65, 1952 bytes.
    #[cfg(feature = "pq")]
    MlDsa65(&'a [u8; crate::crypto::ml_dsa::PK_LEN]),
}

/// Unpack a direct TSP message signed with Ed25519 and sealed to an X25519 key.
///
/// The signature is verified before anything is decrypted, and the AAD is
/// rebuilt from the received envelope bytes so that a ciphertext sealed under a
/// different sender or receiver will not open.
pub fn unpack(
    wire_bytes: &[u8],
    receiver_decryption_key: &[u8; 32],
    sender_signing_key: &[u8; 32],
) -> Result<UnpackedMessage, TspError> {
    unpack_with(
        wire_bytes,
        DecryptionKey::X25519(receiver_decryption_key),
        VerifyingKey::Ed25519(sender_signing_key),
    )
}

/// Unpack a TSP message with keys of any supported type.
///
/// [`unpack`] is this with both keys classical, and remains the entry point for
/// every caller whose VIDs are Ed25519 and X25519 — which, until the VID model
/// carries post-quantum key sizes, is all of them outside the vector suite. See
/// `docs/tsp/post-quantum.md`.
pub fn unpack_with(
    wire_bytes: &[u8],
    receiver_decryption_key: DecryptionKey<'_>,
    sender_signing_key: VerifyingKey<'_>,
) -> Result<UnpackedMessage, TspError> {
    let result = unpack_inner(wire_bytes, receiver_decryption_key, sender_signing_key);

    // Attribute a failure to the revision when the revision can explain it.
    //
    // §9.1 uses MINOR to track the CESR code table a revision pins, so a frame
    // whose MINOR is not ours was built against a table this build does not
    // have, and that is the likeliest reason it would not parse. Only likeliest,
    // not certain — a corrupt frame of our own revision fails too — so this
    // wraps the real error rather than replacing it, and only once parsing has
    // already failed. A message that decodes is never second-guessed on its
    // MINOR: §9.1's semver reading makes minor differences carryable, and
    // rejecting one we could read would break exactly that.
    let Err(source) = result else {
        return result;
    };
    let mut pos = 0;
    match wire::decode_frame_version(wire_bytes, &mut pos) {
        Ok((major, minor)) if (major, minor) != wire::TSP_VERSION => {
            Err(TspError::RevisionMismatch {
                found_major: major,
                found_minor: minor,
                supported_major: wire::TSP_VERSION.0,
                supported_minor: wire::TSP_VERSION.1,
                source: Box::new(source),
            })
        }
        _ => Err(source),
    }
}

/// The KEM that opened a message, and which of the caller's keys it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenedWith {
    /// The message was signed only (§3.5): no KEM, no key.
    SignedOnly,
    /// `DHKEM(X25519, HKDF-SHA256)`, HPKE-Base or the sealed box, with the key at
    /// `index` in the slice the caller passed.
    X25519 {
        /// Index into the caller's keys.
        index: usize,
    },
    /// The `MLKEM768-X25519` hybrid, with the key at `index` in the caller's slice.
    MlKem768X25519 {
        /// Index into the caller's keys.
        index: usize,
    },
}

impl OpenedWith {
    /// Whether the message was protected by the post-quantum hybrid KEM.
    pub fn is_post_quantum(self) -> bool {
        matches!(self, OpenedWith::MlKem768X25519 { .. })
    }
}

/// The body of a received message, as far as choosing a decryption key needs it.
enum BodyKind {
    SignedOnly,
    SealedBox,
    /// HPKE-Base, with the length of `CONCAT(enc, ct)`.
    HpkeBase(usize),
}

fn body_kind(wire_bytes: &[u8]) -> Result<BodyKind, TspError> {
    let decoded = Envelope::decode_full(wire_bytes)?;
    let mut pos = decoded.header_len;
    if let Some(range) =
        wire::decode_variable_data_range(wire::TSP_HPKE_BASE_CIPHERTEXT, wire_bytes, &mut pos)
    {
        return Ok(BodyKind::HpkeBase(range.len()));
    }
    let mut pos = decoded.header_len;
    if wire::decode_variable_data_range(wire::TSP_SEALED_BOX_CIPHERTEXT, wire_bytes, &mut pos)
        .is_some()
    {
        return Ok(BodyKind::SealedBox);
    }
    Ok(BodyKind::SignedOnly)
}

/// Unpack a message sealed to one of several keys the receiver holds, when the
/// message itself does not say which.
///
/// TSP Rev 3 §8.2.2 selects the KEM by the receiver's key type and §9.2.10 has
/// no ciphertext code naming it, so a receiver that publishes both an
/// `MLKEM768-X25519` key and an X25519 key cannot tell from the bytes which one
/// a sender used (`keys/_shared/0.5` §10.3). This tries them in the order that
/// section gives: every hybrid key first, then every X25519 key. HPKE binds the
/// KEM identifier into the key schedule, so a wrong key fails at the AEAD tag
/// rather than yielding plaintext, and only that failure moves on to the next
/// key. Any other failure — a bad signature, a malformed frame — is returned at
/// once.
///
/// - **`decryption_keys`**: the receiver's *active* keys only. A retired or
///   revoked key must not be passed: §10.3 forbids trying it, and this function
///   cannot tell.
/// - **`require_pq`**: the receiver's effective posture is `pq`
///   (`vta/dids/_shared/0.5` §21.6 item 3). Then no X25519 key is tried, a
///   signed-only, sealed-box or classically signed message is refused, and so is a ciphertext
///   too short to be the hybrid's, all with [`TspError::PqRequired`].
///
/// A ciphertext shorter than the hybrid's encapsulated key and tag
/// (`hpke_pq::ENC_LEN + hpke_pq::TAG_LEN`) can only be X25519's, so the hybrid
/// keys are skipped for it without a decapsulation.
///
/// Returns the message and [`OpenedWith`], so the caller can seal its reply
/// under the same KEM and record which key opened it (§10.3).
pub fn unpack_trying(
    wire_bytes: &[u8],
    decryption_keys: &[DecryptionKey<'_>],
    sender_signing_key: VerifyingKey<'_>,
    require_pq: bool,
) -> Result<(UnpackedMessage, OpenedWith), TspError> {
    if require_pq && matches!(sender_signing_key, VerifyingKey::Ed25519(_)) {
        return Err(TspError::PqRequired(
            "the sender's signature is Ed25519, not ML-DSA-65".into(),
        ));
    }

    let x25519 = || {
        decryption_keys
            .iter()
            .enumerate()
            .filter(|(_, k)| matches!(k, DecryptionKey::X25519(_)))
    };

    match body_kind(wire_bytes)? {
        BodyKind::SignedOnly => {
            // A signed-only message has no confidentiality at all, so a `pq`
            // receiver refuses it like any other unencrypted message (§21.6).
            if require_pq {
                return Err(TspError::PqRequired(
                    "a signed-only message is not encrypted".into(),
                ));
            }
            // No KEM, so no key is used; any one satisfies the signature.
            let key = decryption_keys
                .first()
                .copied()
                .ok_or_else(|| TspError::InvalidMessage("no decryption key supplied".into()))?;
            unpack_with(wire_bytes, key, sender_signing_key).map(|m| (m, OpenedWith::SignedOnly))
        }
        BodyKind::SealedBox => {
            if require_pq {
                return Err(TspError::PqRequired(
                    "the libsodium sealed box is X25519 only".into(),
                ));
            }
            try_keys(wire_bytes, x25519(), sender_signing_key, |index| {
                OpenedWith::X25519 { index }
            })
        }
        BodyKind::HpkeBase(len) => {
            // The hybrid keys' tag failure, returned when no X25519 key follows.
            #[allow(unused_mut)]
            let mut hybrid_failure: Option<TspError> = None;
            #[cfg(feature = "pq")]
            {
                use crate::crypto::hpke_pq;
                let hybrid_fits = len >= hpke_pq::ENC_LEN + hpke_pq::TAG_LEN;
                if require_pq && !hybrid_fits {
                    return Err(TspError::PqRequired(
                        "the ciphertext is too short to be sealed to the hybrid key".into(),
                    ));
                }
                let hybrid = decryption_keys
                    .iter()
                    .enumerate()
                    .filter(|(_, k)| matches!(k, DecryptionKey::MlKem768X25519(_)));
                if hybrid_fits && hybrid.clone().next().is_some() {
                    match try_keys(wire_bytes, hybrid, sender_signing_key, |index| {
                        OpenedWith::MlKem768X25519 { index }
                    }) {
                        Ok(opened) => return Ok(opened),
                        Err(e) if require_pq => return Err(e),
                        Err(e @ TspError::Hpke(_)) => hybrid_failure = Some(e),
                        Err(e) => return Err(e),
                    }
                }
            }
            #[cfg(not(feature = "pq"))]
            let _ = len;
            if require_pq {
                return Err(TspError::PqRequired(
                    "no post-quantum decryption key opens this message".into(),
                ));
            }
            if let Some(e) = hybrid_failure
                && x25519().next().is_none()
            {
                return Err(e);
            }
            try_keys(wire_bytes, x25519(), sender_signing_key, |index| {
                OpenedWith::X25519 { index }
            })
        }
    }
}

/// [`unpack_trying`] for a sender whose VID lists several signing keys of the
/// scheme the message is signed under, as it does while it replaces one.
///
/// **`sender_signing_keys`**: the keys the VID lists now, in its order, and no
/// other. The first is tried as [`unpack_trying`] would. Only when the signature
/// does not verify with it are the others searched ([`signing_key_index`]), and
/// the message is opened with the one that fits. The error is the one for the
/// first key when none does.
pub fn unpack_signed_by_any(
    wire_bytes: &[u8],
    decryption_keys: &[DecryptionKey<'_>],
    sender_signing_keys: &[VerifyingKey<'_>],
    require_pq: bool,
) -> Result<(UnpackedMessage, OpenedWith), TspError> {
    let Some((first, others)) = sender_signing_keys.split_first() else {
        return Err(TspError::Verification(
            "the sender lists no signing key of the signature's scheme".into(),
        ));
    };
    match unpack_trying(wire_bytes, decryption_keys, *first, require_pq) {
        Err(e) if e.is_verification() => match signing_key_index(wire_bytes, others) {
            Some(index) => unpack_trying(wire_bytes, decryption_keys, others[index], require_pq),
            None => Err(e),
        },
        result => result,
    }
}

/// Try `keys` in turn; a failure at the AEAD tag moves to the next one, any other
/// failure is returned. The last tag failure is returned when none opens it.
fn try_keys<'k, 'a: 'k>(
    wire_bytes: &[u8],
    keys: impl Iterator<Item = (usize, &'k DecryptionKey<'a>)>,
    sender_signing_key: VerifyingKey<'_>,
    opened: impl Fn(usize) -> OpenedWith,
) -> Result<(UnpackedMessage, OpenedWith), TspError> {
    let mut last = None;
    for (index, key) in keys {
        match unpack_with(wire_bytes, *key, sender_signing_key) {
            Ok(message) => return Ok((message, opened(index))),
            Err(e @ (TspError::Hpke(_) | TspError::SealedBox(_))) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        TspError::InvalidMessage("no decryption key of the message's KEM was supplied".into())
    }))
}

fn verify_signature(
    signable: &[u8],
    signature: &Signature,
    key: VerifyingKey<'_>,
) -> Result<(), TspError> {
    match (signature, key) {
        (Signature::Ed25519(sig), VerifyingKey::Ed25519(key)) => {
            signing::verify(signable, sig, key)
        }
        #[cfg(feature = "pq")]
        (Signature::MlDsa65(sig), VerifyingKey::MlDsa65(key)) => {
            crate::crypto::ml_dsa::verify(signable, sig, key)
        }
        #[cfg(feature = "pq")]
        _ => Err(TspError::Verification(
            "signature scheme does not match the sender VID's signing key type".into(),
        )),
    }
}

fn unpack_inner(
    wire_bytes: &[u8],
    receiver_decryption_key: DecryptionKey<'_>,
    sender_signing_key: VerifyingKey<'_>,
) -> Result<UnpackedMessage, TspError> {
    if wire_bytes.len() < 48 {
        return Err(TspError::InvalidMessage("message too short".into()));
    }

    // 1. Envelope.
    let decoded = Envelope::decode_full(wire_bytes)?;
    let envelope = decoded.envelope;
    let envelope_fields = wire_bytes[decoded.aad.clone()].to_vec();

    // 2. The body: a ciphertext field, or a cleartext payload frame for a
    //    signed-only message (§3.5). What follows the VIDs says which, and for
    //    a ciphertext it also says which scheme sealed it: `F` for HPKE-Base,
    //    `C` for the sealed box. Anything else is the `-Z` count code opening a
    //    cleartext frame. A message is one or the other throughout; §3.5
    //    forbids mixing.
    //
    //    The code is the *only* signal of the scheme — there is no negotiation
    //    and no field naming it — so this is where the two paths separate.
    let mut pos = decoded.header_len;
    let mut scheme = PkaeScheme::HpkeBase;
    let mut ct_range =
        wire::decode_variable_data_range(wire::TSP_HPKE_BASE_CIPHERTEXT, wire_bytes, &mut pos);
    if ct_range.is_none() {
        let mut sb_pos = decoded.header_len;
        ct_range = wire::decode_variable_data_range(
            wire::TSP_SEALED_BOX_CIPHERTEXT,
            wire_bytes,
            &mut sb_pos,
        );
        if ct_range.is_some() {
            scheme = PkaeScheme::SealedBox;
            pos = sb_pos;
        }
    }
    let confidential = ct_range.is_some();

    if let Some(range) = ct_range.as_ref() {
        if range.len() > MAX_MESSAGE_SIZE {
            return Err(TspError::InvalidMessage("ciphertext too large".into()));
        }
        let minimum = match scheme {
            PkaeScheme::HpkeBase => match receiver_decryption_key {
                DecryptionKey::X25519(_) => ENC_LEN + TAG_LEN,
                #[cfg(feature = "pq")]
                DecryptionKey::MlKem768X25519(_) => {
                    crate::crypto::hpke_pq::ENC_LEN + crate::crypto::hpke_pq::TAG_LEN
                }
            },
            PkaeScheme::SealedBox => crate::crypto::sealed_box::SEAL_OVERHEAD,
        };
        if range.len() < minimum {
            return Err(TspError::InvalidMessage("ciphertext truncated".into()));
        }
    } else {
        // Signed-only: the payload frame runs to the end of the signable
        // content, which the `-E` count fixes.
        pos = decoded.content_end;
    }

    // The `-E` count is authoritative for where the signable content ends; the
    // body must fill it exactly.
    if pos != decoded.content_end {
        return Err(TspError::InvalidMessage(
            "message body does not fill the -E frame".into(),
        ));
    }

    // 3. Signature over the whole `-E` frame.
    //
    // The scheme is fixed by the sender's key, not by what the attachment
    // happens to carry: a message signed with the other scheme is a message we
    // cannot verify, and accepting whichever code turns up would let anyone
    // re-sign a frame under a scheme the VID does not use.
    let signature = decode_any_signature_frame(wire_bytes, &mut pos)?;
    if pos != wire_bytes.len() {
        return Err(TspError::InvalidMessage(
            "trailing bytes after signature".into(),
        ));
    }
    let signable = &wire_bytes[..decoded.content_end];
    verify_signature(signable, &signature, sender_signing_key)?;

    // 4. Recover the payload frame: open the ciphertext, or take it as it
    //    stands.
    let payload_frame = match ct_range {
        Some(range) => {
            let ciphertext = &wire_bytes[range];
            match scheme {
                PkaeScheme::HpkeBase => match receiver_decryption_key {
                    DecryptionKey::X25519(key) => {
                        let enc: [u8; 32] = ciphertext[..ENC_LEN]
                            .try_into()
                            .map_err(|_| TspError::InvalidMessage("bad enc size".into()))?;
                        hpke::open(
                            &ciphertext[ENC_LEN..],
                            &envelope_fields,
                            &enc,
                            key,
                            wire::TSP_INFO,
                        )?
                    }
                    // §8.2.1: same code, same aad, same info — the split point
                    // moves, because `Nenc` is 1120 rather than 32, and only
                    // the recipient's key type says so.
                    #[cfg(feature = "pq")]
                    DecryptionKey::MlKem768X25519(key) => {
                        use crate::crypto::hpke_pq;
                        let enc: &[u8; hpke_pq::ENC_LEN] = ciphertext
                            .get(..hpke_pq::ENC_LEN)
                            .and_then(|s| s.try_into().ok())
                            .ok_or_else(|| {
                                TspError::InvalidMessage(
                                    "post-quantum ciphertext is shorter than its encapsulated key"
                                        .into(),
                                )
                            })?;
                        hpke_pq::open(
                            &ciphertext[hpke_pq::ENC_LEN..],
                            &envelope_fields,
                            enc,
                            key,
                            wire::TSP_INFO,
                        )?
                    }
                },
                // The sealed box needs the recipient's *public* key as well as
                // its secret, because the nonce is derived from both it and the
                // ephemeral key. Deriving it here rather than asking the caller
                // for it keeps the unpack signature the same for both schemes.
                PkaeScheme::SealedBox => {
                    // §8.3 has no post-quantum counterpart — the sealed box is
                    // X25519 by construction, and a VID with a hybrid key has
                    // no sealed-box option at all.
                    // Infallible without `pq`, which is why clippy is silenced
                    // here rather than the match rewritten as a `let`: with the
                    // feature on there is a second arm, and it has to reject.
                    #[cfg_attr(not(feature = "pq"), allow(clippy::infallible_destructuring_match))]
                    let key = match receiver_decryption_key {
                        DecryptionKey::X25519(key) => key,
                        #[cfg(feature = "pq")]
                        DecryptionKey::MlKem768X25519(_) => {
                            return Err(TspError::SealedBox(
                                "the libsodium sealed box has no post-quantum variant".into(),
                            ));
                        }
                    };
                    let recipient_public =
                        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*key))
                            .to_bytes();
                    crate::crypto::sealed_box::open(ciphertext, &recipient_public, key)?
                }
            }
        }
        None => wire_bytes[decoded.header_len..decoded.content_end].to_vec(),
    };

    // 5. Decode the payload frame, verifying the embedded digest and the ESSR
    //    sender field against the envelope.
    let DecodedFrame {
        kind: message_type,
        hops,
        body: payload,
        control,
        thread_digest,
    } = decode_payload_frame(
        scheme,
        &payload_frame,
        &envelope_fields,
        &envelope.sender,
        confidential,
    )?;

    Ok(UnpackedMessage {
        payload,
        hops,
        sender: envelope.sender,
        receiver: envelope.receiver,
        message_type,
        thread_digest,
        control,
        confidential,
    })
}
/// Compute a SHA-256 digest (the TSP thread-digest hash).
pub fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute a BLAKE2s-256 digest of raw wire bytes (used as an opaque message ID,
/// e.g. for the mediator adapter). This is **not** the TSP thread digest — use
/// [`PackedMessage::thread_digest`] / [`UnpackedMessage::thread_digest`] for
/// relationship correlation.
pub fn message_digest_bytes(bytes: &[u8]) -> [u8; 32] {
    use blake2::{Blake2s256, Digest};
    let mut hasher = Blake2s256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Compute a BLAKE2s-256 digest of a packed message (used as an opaque message
/// ID). For relationship correlation use the TSP thread digest instead
/// ([`PackedMessage::thread_digest`]).
pub fn message_digest(packed: &PackedMessage) -> [u8; 32] {
    message_digest_bytes(&packed.bytes)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_that_signed_is_found_among_as_many_as_the_size_allows() {
        assert_eq!(keys_tried(0), 64);
        assert_eq!(keys_tried(32 * 1024), 64);
        assert_eq!(keys_tried(512 * 1024), 4);
        assert_eq!(keys_tried(1024 * 1024), 2);
        assert_eq!(keys_tried(1024 * 1024 + 1), 1);
        assert_eq!(keys_tried(usize::MAX), 1);

        let signer = crate::vid::PrivateVid::generate("did:example:alice");
        let bob = crate::vid::PrivateVid::generate("did:example:bob");
        let found = |payload: usize, before: usize| {
            let wire = pack(
                &vec![7; payload],
                MessageType::Direct,
                "did:example:alice",
                "did:example:bob",
                &signer.signing_key,
                &bob.encryption_key,
            )
            .unwrap()
            .bytes;
            let mut keys: Vec<[u8; 32]> = (0..before)
                .map(|i| signing::public_key_from_private(&[i as u8 + 1; 32]))
                .collect();
            keys.push(signer.verifying_key);
            let keys: Vec<_> = keys.iter().map(VerifyingKey::Ed25519).collect();
            signing_key_index(&wire, &keys)
        };
        assert_eq!(found(100, 0), Some(0));
        assert_eq!(found(100, 63), Some(63));
        assert_eq!(found(100, 64), None);
        assert_eq!(found(600 * 1024, 2), Some(2));
        assert_eq!(found(600 * 1024, 3), None);
        assert_eq!(signing_key_index(b"noise", &[]), None);
    }
    use crate::PrivateVid;
    use ed25519_dalek::SigningKey;
    use x25519_dalek::{PublicKey, StaticSecret};

    /// An XSCS/XCTL body is exactly one Bytes primitive (spec issue #77): an
    /// `-H##` group, a second primitive, or data after the stream is refused,
    /// never truncated to the first primitive.
    #[test]
    fn app_stream_is_exactly_one_bytes_primitive() {
        let prim = |b: &[u8]| {
            let mut v = Vec::new();
            wire::encode_variable_data(wire::TSP_PLAINTEXT, b, &mut v);
            v
        };
        let framed = |stream: &[u8], trailing: &[u8]| {
            let mut v = Vec::new();
            wire::encode_count(wire::TSP_GENERIC_STREAM, (stream.len() / 3) as u32, &mut v);
            v.extend_from_slice(stream);
            v.extend_from_slice(trailing);
            v
        };
        let decode = |f: &[u8]| decode_app_stream(f, &mut 0, f.len());

        assert_eq!(
            decode(&framed(&prim(b"hello world"), &[])).unwrap(),
            b"hello world"
        );

        let json = prim(br#"{"hello":"world"}"#);
        let mut h_group = Vec::new();
        wire::encode_count(
            wire::cesr_int("H") as u16,
            (json.len() / 3) as u32,
            &mut h_group,
        );
        h_group.extend_from_slice(&json);
        assert!(decode(&framed(&h_group, &[])).is_err(), "-H group");

        let two = [prim(b"one"), prim(b"two")].concat();
        assert!(decode(&framed(&two, &[])).is_err(), "two primitives");

        let one = prim(b"one");
        assert!(
            decode(&framed(&one, &prim(b"x"))).is_err(),
            "data after the stream"
        );
    }

    struct TestKeys {
        sender_sign_sk: [u8; 32],
        sender_sign_pk: [u8; 32],
        receiver_enc_sk: [u8; 32],
        receiver_enc_pk: [u8; 32],
    }

    fn gen_keys() -> TestKeys {
        let sender_sign = SigningKey::generate(&mut rand_10::rng());
        let receiver_enc = StaticSecret::random_from_rng(&mut rand_10::rng());

        TestKeys {
            sender_sign_sk: sender_sign.to_bytes(),
            sender_sign_pk: sender_sign.verifying_key().to_bytes(),
            receiver_enc_sk: receiver_enc.to_bytes(),
            receiver_enc_pk: PublicKey::from(&receiver_enc).to_bytes(),
        }
    }

    #[test]
    fn pack_unpack_roundtrip() {
        let keys = gen_keys();
        let payload = b"Hello, TSP world!";

        let packed = pack(
            payload,
            MessageType::Direct,
            "did:web:alice.example",
            "did:web:bob.example",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        // First byte is the -E count code.
        assert_eq!(packed.bytes[0], 0xf8);

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();

        assert_eq!(unpacked.payload, payload);
        assert_eq!(unpacked.sender, "did:web:alice.example");
        assert_eq!(unpacked.receiver, "did:web:bob.example");
        assert_eq!(unpacked.message_type, MessageType::Direct);
    }

    #[test]
    fn tampered_payload_fails() {
        let keys = gen_keys();
        let packed = pack(
            b"original",
            MessageType::Direct,
            "did:web:a.example",
            "did:web:b.example",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let mut tampered = packed.bytes.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xFF;

        assert!(unpack(&tampered, &keys.receiver_enc_sk, &keys.sender_sign_pk,).is_err());
    }

    #[test]
    fn wrong_receiver_key_fails() {
        let keys = gen_keys();
        let wrong_sk = StaticSecret::random_from_rng(&mut rand_10::rng());
        let packed = pack(
            b"secret",
            MessageType::Direct,
            "did:web:a.example",
            "did:web:b.example",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        assert!(unpack(&packed.bytes, &wrong_sk.to_bytes(), &keys.sender_sign_pk,).is_err());
    }

    #[test]
    fn empty_payload() {
        let keys = gen_keys();
        let packed = pack(
            b"",
            MessageType::Direct,
            "did:web:a.example",
            "did:web:b.example",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert!(unpacked.payload.is_empty());
    }

    #[test]
    fn message_digest_deterministic() {
        let keys = gen_keys();
        let packed = pack(
            b"test",
            MessageType::Direct,
            "did:web:a.example",
            "did:web:b.example",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();
        assert_eq!(message_digest(&packed), message_digest(&packed));
    }

    // ---- Rev 3 conformance ----

    /// The ciphertext is `enc ‖ ct` under the HPKE-Base `F` code. Rev 2 put
    /// `enc` at the *end* under the HPKE-Auth `G` code, so a message packed by
    /// a Rev 2 build does not even locate its own ciphertext field here.
    #[test]
    fn ciphertext_is_enc_first_under_the_f_code() {
        let keys = gen_keys();
        let packed = pack(
            b"x",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let decoded = Envelope::decode_full(&packed.bytes).unwrap();
        let mut pos = decoded.header_len;
        let ct = wire::decode_variable_data_range(
            wire::TSP_HPKE_BASE_CIPHERTEXT,
            &packed.bytes,
            &mut pos,
        )
        .expect("ciphertext must be an F field");
        assert!(ct.len() > ENC_LEN + TAG_LEN);

        // The Rev 2 `G` code must not parse.
        let mut pos = decoded.header_len;
        assert!(
            wire::decode_variable_data_range(wire::cesr_int("G") as u32, &packed.bytes, &mut pos)
                .is_none()
        );
    }

    /// The `-E` count covers the ciphertext, so the signature attachment begins
    /// exactly where the frame's declared content ends.
    #[test]
    fn envelope_frame_encloses_the_ciphertext() {
        let keys = gen_keys();
        let packed = pack(
            b"payload",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let decoded = Envelope::decode_full(&packed.bytes).unwrap();
        assert!(decoded.content_end > decoded.header_len);
        // What follows the frame is the -C attachment: 3 + 3 + 66 bytes.
        assert_eq!(packed.bytes.len() - decoded.content_end, 72);
    }

    /// An invite's `TSP_Digest` is on the wire and is recomputed by the
    /// receiver. Rev 2's thread digest was never transmitted, so this check
    /// could not exist.
    #[test]
    fn invite_digest_is_carried_and_verified() {
        let keys = gen_keys();
        let invite = ControlMessage::invite();

        let packed = pack(
            &invite.encode(),
            MessageType::Control,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert_eq!(unpacked.thread_digest, packed.thread_digest);

        let control = unpacked.control.expect("invite decodes to a control");
        assert_eq!(control.digest, Some(packed.thread_digest));
        assert_eq!(control.nonce, invite.nonce);
    }

    /// The digest is self-addressing, so it binds the envelope too: the same
    /// invite sent between different VIDs has a different thread id.
    #[test]
    fn digest_binds_the_envelope() {
        let keys = gen_keys();
        let invite = ControlMessage::invite();

        let to_bob = pack(
            &invite.encode(),
            MessageType::Control,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();
        let to_carol = pack(
            &invite.encode(),
            MessageType::Control,
            "did:web:alice",
            "did:web:carol",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        assert_ne!(to_bob.thread_digest, to_carol.thread_digest);
    }

    /// A tampered digest is caught on receive. The signature covers the
    /// ciphertext, so this is checked by corrupting the plaintext frame and
    /// re-sealing it — i.e. by a sender that signs correctly but lies about the
    /// digest, which is precisely the case the SAID exists to catch.
    #[test]
    fn a_lied_about_digest_is_rejected() {
        let keys = gen_keys();
        let envelope = Envelope::new(MessageType::Control, "did:web:alice", "did:web:bob");
        let fields = envelope.encode_fields().unwrap();

        let invite = ControlMessage::invite();
        let (mut frame, digest) = encode_payload_frame(
            PkaeScheme::HpkeBase,
            &invite.encode(),
            MessageType::Control,
            &[],
            "did:web:alice",
            &fields,
            None,
            &Padding::None,
        )
        .unwrap();

        // Flip a byte of the embedded digest, then seal and sign honestly.
        let slot = frame
            .windows(DIGEST_LEN)
            .position(|w| w == digest)
            .expect("digest is embedded in the frame");
        frame[slot] ^= 0xFF;

        let sealed = hpke::seal(&frame, &fields, &keys.receiver_enc_pk, wire::TSP_INFO).unwrap();
        let mut ciphertext = sealed.enc.to_vec();
        ciphertext.extend_from_slice(&sealed.ciphertext);
        let mut field = Vec::new();
        wire::encode_variable_data(wire::TSP_HPKE_BASE_CIPHERTEXT, &ciphertext, &mut field);
        let mut bytes = envelope::finalize_frame(&fields, &field).unwrap();
        let sig = signing::sign(&bytes, &keys.sender_sign_sk).unwrap();
        encode_signature_frame(&sig, &mut bytes);

        let err = unpack(&bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap_err();
        assert!(matches!(err, TspError::Verification(_)), "got {err:?}");
    }

    /// The ESSR sender field must agree with the envelope. This is the second,
    /// independent sender binding the spec permits under HPKE-Base — the AAD
    /// being the first.
    #[test]
    fn essr_sender_mismatch_is_rejected() {
        let keys = gen_keys();
        let envelope = Envelope::new(MessageType::Direct, "did:web:alice", "did:web:bob");
        let fields = envelope.encode_fields().unwrap();

        // Build a frame whose ESSR sender field names someone else.
        let (frame, _) = encode_payload_frame(
            PkaeScheme::HpkeBase,
            b"body",
            MessageType::Direct,
            &[],
            "did:web:mallory",
            &fields,
            None,
            &Padding::None,
        )
        .unwrap();

        let sealed = hpke::seal(&frame, &fields, &keys.receiver_enc_pk, wire::TSP_INFO).unwrap();
        let mut ciphertext = sealed.enc.to_vec();
        ciphertext.extend_from_slice(&sealed.ciphertext);
        let mut field = Vec::new();
        wire::encode_variable_data(wire::TSP_HPKE_BASE_CIPHERTEXT, &ciphertext, &mut field);
        let mut bytes = envelope::finalize_frame(&fields, &field).unwrap();
        let sig = signing::sign(&bytes, &keys.sender_sign_sk).unwrap();
        encode_signature_frame(&sig, &mut bytes);

        let err = unpack(&bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap_err();
        assert!(matches!(err, TspError::Verification(_)), "got {err:?}");
    }

    /// Re-encode a payload frame's `-Z` count as `quadlets`, keeping its fields.
    fn with_payload_count(frame: &[u8], quadlets: u32) -> Vec<u8> {
        let mut pos = 0;
        wire::decode_count(wire::TSP_PAYLOAD, frame, &mut pos).expect("a -Z payload frame");
        let mut out = Vec::new();
        wire::encode_count(wire::TSP_PAYLOAD, quadlets, &mut out);
        out.extend_from_slice(&frame[pos..]);
        out
    }

    fn declared_quadlets(frame: &[u8]) -> u32 {
        let mut pos = 0;
        wire::decode_count(wire::TSP_PAYLOAD, frame, &mut pos).expect("a -Z payload frame")
    }

    /// A `-Z` count shorter than the fields it frames is an error for every
    /// payload layout, whatever the shortfall. A routed or nested payload's
    /// inner message runs to the end of the frame, so there the fields are the
    /// ones before it.
    #[test]
    fn a_payload_count_shorter_than_its_fields_is_rejected() {
        let envelope = Envelope::new(MessageType::Direct, "did:web:alice", "did:web:bob");
        let fields = envelope.encode_fields().unwrap();
        let inner = pack(
            b"inner",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &gen_keys().sender_sign_sk,
            &gen_keys().receiver_enc_pk,
        )
        .unwrap()
        .bytes;
        let hops = vec!["did:web:hop".to_string()];
        let cases: Vec<(MessageType, Vec<u8>, &[String])> = vec![
            (MessageType::Direct, b"body".to_vec(), &[]),
            (MessageType::GenericControl, b"ctl".to_vec(), &[]),
            (MessageType::PaddingOnly, Vec::new(), &[]),
            (MessageType::Routed, inner.clone(), &hops),
            (MessageType::Nested, inner, &[]),
            (MessageType::Control, ControlMessage::invite().encode(), &[]),
            (
                MessageType::Control,
                ControlMessage::accept([0x7A; DIGEST_LEN]).encode(),
                &[],
            ),
        ];

        for (kind, body, hops) in cases {
            let (frame, _) = encode_payload_frame(
                PkaeScheme::HpkeBase,
                &body,
                kind,
                hops,
                "did:web:alice",
                &fields,
                None,
                &Padding::None,
            )
            .unwrap();
            decode_payload_frame(PkaeScheme::HpkeBase, &frame, &fields, "did:web:alice", true)
                .unwrap_or_else(|err| panic!("{kind:?} frame must decode as built: {err:?}"));

            let carried = if matches!(kind, MessageType::Routed | MessageType::Nested) {
                body.len() as u32 / 3
            } else {
                0
            };
            for quadlets in 0..declared_quadlets(&frame) - carried {
                let short = with_payload_count(&frame, quadlets);
                let result = decode_payload_frame(
                    PkaeScheme::HpkeBase,
                    &short,
                    &fields,
                    "did:web:alice",
                    true,
                );
                assert!(
                    result.is_err(),
                    "{kind:?} frame with -Z count {quadlets} must be rejected"
                );
            }
        }
    }

    /// The same short count, signed and sealed, is refused by `unpack` with an
    /// error.
    #[test]
    fn a_routed_payload_with_a_short_count_is_refused_on_unpack() {
        let keys = gen_keys();
        let envelope = Envelope::new(MessageType::Routed, "did:web:alice", "did:web:bob");
        let fields = envelope.encode_fields().unwrap();
        let inner = pack(
            b"inner",
            MessageType::Direct,
            "did:web:alice",
            "did:web:carol",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap()
        .bytes;
        let (frame, _) = encode_payload_frame(
            PkaeScheme::HpkeBase,
            &inner,
            MessageType::Routed,
            &["did:web:carol".to_string()],
            "did:web:alice",
            &fields,
            None,
            &Padding::None,
        )
        .unwrap();
        let frame = with_payload_count(&frame, 0);

        let sealed = hpke::seal(&frame, &fields, &keys.receiver_enc_pk, wire::TSP_INFO).unwrap();
        let mut ciphertext = sealed.enc.to_vec();
        ciphertext.extend_from_slice(&sealed.ciphertext);
        let mut field = Vec::new();
        wire::encode_variable_data(wire::TSP_HPKE_BASE_CIPHERTEXT, &ciphertext, &mut field);
        let mut bytes = envelope::finalize_frame(&fields, &field).unwrap();
        let sig = signing::sign(&bytes, &keys.sender_sign_sk).unwrap();
        encode_signature_frame(&sig, &mut bytes);

        let err = unpack(&bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap_err();
        assert!(matches!(err, TspError::InvalidMessage(_)), "got {err:?}");
    }

    /// The AAD names both VIDs, so a ciphertext sealed for one envelope will not
    /// open under another even when the signature is rebuilt to match.
    #[test]
    fn ciphertext_does_not_open_under_a_substituted_envelope() {
        let keys = gen_keys();
        let packed = pack(
            b"secret",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        // Lift the ciphertext into an envelope naming a different receiver.
        let decoded = Envelope::decode_full(&packed.bytes).unwrap();
        let ct_field = &packed.bytes[decoded.header_len..decoded.content_end];

        let substituted = Envelope::new(MessageType::Direct, "did:web:alice", "did:web:carol");
        let fields = substituted.encode_fields().unwrap();
        let mut bytes = envelope::finalize_frame(&fields, ct_field).unwrap();
        let sig = signing::sign(&bytes, &keys.sender_sign_sk).unwrap();
        encode_signature_frame(&sig, &mut bytes);

        let err = unpack(&bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap_err();
        assert!(matches!(err, TspError::Hpke(_)), "got {err:?}");
    }

    /// A corrupted signature attachment must be a rejection, never "unsigned".
    /// The reference found a real bypass here: an unparseable attachment
    /// decoded as "no signature" and skipped verification altogether.
    #[test]
    fn a_corrupt_signature_attachment_is_rejected_not_ignored() {
        let keys = gen_keys();
        let packed = pack(
            b"payload",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let decoded = Envelope::decode_full(&packed.bytes).unwrap();
        for offset in 0..3 {
            let mut bytes = packed.bytes.clone();
            bytes[decoded.content_end + offset] ^= 0xFF;
            assert!(
                unpack(&bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).is_err(),
                "corrupting attachment byte {offset} must not bypass verification"
            );
        }
    }

    /// Re-encode a packed message's signature attachment with extra content:
    /// `in_sig_group` bytes inside the `-K` group after the signature, then
    /// `after_sig_group` bytes inside the `-C` group after the `-K` group. The
    /// signed bytes are untouched, so the signature itself still verifies.
    fn with_extra_attachment_bytes(
        packed: &[u8],
        in_sig_group: &[u8],
        after_sig_group: &[u8],
    ) -> Vec<u8> {
        assert_eq!(in_sig_group.len() % 3, 0);
        assert_eq!(after_sig_group.len() % 3, 0);
        let content_end = Envelope::decode_full(packed).unwrap().content_end;
        let signature = &packed[content_end + 6..];
        assert_eq!(signature.len(), SIG_GROUP_QUADLETS as usize * 3);

        let sig_group = SIG_GROUP_QUADLETS + (in_sig_group.len() / 3) as u32;
        let attach_group = sig_group + 1 + (after_sig_group.len() / 3) as u32;
        let mut bytes = packed[..content_end].to_vec();
        wire::encode_count(wire::TSP_ATTACH_GRP, attach_group, &mut bytes);
        wire::encode_count(wire::TSP_INDEX_SIG_GRP, sig_group, &mut bytes);
        bytes.extend_from_slice(signature);
        bytes.extend_from_slice(in_sig_group);
        bytes.extend_from_slice(after_sig_group);
        bytes
    }

    /// The `-C` and `-K` counts are not signed, so each signed message has one
    /// accepted encoding only if the attachment must hold exactly the one
    /// signature that is verified. Extra content in either group, including a
    /// copy of the signature, is refused.
    #[test]
    fn a_signature_attachment_with_more_than_one_signature_is_rejected() {
        let keys = gen_keys();
        let packed = pack(
            b"payload",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();
        let content_end = Envelope::decode_full(&packed.bytes).unwrap().content_end;
        let signature = packed.bytes[content_end + 6..].to_vec();

        assert_eq!(
            with_extra_attachment_bytes(&packed.bytes, &[], &[]),
            packed.bytes,
            "re-encoding with nothing extra reproduces the packed message"
        );
        assert!(unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).is_ok());

        let filler = [b'A'; 3];
        let variants = [
            (
                "a second signature in the -K group",
                signature.clone(),
                Vec::new(),
            ),
            ("filler in the -K group", filler.to_vec(), Vec::new()),
            ("filler after the -K group", Vec::new(), filler.to_vec()),
            ("a second -K group", Vec::new(), {
                let mut group = Vec::new();
                wire::encode_count(wire::TSP_INDEX_SIG_GRP, SIG_GROUP_QUADLETS, &mut group);
                group.extend_from_slice(&signature);
                group
            }),
        ];
        for (label, in_sig_group, after_sig_group) in variants {
            let bytes = with_extra_attachment_bytes(&packed.bytes, &in_sig_group, &after_sig_group);
            let err = unpack(&bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap_err();
            assert!(
                matches!(&err, TspError::InvalidMessage(m) if m.contains("exactly one signature")),
                "{label}: got {err:?}"
            );
        }
    }

    /// The attachment decoder on its own: exactly one signature decodes and
    /// ends at the end of the `-C` group, anything after it is refused.
    #[test]
    fn the_signature_attachment_decoder_takes_exactly_one_signature() {
        let mut attachment = Vec::new();
        encode_signature_frame(&[7u8; SIG_LEN], &mut attachment);
        let mut pos = 0;
        assert_eq!(
            decode_signature_frame(&attachment, &mut pos).unwrap(),
            [7u8; SIG_LEN]
        );
        assert_eq!(pos, attachment.len());

        let mut longer = Vec::new();
        wire::encode_count(wire::TSP_ATTACH_GRP, ATTACH_GROUP_QUADLETS + 1, &mut longer);
        longer.extend_from_slice(&attachment[3..]);
        longer.extend_from_slice(b"AAA");
        assert!(decode_signature_frame(&longer, &mut 0).is_err());
    }

    #[cfg(feature = "pq")]
    #[test]
    fn the_ml_dsa_signature_attachment_decoder_takes_exactly_one_signature() {
        let signature = [5u8; crate::crypto::ml_dsa::SIG_LEN];
        let mut attachment = Vec::new();
        encode_ml_dsa_signature_frame(&signature, &mut attachment);
        let mut pos = 0;
        assert_eq!(
            *decode_ml_dsa_signature_frame(&attachment, &mut pos).unwrap(),
            signature
        );
        assert_eq!(pos, attachment.len());

        let sig_group = ((attachment.len() - 6) / 3) as u32;
        for (extra_in_sig_group, extra_after) in [(1u32, 0u32), (0, 1)] {
            let mut longer = Vec::new();
            wire::encode_count(
                wire::TSP_ATTACH_GRP,
                sig_group + 1 + extra_in_sig_group + extra_after,
                &mut longer,
            );
            wire::encode_count(
                wire::TSP_INDEX_SIG_GRP,
                sig_group + extra_in_sig_group,
                &mut longer,
            );
            longer.extend_from_slice(&attachment[6..]);
            longer.extend_from_slice(b"AAA");
            assert!(decode_ml_dsa_signature_frame(&longer, &mut 0).is_err());
        }
    }

    /// Flipping any single byte of a packed message must be caught. This is the
    /// sweep that found the two gaps the reference reported; it is cheap and it
    /// covers frames we do not otherwise think to test.
    #[test]
    fn every_single_byte_flip_is_rejected() {
        let keys = gen_keys();
        let packed = pack(
            b"payload",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        for i in 0..packed.bytes.len() {
            let mut bytes = packed.bytes.clone();
            bytes[i] ^= 0x01;
            assert!(
                unpack(&bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).is_err(),
                "flipping byte {i} produced a message that verified"
            );
        }
    }

    // ---- The draft / 1.0 boundary ----
    //
    // These pin what a draft-revision message does when it meets this build.
    //
    // Rev 3 as first proposed left the version unchanged across a wire-breaking
    // revision, which left a structural probe — the byte after the receiver VID,
    // Rev 2's `XAAA` against Rev 3's `F` — as the only way to tell them apart.
    // Raised on the spec PR and fixed: Rev 3 became `YTSP-AAC` (0.2) against
    // Rev 2's `YTSP-AAB` (0.1). 1.0 is `YTSP-BAA`, and moving MAJOR means a
    // draft message is now refused at the envelope, before any parse of the
    // payload can fail in a misleading place.
    //
    // The Rev 2 structural difference is still asserted below. It is what makes
    // those frames genuinely incompatible, and the version field is a label on
    // that fact rather than a substitute for it.

    /// Rev 2's version marker, `YTSP-AAB` — 0.1, written out rather than
    /// derived, since this build's own constant has moved on.
    fn rev2_version(out: &mut Vec<u8>) {
        out.extend_from_slice(&wire::YTSP);
        wire::encode_count(0, 1, out);
    }

    /// Build the Rev 2 wire shape by hand. Everything from the sender VID to the
    /// end of the receiver VID is byte-identical to 1.0; Rev 2 then diverges
    /// with the `XAAA` marker and a `G` ciphertext where 1.0 has an `F` one.
    fn rev2_shaped_message(sender: &str, receiver: &str) -> Vec<u8> {
        let mut header = Vec::new();
        rev2_version(&mut header);
        wire::encode_variable_data(wire::TSP_VID, sender.as_bytes(), &mut header);
        wire::encode_variable_data(wire::TSP_VID, receiver.as_bytes(), &mut header);
        wire::encode_fixed_data(wire::cesr_int("X") as u32, &[0, 0], &mut header);

        // Rev 2's -E count covered the header only, not the ciphertext.
        let mut out = Vec::new();
        wire::encode_count(wire::TSP_ETS_WRAPPER, (header.len() / 3) as u32, &mut out);
        out.extend_from_slice(&header);

        wire::encode_variable_data(wire::cesr_int("G") as u32, &[0xAAu8; 96], &mut out);

        wire::encode_count(wire::TSP_ATTACH_GRP, 22, &mut out);
        wire::encode_count(wire::TSP_INDEX_SIG_GRP, 22, &mut out);
        wire::encode_fixed_data(wire::ED25519_SIGNATURE, &[0x11u8; 64], &mut out);
        out
    }

    /// A Rev 3 message: a 1.0 message with its version marker rewritten to
    /// `YTSP-AAC` (0.2). Rev 3 permitted every byte after the marker — it let
    /// HPKE-Base carry the sender or not — so this is a message a Rev 3 peer
    /// could have sent, signature aside.
    fn rev3_message(keys: &TestKeys) -> Vec<u8> {
        let mut packed = pack(
            b"x",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap()
        .bytes;
        // `-E##` is three bytes and `YTSP` three more; the version count code
        // is the next three.
        let mut aac = Vec::new();
        wire::encode_count(0, 2, &mut aac);
        packed[6..9].copy_from_slice(&aac);
        packed
    }

    /// Where Rev 2 and 1.0 differ on the wire: the version marker, the `-E`
    /// count, and the byte after the two VIDs — Rev 2's `XAAA` marker against
    /// 1.0's `F` ciphertext field. The VIDs themselves are identical, which is
    /// what lets a relay read either revision's addressing.
    #[test]
    fn rev2_and_v1_differ_in_version_and_after_the_vids() {
        let keys = gen_keys();
        let rev2 = rev2_shaped_message("did:web:alice", "did:web:bob");
        let v1 = pack(
            b"x",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap()
        .bytes;

        let d2 = Envelope::decode_full_any_version(&rev2).unwrap();
        let d1 = Envelope::decode_full(&v1).unwrap();

        // The version marker differs: Rev 2's `AAB` against 1.0's `BAA`.
        assert_eq!(rev2[3..6], v1[3..6], "both are YTSP");
        assert_eq!((d2.envelope.version, d2.minor), (0, 1), "Rev 2 is 0.1");
        assert_eq!((d1.envelope.version, d1.minor), (1, 0), "1.0 is 1.0");

        // Both VIDs are byte-identical, which is the property a relay depends
        // on: it can read addressing off either revision without knowing which.
        assert_eq!(d2.header_len, d1.header_len);
        assert_eq!(rev2[9..d2.header_len], v1[9..d1.header_len]);

        // Two things do differ. The `-E` count, because 1.0 covers the
        // ciphertext with it and Rev 2 covered only the header...
        assert_ne!(rev2[..3], v1[..3]);
        assert!(d1.content_end > d2.content_end);

        // ...and, unambiguously, the byte after the VIDs.
        assert_eq!(rev2[d2.header_len], 0x5c, "Rev 2 continues with XAAA");
        assert_ne!(v1[d1.header_len], 0x5c, "1.0 continues with the F field");
    }

    /// A Rev 2 message is refused as a *revision* mismatch, naming both
    /// revisions.
    ///
    /// It is the diagnostic that matters here, not the rejection. Under Rev 3
    /// the version check passed and the parse died at the ciphertext selector —
    /// "missing F ciphertext field" — which sent whoever was reading it to the
    /// crypto layer. Under 1.0 MAJOR differs, so the envelope refuses it, and
    /// the wrapping names both full versions.
    #[test]
    fn a_rev2_message_is_rejected_as_a_revision_mismatch() {
        let keys = gen_keys();
        let rev2 = rev2_shaped_message("did:web:alice", "did:web:bob");
        let err = unpack(&rev2, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap_err();

        let TspError::RevisionMismatch {
            found_major,
            found_minor,
            source,
            ..
        } = &err
        else {
            panic!("expected a revision mismatch, got {err:?}");
        };
        assert_eq!((*found_major, *found_minor), (0, 1), "Rev 2 is 0.1");
        assert!(
            matches!(
                **source,
                TspError::VersionMismatch {
                    found: 0,
                    supported: 1
                }
            ),
            "refused on MAJOR at the envelope, got {source:?}"
        );
        assert!(
            err.to_string().contains("0.1") && err.to_string().contains("1.0"),
            "the message names both revisions: {err}"
        );
    }

    /// A Rev 3 message is refused on MAJOR too, though the rest of its frame
    /// would parse: 1.0 changed what a confidential payload must carry, and
    /// the version is how a receiver knows which rule the sender followed.
    #[test]
    fn a_rev3_message_is_rejected_as_a_revision_mismatch() {
        let keys = gen_keys();
        let rev3 = rev3_message(&keys);
        let err = unpack(&rev3, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap_err();

        let TspError::RevisionMismatch {
            found_major,
            found_minor,
            source,
            ..
        } = &err
        else {
            panic!("expected a revision mismatch, got {err:?}");
        };
        assert_eq!((*found_major, *found_minor), (0, 2), "Rev 3 is 0.2");
        assert!(matches!(
            **source,
            TspError::VersionMismatch { found: 0, .. }
        ));
        assert!(
            err.to_string().contains("0.2") && err.to_string().contains("1.0"),
            "the message names both revisions: {err}"
        );
    }

    /// 1.0's payload rule: a confidential payload whose ESSR sender field is
    /// the NULL VID is refused, though the AAD still binds the sender and the
    /// message would otherwise open. Rev 3 accepted it under HPKE-Base.
    #[test]
    fn a_confidential_payload_with_a_null_sender_is_refused() {
        let keys = gen_keys();
        let packed = pack_inner_with(
            b"x",
            MessageType::Direct,
            &[],
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            None,
            &Padding::None,
            true,
            PkaeScheme::HpkeBase,
            &FixedInputs {
                null_payload_sender: true,
                ..FixedInputs::FRESH
            },
        )
        .unwrap();

        let err = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk)
            .expect_err("NULL sender in a confidential payload");
        assert!(
            matches!(&err, TspError::Verification(m) if m.contains("NULL VID")),
            "got {err:?}"
        );
    }

    /// A non-confidential payload may still carry the NULL VID (§3.7 step 7),
    /// as the signed-only vector does.
    #[test]
    fn a_signed_only_payload_may_carry_a_null_sender() {
        let keys = gen_keys();
        let packed = pack_inner_with(
            b"x",
            MessageType::Direct,
            &[],
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            None,
            &Padding::None,
            false,
            PkaeScheme::HpkeBase,
            &FixedInputs {
                null_payload_sender: true,
                ..FixedInputs::FRESH
            },
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk)
            .expect("NULL sender in a signed-only payload");
        assert_eq!(unpacked.payload, b"x");
        assert!(!unpacked.confidential);
    }

    /// A corrupt message of *our own* revision is not blamed on the revision.
    ///
    /// The version check only fires on a mismatch, so an ordinary malformed
    /// frame keeps its own error and nobody goes looking for a draft-revision
    /// sender that does not exist.
    #[test]
    fn a_corrupt_v1_message_keeps_its_own_error() {
        let keys = gen_keys();
        let mut packed = pack(
            b"x",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap()
        .bytes;
        let last = packed.len() - 1;
        packed[last] ^= 0xFF;

        let err = unpack(&packed, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap_err();
        assert!(
            !matches!(err, TspError::RevisionMismatch { .. }),
            "our own revision must not be blamed on the revision: {err:?}"
        );
    }

    /// Keys-free addressing reads every revision. The envelope prefix a relay
    /// needs — the `-E` frame, the version and both VIDs — has not changed, so
    /// a mediator can route, apply ACLs and store a message of any revision
    /// without knowing which it is holding, or speaking it.
    #[test]
    fn keys_free_addressing_reads_every_revision() {
        let keys = gen_keys();
        for msg in [
            rev2_shaped_message("did:web:alice", "did:web:bob"),
            rev3_message(&keys),
        ] {
            assert!(crate::message::meta::is_tsp(&msg));

            let meta = crate::message::meta::MetaEnvelope::parse(&msg).unwrap();
            assert_eq!(meta.sender, "did:web:alice");
            assert_eq!(meta.receiver, "did:web:bob");
        }
    }

    /// Rev 3 widened the `-E` count to cover the ciphertext, which makes the
    /// long count code `--E#####` reachable for the first time — Rev 2's count
    /// covered only the header and so was always short. Messages either side of
    /// the 4095-quadlet boundary must round-trip and must classify as TSP.
    ///
    /// Two real bugs hid behind that boundary until Rev 3 crossed it: a long
    /// count decoded with the identifier bits still in it, and an ingress
    /// classifier that knew only the short framing's leading byte.
    #[test]
    fn messages_either_side_of_the_long_count_boundary_round_trip() {
        let keys = gen_keys();
        // ~12 KB of content is where the `-E` count stops fitting in 12 bits.
        for size in [100usize, 12_000, 20_000, 60_000] {
            let payload = vec![0x41u8; size];
            let packed = pack(
                &payload,
                MessageType::Direct,
                "did:web:alice",
                "did:web:bob",
                &keys.sender_sign_sk,
                &keys.receiver_enc_pk,
            )
            .unwrap();

            assert!(
                crate::message::meta::is_tsp(&packed.bytes),
                "a {size}-byte message must classify as TSP at ingress"
            );
            assert!(
                crate::message::meta::MetaEnvelope::parse(&packed.bytes).is_ok(),
                "a {size}-byte message must expose keys-free addressing"
            );

            let unpacked =
                unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
            assert_eq!(unpacked.payload, payload, "{size}-byte round trip");
        }
    }

    /// A long-form message is framed `--E#####` and so leads with `0xFB`, not
    /// the `0xF8` of the short form. Pinned because an ingress classifier that
    /// knows only one of them silently misroutes the other.
    #[test]
    fn long_framing_uses_its_own_leading_byte() {
        let keys = gen_keys();
        let small = pack(
            b"x",
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();
        let large = pack(
            &vec![0x41u8; 20_000],
            MessageType::Direct,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        assert_eq!(small.bytes[0], crate::message::meta::TSP_MAGIC_BYTE);
        assert_eq!(large.bytes[0], crate::message::meta::TSP_MAGIC_BYTE_LONG);
    }

    /// An accept carries two digests and their order is interop-visible:
    /// `XRFA, VID_sndr, Digest, Reply_Digest` where `Digest` is the *invite's*
    /// digest echoed verbatim and `Reply_Digest` is the accept's own
    /// self-addressing digest.
    ///
    /// A round-trip test cannot see this. Encoder and decoder agree with each
    /// other under either order, so the only way to catch a swap is to assert
    /// the position of a value that came from somewhere else — here, the
    /// invite's digest, which must appear in the *first* slot.
    #[test]
    fn an_accept_echoes_the_invite_digest_in_the_first_slot() {
        let keys = gen_keys();

        let invite_packed = pack(
            &ControlMessage::invite().encode(),
            MessageType::Control,
            "did:web:alice",
            "did:web:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();
        let invite_digest = invite_packed.thread_digest;

        let accept_packed = pack(
            &ControlMessage::accept(invite_digest).encode(),
            MessageType::Control,
            "did:web:bob",
            "did:web:alice",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        // The accept's own digest is distinct from the invite's...
        assert_ne!(accept_packed.thread_digest, invite_digest);

        let unpacked = unpack(
            &accept_packed.bytes,
            &keys.receiver_enc_sk,
            &keys.sender_sign_pk,
        )
        .unwrap();
        let control = unpacked.control.expect("accept decodes to a control");

        // ...`reply` is the invite it answers, read from the first slot...
        assert_eq!(control.reply, Some(invite_digest));
        // ...and `digest` is the accept's own, read from the second.
        assert_eq!(control.digest, Some(accept_packed.thread_digest));
        assert_eq!(unpacked.thread_digest, accept_packed.thread_digest);
    }

    /// Pin the accept's field order in the plaintext frame directly: the
    /// invite's digest must sit in the first digest position, before the
    /// accept's own.
    #[test]
    fn accept_field_order_is_digest_then_reply_digest() {
        let envelope = Envelope::new(MessageType::Control, "did:web:bob", "did:web:alice");
        let fields = envelope.encode_fields().unwrap();
        let invite_digest = [0x7Au8; DIGEST_LEN];

        let (frame, own) = encode_payload_frame(
            PkaeScheme::HpkeBase,
            &ControlMessage::accept(invite_digest).encode(),
            MessageType::Control,
            &[],
            "did:web:bob",
            &fields,
            None,
            &Padding::None,
        )
        .unwrap();

        let first = frame
            .windows(DIGEST_LEN)
            .position(|w| w == invite_digest)
            .expect("the invite digest is carried");
        let second = frame
            .windows(DIGEST_LEN)
            .position(|w| w == own)
            .expect("the accept's own digest is carried");
        assert!(
            first < second,
            "the echoed invite digest must precede the accept's own"
        );
    }

    // ---- Rev 3 §7.2.5: parallel relationship forming ----

    /// A referral invite round-trips, and its `Signature_new` verifies against
    /// the introduced VID's key.
    #[test]
    fn a_referral_invite_round_trips_and_its_signature_verifies() {
        let keys = gen_keys();
        let new_vid = PrivateVid::generate("did:example:alice-parallel");

        let packed = pack_referral_invite(
            &ControlMessage::invite_referral("did:example:alice-parallel"),
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &new_vid.signing_key,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        let control = unpacked
            .control
            .expect("a referral invite decodes to a control");
        let referral = control.referral.as_ref().expect("the referral survives");
        assert_eq!(referral.new_vid, "did:example:alice-parallel");

        verify_referral(
            PkaeScheme::HpkeBase,
            &control,
            "did:example:alice",
            &new_vid.verifying_key,
        )
        .expect("Signature_new verifies against the introduced VID");
    }

    /// The signature is made by the *introduced* VID, not the sender. Checking
    /// it against the sender's key must fail, or the field would prove nothing
    /// beyond what the message signature already proves.
    #[test]
    fn a_referral_signature_does_not_verify_against_the_senders_key() {
        let keys = gen_keys();
        let new_vid = PrivateVid::generate("did:example:alice-parallel");

        let packed = pack_referral_invite(
            &ControlMessage::invite_referral("did:example:alice-parallel"),
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &new_vid.signing_key,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        let control = unpacked.control.unwrap();

        assert!(
            verify_referral(
                PkaeScheme::HpkeBase,
                &control,
                "did:example:alice",
                &keys.sender_sign_pk
            )
            .is_err(),
            "the sender's key must not satisfy Signature_new"
        );
    }

    /// The signature covers the digest, which covers the envelope — so a
    /// referral lifted into a message between different VIDs does not verify.
    /// That is what stops one being replayed into another relationship.
    #[test]
    fn a_referral_does_not_survive_being_moved_to_another_relationship() {
        let keys = gen_keys();
        let new_vid = PrivateVid::generate("did:example:alice-parallel");
        let control = ControlMessage::invite_referral("did:example:alice-parallel");

        let to_bob = pack_referral_invite(
            &control,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &new_vid.signing_key,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let unpacked = unpack(&to_bob.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        let decoded = unpacked.control.unwrap();

        // Same referral, checked as though it had arrived from a different
        // sender: the digest in the signed data no longer matches.
        assert!(
            verify_referral(
                PkaeScheme::HpkeBase,
                &decoded,
                "did:example:mallory",
                &new_vid.verifying_key
            )
            .is_err(),
            "a referral must not verify under a different sender VID"
        );
    }

    /// An invite that introduces nothing carries the empty `-JAA` field, and
    /// there is nothing to verify.
    #[test]
    fn a_plain_invite_carries_no_referral() {
        let keys = gen_keys();
        let packed = pack(
            &ControlMessage::invite().encode(),
            MessageType::Control,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        let control = unpacked.control.unwrap();
        assert!(control.referral.is_none());
        assert!(
            verify_referral(
                PkaeScheme::HpkeBase,
                &control,
                "did:example:alice",
                &keys.sender_sign_pk
            )
            .is_err()
        );
    }

    /// Packing a referral without the introduced VID's key is refused rather
    /// than silently producing an invite with an unusable signature.
    #[test]
    fn a_referral_invite_needs_the_introduced_vids_key() {
        let keys = gen_keys();
        let envelope = Envelope::new(MessageType::Control, "did:example:alice", "did:example:bob");
        let fields = envelope.encode_fields().unwrap();

        let err = encode_payload_frame(
            PkaeScheme::HpkeBase,
            &ControlMessage::invite_referral("did:example:alice-parallel").encode(),
            MessageType::Control,
            &[],
            "did:example:alice",
            &fields,
            None,
            &Padding::None,
        )
        .unwrap_err();
        assert!(matches!(err, TspError::Signing(_)), "got {err:?}");
        let _ = keys;
    }

    // ---- Rev 3 §9.2: the padding field ----

    fn packed_len(payload: &[u8], padding: &Padding, keys: &TestKeys) -> usize {
        pack_padded(
            payload,
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            padding,
        )
        .unwrap()
        .bytes
        .len()
    }

    /// Padding does what it is for: messages of different lengths come out the
    /// same size, so an observer learns the bucket rather than the length.
    ///
    /// This is the property, and it is worth asserting rather than asserting
    /// that some padding was added — padding that does not equalise sizes has
    /// cost bytes and bought nothing.
    #[test]
    fn bucketed_padding_makes_different_payloads_the_same_size() {
        let keys = gen_keys();
        let bucket = Padding::ToMultipleOf(512);

        let sizes: Vec<usize> = [1usize, 7, 50, 120, 200]
            .iter()
            .map(|n| packed_len(&vec![b'x'; *n], &bucket, &keys))
            .collect();

        assert!(
            sizes.windows(2).all(|w| w[0] == w[1]),
            "payloads inside one bucket must pack to one size, got {sizes:?}"
        );

        // A payload past the bucket lands in the next one, not the same one.
        let bigger = packed_len(&vec![b'x'; 900], &bucket, &keys);
        assert!(bigger > sizes[0], "a larger payload takes a larger bucket");
    }

    /// Without padding the size tracks the payload, which is the exposure the
    /// field exists to remove.
    #[test]
    fn unpadded_messages_leak_their_payload_length() {
        let keys = gen_keys();
        let small = packed_len(b"x", &Padding::None, &keys);
        let large = packed_len(&[b'x'; 200], &Padding::None, &keys);
        assert!(large > small);
    }

    /// Padding is invisible to the receiver: it round-trips to the same payload
    /// and is not appended to it.
    #[test]
    fn padding_does_not_reach_the_payload() {
        let keys = gen_keys();
        let payload = b"exactly this";
        let packed = pack_padded(
            payload,
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::ToMultipleOf(256),
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert_eq!(unpacked.payload, payload);
    }

    /// §7.2.1 excludes the padding field from the digest derivation, so padding
    /// an invite must not change its thread id. If it did, the two endpoints
    /// would disagree about the relationship's identity whenever one padded.
    #[test]
    fn padding_does_not_change_a_control_messages_digest() {
        let keys = gen_keys();
        let invite = ControlMessage::invite();

        let plain = pack_padded(
            &invite.encode(),
            MessageType::Control,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::None,
        )
        .unwrap();
        let padded = pack_padded(
            &invite.encode(),
            MessageType::Control,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::ToMultipleOf(512),
        )
        .unwrap();

        assert_eq!(plain.thread_digest, padded.thread_digest);
        assert!(
            padded.bytes.len() > plain.bytes.len(),
            "padding was applied"
        );

        // And the padded one still verifies its own digest on receive.
        unpack(&padded.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
    }

    /// Exact padding is carried verbatim and still discarded on receive.
    #[test]
    fn exact_padding_is_carried_and_discarded() {
        let keys = gen_keys();
        let packed = pack_padded(
            b"body",
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::Exact(vec![0xAB; 30]),
        )
        .unwrap();
        let plain = packed_len(b"body", &Padding::None, &keys);

        assert_eq!(packed.bytes.len(), plain + 30);
        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert_eq!(unpacked.payload, b"body");
    }

    /// A bucket smaller than the message still produces a well-formed message —
    /// there is simply nothing to add.
    #[test]
    fn a_bucket_smaller_than_the_message_is_harmless() {
        let keys = gen_keys();
        let packed = pack_padded(
            &vec![b'x'; 500],
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::ToMultipleOf(16),
        )
        .unwrap();
        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert_eq!(unpacked.payload.len(), 500);
    }

    // ---- Rev 3 §3.5: signed-only messages ----

    /// A signed-only message round-trips, and says so.
    #[test]
    fn a_signed_only_message_round_trips_and_reports_itself() {
        let keys = gen_keys();
        let packed = pack_signed_only(
            b"public announcement",
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert_eq!(unpacked.payload, b"public announcement");
        assert!(
            !unpacked.confidential,
            "it must report that it was not encrypted"
        );

        // A sealed one reports the opposite, so a receiver can actually tell.
        let sealed = pack(
            b"private",
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();
        let unpacked = unpack(&sealed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert!(unpacked.confidential);
    }

    /// The payload is readable without any key. That is the point — and the
    /// risk — so it is worth asserting rather than assuming: anyone handling
    /// the message can read it.
    #[test]
    fn a_signed_only_payload_is_readable_without_a_key() {
        let keys = gen_keys();
        let payload = b"intended to be public";
        let packed = pack_signed_only(
            payload,
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
        )
        .unwrap();

        assert!(
            packed.bytes.windows(payload.len()).any(|w| w == payload),
            "a signed-only payload travels in the clear"
        );

        // A sealed message does not leak it.
        let sealed = pack(
            payload,
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();
        assert!(
            !sealed.bytes.windows(payload.len()).any(|w| w == payload),
            "a sealed payload does not appear on the wire"
        );
    }

    /// Not encrypted is not unauthenticated. §5.4: "Signing at this layer is
    /// required in either case, as it is for all TSP messages" — so tampering
    /// with a signed-only message must still be caught.
    #[test]
    fn a_signed_only_message_is_still_authenticated() {
        let keys = gen_keys();
        let packed = pack_signed_only(
            b"public announcement",
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
        )
        .unwrap();

        // The wrong sender key does not verify it.
        let other = gen_keys();
        assert!(unpack(&packed.bytes, &keys.receiver_enc_sk, &other.sender_sign_pk).is_err());

        // Nor does any single-byte change survive.
        for i in 0..packed.bytes.len() {
            let mut bytes = packed.bytes.clone();
            bytes[i] ^= 0x01;
            assert!(
                unpack(&bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).is_err(),
                "flipping byte {i} produced a message that verified"
            );
        }
    }

    /// §4: the *outer* message of a nesting must be confidential, since it is
    /// that encryption which conceals the inner message's metadata. A
    /// signed-only wrapper would carry the inner in plain view.
    #[test]
    fn a_nested_or_routed_wrapper_may_not_be_signed_only() {
        let keys = gen_keys();
        for kind in [MessageType::Nested, MessageType::Routed] {
            let err = pack_signed_only(
                b"inner-aligned",
                kind,
                "did:example:alice",
                "did:example:mediator",
                &keys.sender_sign_sk,
            )
            .unwrap_err();
            assert!(
                matches!(err, TspError::InvalidMessage(_)),
                "{kind:?}: {err:?}"
            );
        }
    }

    /// A control message may be signed-only, and its digest still verifies —
    /// the derivation covers the plaintext payload either way, so encryption is
    /// not what makes the thread id checkable.
    #[test]
    fn a_signed_only_control_message_keeps_a_verifiable_digest() {
        let keys = gen_keys();
        let invite = ControlMessage::invite();

        let packed = pack_signed_only(
            &invite.encode(),
            MessageType::Control,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert!(!unpacked.confidential);
        assert_eq!(unpacked.thread_digest, packed.thread_digest);
        assert!(unpacked.control.is_some());
    }

    // ---- Rev 3 §9.3: XCTL and XPAD ----

    /// A generic control message carries an opaque stream for the layer above
    /// TSP and arrives tagged as such — distinct from TSP's own relationship
    /// control, which has a defined structure.
    #[test]
    fn a_generic_control_message_round_trips_and_is_not_relationship_control() {
        let keys = gen_keys();
        let body = br#"{"upper":"layer","content":"anything"}"#;

        let packed = pack(
            body,
            MessageType::GenericControl,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert_eq!(unpacked.message_type, MessageType::GenericControl);
        assert_eq!(unpacked.payload, body);
        assert!(
            unpacked.control.is_none(),
            "XCTL is not TSP's relationship control and must not decode as one"
        );
    }

    /// A padding message carries nothing. What arrives is metadata and an empty
    /// payload — that is the whole content.
    #[test]
    fn a_padding_message_carries_nothing() {
        let keys = gen_keys();
        let packed = pack_padding_message(
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::None,
        )
        .unwrap();

        let unpacked = unpack(&packed.bytes, &keys.receiver_enc_sk, &keys.sender_sign_pk).unwrap();
        assert_eq!(unpacked.message_type, MessageType::PaddingOnly);
        assert!(unpacked.payload.is_empty());
        assert_eq!(unpacked.sender, "did:example:alice");
    }

    /// Each padding message carries a fresh nonce, so two between the same pair
    /// are not identical on the wire. Without that they would be recognisable
    /// as padding by repetition alone, which defeats the purpose.
    #[test]
    fn padding_messages_do_not_repeat_themselves() {
        let keys = gen_keys();
        let one = pack_padding_message(
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::None,
        )
        .unwrap();
        let two = pack_padding_message(
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::None,
        )
        .unwrap();

        assert_ne!(one.bytes, two.bytes);
        assert_eq!(
            one.bytes.len(),
            two.bytes.len(),
            "and they stay the same size, so length does not distinguish them"
        );
    }

    /// Padding sizes a padding message, which is what makes it useful for
    /// traffic shaping — an empty message that is always the same small size
    /// announces itself.
    #[test]
    fn a_padding_message_can_be_sized() {
        let keys = gen_keys();
        let bare = pack_padding_message(
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::None,
        )
        .unwrap();
        let sized = pack_padding_message(
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::ToMultipleOf(512),
        )
        .unwrap();

        assert!(sized.bytes.len() > bare.bytes.len());

        // And a real message padded to the same bucket is indistinguishable by
        // size — which is the property that makes padding messages worth
        // sending at all.
        let real = pack_padded(
            b"an actual message",
            MessageType::Direct,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
            &Padding::ToMultipleOf(512),
        )
        .unwrap();
        assert_eq!(sized.bytes.len(), real.bytes.len());
    }

    /// A padding message has no payload slot, so passing one is refused rather
    /// than silently dropped.
    #[test]
    fn a_padding_message_refuses_a_payload() {
        let keys = gen_keys();
        let err = pack(
            b"not allowed here",
            MessageType::PaddingOnly,
            "did:example:alice",
            "did:example:bob",
            &keys.sender_sign_sk,
            &keys.receiver_enc_pk,
        )
        .unwrap_err();
        assert!(matches!(err, TspError::InvalidMessage(_)), "got {err:?}");
    }
}
