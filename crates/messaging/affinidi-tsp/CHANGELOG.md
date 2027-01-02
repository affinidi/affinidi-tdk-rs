# Affinidi TSP Changelog

## [0.7.9] - 2027-01-02

A message is read whichever of its sender's listed keys signed it

- **Fixed:** while a VID replaces its signing key, its DID document lists the old key and the new one.
  A receiver checked a signature against the first listed key only, so it refused everything signed
  with the new one until the old one was gone. It now tries the other keys of the same scheme that the
  sender's current document lists under `authentication`, Ed25519 or ML-DSA-65. A key the document no
  longer lists is refused, as before. The same holds for the introduced VID of a referral, and for a
  routed layer that a `TspAgent` forwards. A mediator that opens messages with `direct::unpack` or
  `direct::unpack_trying` has to pass the other keys itself.
- A message that verifies with the first key costs no more than before. Only when it does not are the
  other keys searched, as many as the size of the message allows: 64 up to 32 KiB, 4 at 512 KiB, 2 at
  1 MiB, and one above that.
- **Added:** `direct::unpack_signed_by_any`, `direct::signing_key_index`, `vid::ed25519_keys`, and
  `ed25519_keys`, `ml_dsa_65_keys` and `verifying_keys` on `VidKeys`.
- **Added:** `ed25519_keys` on `VidResolver` and `AsyncVidResolver`, and `ml_dsa_65_keys` on the latter,
  with defaults. A resolver of your own accepts only the first key until it implements them.
- The key index in an Ed25519 signature must still be 0: it is not covered by the signature.

## [0.7.8] - 2026-12-31

A resolver can look key state up in the background

- **Added:** `AsyncVidResolver::ready_to_refresh`, asked before a refresh of a VID is begun. A resolver
  that looks key state up by itself answers with an error until it has it, which ends the receive
  without counting as a failed refresh. By default a refresh can always be asked for.
- **Added:** `vid::extract_vid`, the keys and endpoints of a DID document the caller already holds.
- **Changed:** a DID document that lists more than 64 keys in one verification relationship, or more
  than 8 of over 200 characters, is refused (`affinidi_did_common::key_limits`). The error names the
  limit.

## [0.7.7] - 2026-12-22

Read a TSP relay published under the `tsp` service spelling, as published, apart from `TSPTransport` (draft VTI-LNK-153)

- **Added: `vid::tsp_relays(doc)` and `TSP_RELAY_SERVICE_TYPE` (`"tsp"`).** These return the
  `https` or `wss` `uri` of each endpoint object of a `tsp` service, the spelling the TSP
  reference implementation publishes. The URLs come back exactly as published: no
  `/inbound` or other path is added, and no URL is guessed from a mediator DID. A bare URL
  string, a DID, or any other scheme (`http`, `ws`, `tsp://`) is not a relay in this
  spelling. The caller still applies its own host rules (VTI-LNK-060, VTI-LNK-061).
- Behaviour: none for existing callers. `ResolvedVid::endpoints` and `mediators`,
  `advertises_tsp`, and `vid_keys` still read `TSPTransport` services only. A `did:peer:2`
  service abbreviated `t: "tsp"` is still expanded to `TSPTransport` by
  affinidi-did-common, so it is not reported here.
- Tests: the Appendix A long-form `did:peer:4` identifiers resolve offline through
  affinidi-did-common 0.6.10 to their published keys.

## [0.7.6] - 2026-12-22

A damaged post-quantum key no longer lets a sender fall back to X25519 unseen

- **Fixed (behaviour, `pq`): `tsp_encryption_key` refuses a document with a
  `publicKeyMultibase` under `keyAgreement` that cannot be decoded**, where the
  `TSPTransport` service names no key and no readable `MLKEM768-X25519` key is listed.
  The damaged key may have been the hybrid one. A hybrid key of the wrong length was
  already an error, but one too damaged to read its type was skipped, and the message
  was sealed to the X25519 key with no error. `vid_keys` and resolution through
  `DidVidResolver`, which use it, refuse such a document too. Methods in another form
  are still skipped. This does not detect a hybrid key *removed* from a document: a
  sender that must not downgrade still has to pass `require_pq`.

## [0.7.5] - 2026-12-20

Open hybrid TSP through the shared receive path, and seal a routed layer to a hybrid key

- **Added: `receive::receive_with_keys(ctx, policy, our_vid, decryption_keys, require_pq,
  wire)`**: `receive_with_policy` for a receiver holding several decryption keys of either
  KEM (tried hybrid first, `keys/_shared/0.5` §10.3) and, with `require_pq`, refusing an
  Ed25519 signature, an X25519 seal, a sealed box or a signed-only message
  (`TspError::PqRequired`). Key-state freshness (§7.4.2) is unchanged. `receive_with_policy`
  is this with one X25519 key and nothing required, and a classical message takes exactly
  the `direct::unpack` path it always did.
- **Added: `AsyncVidResolver::ml_dsa_65_key`** (`pq`), with a default that publishes none,
  so an ML-DSA-65-signed message is refused by a resolver that has not been taught to read
  the key rather than verified against anything else. `receive::MlDsa65Key` names the key.
- **Added: `message::routed::pack_routed_with_keys`**, `pack_routed` with any `SigningKey`
  and `EncryptionKey`, so a routed layer to a hop that publishes an `MLKEM768-X25519` key is
  sealed to it.

## [0.7.4] - 2026-12-17

- **Changed: `hpke` 0.15** (from 0.14) under the `pq` feature, matching affinidi-crypto 0.5.6
  and vta-sdk. No public API or wire change.

## [0.7.3] - 2026-12-16

Sign with ML-DSA-65 to hybrid and pq receivers, pack with any key pair, and read the keys of a pq-only VID

- **Added: `message::direct::pack_with_keys(payload, type, sender, receiver, SigningKey,
  EncryptionKey)`**, with `SigningKey` (Ed25519, ML-DSA-65 from its 32-byte seed, or
  ML-DSA-65 expanded) and `EncryptionKey` (X25519 or `MLKEM768-X25519`). Every pairing,
  including the mixed ones a VID with both kinds of keys produces. Direct messages only.
- **Added: `message::direct::signature_scheme(bytes)` and `SignatureScheme`**: which scheme
  signed a message, read from its attachment without verifying, so a receiver whose sender
  publishes both keys picks the verifying key the message names.
- **Added: `vid::sender_signing_scheme(receiver_posture, has_ed25519, has_ml_dsa_65)` and
  `vid::sender_signing_key(receiver_posture, ed25519, ml_dsa_65_seed)`**
  (`vta/dids/_shared/0.5` §21.6). ML-DSA-65 when the receiver's effective posture is
  `hybrid` or `pq` and the sender holds one; Ed25519 otherwise. A `pq` receiver and a sender
  without ML-DSA-65 is `TspError::PqRequired`.
- **Added: `vid::VidKeys`, `vid::vid_keys(did, &Document)` and `DidVidResolver::vid_keys(did)`**:
  every TSP key a document publishes, the encryption key to seal to and the effective
  posture, for any VID, including one with no Ed25519 or no X25519 key, which `ResolvedVid`
  cannot hold. `ResolvedVid` and `resolve_did` are unchanged.
- **Added: `PublishedEncryptionKey::id`, `as_encryption_key` and `is_post_quantum`.**
- **Added: `crypto::ml_dsa::sign_with_seed`, `public_key_from_seed` and `SEED_LEN`**: the
  32-byte seed a key store holds signs the same as the expanded key.
- Requires `affinidi-did-common` 0.6.6 (for `posture`).

## [0.7.2] - 2026-12-16

Choose the TSP encryption key a document names, and open a message sealed to one of several keys

- **Added: `vid::tsp_encryption_key(&Document, require_pq)`, `DidVidResolver::tsp_encryption_key(did, require_pq)`,
  `vid::PublishedEncryptionKey` and `vid::TSP_ENCRYPTION_KEY_MEMBER`** (`keys/_shared/0.5`
  §10.3, `vta/dids/_shared/0.5` §21.6).
  - The key a `TSPTransport` service names in `encryptionKey` is used, and only it: a name
    that is not an X25519 or `MLKEM768-X25519` key under `keyAgreement` is an error.
  - Unnamed, with `pq`, the first hybrid key wins over X25519. A hybrid key that does not
    decode is an error, never a fallback to X25519.
  - With `require_pq`, only a hybrid key is acceptable: a named X25519 key, or a document
    with no hybrid key, is `TspError::PqRequired`. A stripped hybrid key leaves no error to
    detect, so a sender that must not downgrade says so here.
- **Added: `message::direct::unpack_trying(bytes, keys, verifying_key, require_pq)` and
  `OpenedWith`.** A receiver publishing both key types tries every hybrid key, then every
  X25519 key; only a failure at the AEAD tag moves on. A ciphertext too short to be the
  hybrid's skips the hybrid keys without a decapsulation. It returns which key opened the
  message, so a reply can be sealed under the same KEM.
  - With `require_pq` (the receiver's posture is `pq`) no X25519 key is tried, and a
    signed-only message, a sealed box, an Ed25519 signature or a ciphertext too short for
    the hybrid is refused
    with the new `TspError::PqRequired`.
- **Added: `TspError::PqRequired`** (`TspError` is `#[non_exhaustive]`).
- Callers must pass only *active* keys to `unpack_trying`: §10.3 forbids trying a retired
  or revoked one.

## [0.7.1] - 2026-12-15

`DidVidResolver` reports which TSP encryption key types a VID publishes, including the `MLKEM768-X25519` hybrid

- **Added: `vid::encryption_key_types(&Document)`, `DidVidResolver::encryption_key_types(did)`,
  `vid::EncryptionKeyType` (`X25519`, `MlKem768X25519`) and `vid::MLKEM768_X25519_PUB`.**
  - They list the TSP encryption key types a DID document publishes in `keyAgreement`.
  - A hybrid key is a Multikey under multicodec `0x300000`, 1216 bytes, as the
    specification's Appendix A vectors publish `pq_bob`'s. The code is
    private-use and **provisional** until a public one is registered.
- **Why it matters to an observer.** Both KEMs share the `4F` ciphertext code,
  and a receiver splits an HPKE-Base ciphertext by its own key's type. So a VID
  that publishes exactly one type says which KEM a message sealed to it used.
  A mediator can report post-quantum TSP traffic without holding any key.
- **How it fits beside `resolve_did`.**
  - The resolver method stands apart from `resolve_did`, which still requires an
    X25519 key: a VID publishing only the hybrid resolves here, and nowhere
    else yet.
  - It is available without `pq`, since it reads key types and no
    post-quantum cryptography.
  - `ResolvedVid` is unchanged.
- Tested against every Appendix A identifier's long-form `did:peer:4`
  document.

## [0.7.0] - 2026-12-13

**Breaking (R3.6): moves to affinidi-did-resolver-cache-sdk 0.11** (#1176), whose `DIDCacheClient` appears in this crate's public API (`DidVidResolver::new`). No change to this crate's own code or wire format.

## [0.6.1] - 2026-12-11

`DidVidResolver` reads a VID's ML-DSA-65 signing key from its DID document (`pq`)

- **Added, behind `pq` (with the default `did-resolver`):
  `DidVidResolver::ml_dsa_65_signing_key`** and the `MlDsa65VerifyingKey`
  alias. `resolve_did` now also reads the first ML-DSA-65 key (multicodec
  `0x1211`, as a Multikey or an RFC 9964 AKP `publicKeyJwk`) in the
  document's `authentication`, from the same document as the Ed25519 key, and
  the new method serves it from the same cache entry: `Ok(None)` when the
  document publishes none, `VidNotFound` before `resolve_did` and after
  `refresh` or `invalidate` evicted the VID. That is the key
  `message::direct::VerifyingKey::MlDsa65` verifies against (Rev 3 §8.1).
- **Only ML-DSA-65 is a TSP signing key.** §8.1 and the `1AAQ` signature code
  bind ML-DSA-65 alone, so ML-DSA-44 and ML-DSA-87 keys in the document are
  never returned. An ML-DSA-65 key of the wrong length fails `resolve_did`
  rather than being skipped. Without `pq`, resolution is unchanged.
- `ResolvedVid` is unchanged (no new field, so no break for code that builds
  one), and still needs an Ed25519 authentication key: a document publishing
  ML-DSA-65 alone is refused, now with an error that says so. Carrying a VID's
  signature key type in `ResolvedVid` is the remaining model change
  (`docs/tsp/post-quantum.md`).
- **Fixed: a `refresh` racing an in-flight `resolve_did` no longer leaves the
  evicted key state cached.** `resolve_did` cached its answer unconditionally,
  so a fetch that started before `refresh` evicted the VID wrote the
  distrusted state back afterwards, with no `completed_refresh` signal.
  It now checks, under the cache lock that `refresh` holds for the whole
  eviction, whether the VID was evicted during the fetch. If it was, it
  fetches again from the provenance chain (at most three times, then
  `DidResolution`).
- `pq` turns on affinidi-did-common's `ml-dsa` feature (for AKP
  `publicKeyJwk`s); requires affinidi-did-common 0.6.2.

## [0.6.0] - 2026-12-02

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-did-resolver-cache-sdk's `DIDCacheClient` and affinidi-did-common's types appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

## [0.5.0] - 2026-11-17

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-did-resolver-cache-sdk's `DIDCacheClient` and affinidi-did-common's types appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

## [0.4.3] - 2026-11-16

One control-message path for `TspAgent` and the messaging SDK, and opt-in
refusal of signed-only messages (#1168)

- **New `inbound_control` module.** `inbound_control::apply_control` applies a
  received relationship control message (invite, accept, cancellation) to
  relationship state, over a `ControlStore` trait. `TspStore` implements it,
  and the messaging SDK implements it over its `RelationshipStore`, so the two
  endpoints now share one implementation instead of each keeping its own
  (`TspAgent::handle_control` is gone; the SDK's copy is gone too). Also new:
  `ThreadDigests` (moved here from the SDK, which re-exports it unchanged),
  `AppliedControl`, `ControlContext`, `HistoryOp`, `is_duplicate_accept`.
- **New `receive::ReceivePolicy` (re-exported at the crate root),
  `receive::receive_with_policy` and `TspAgent::with_receive_policy`.**
  `ReceivePolicy::require_confidential()` refuses every signed-only
  (non-confidential, Rev 3 §3.5) message with `TspError::Discarded` after it
  verifies and before it has any effect — a signed-only control message no
  longer changes relationship state. The default
  (`ReceivePolicy::accept_signed_only()`) accepts them, as before;
  `receive::receive` is `receive_with_policy` under the default.
- **New `TspAgent::answer_cancellation` and `TspAgent::reply_path`**, and
  `TspStore::set_reply_path` / `TspStore::reply_path`.

### Behaviour change: `TspAgent::receive` (R3.6)

`TspAgent` now applies control messages with the SDK's semantics:

- **§7.2.5 referrals are verified, and not applied.** An invite carrying a
  referral is checked against the introduced VID's own signature (resolved
  through the agent's resolver) and refused with `TspError::Discarded` when
  the VID cannot be resolved or did not sign. A verified referral leaves the
  relationship it arrived on unchanged — previously the agent drove
  `ReceiveInvite` on that relationship, taking an established one back to
  `InviteReceived`. The referral is reported in `ReceivedMessage::control`.
- **A duplicate accept is idempotent.** A re-sent accept for a relationship
  already `Bidirectional` returns `Ok` and changes nothing; it used to fail
  as an invalid transition.
- **Reply paths (§7.2.4) are recorded** — `TspAgent::reply_path` — and
  forgotten with the relationship.
- **The §7.3 answer can be sent.** On `ControlOutcome::ReplyToCancellation`
  the relationship is already gone, so `send_relationship_cancel` refused to
  answer; `answer_cancellation` packs the answer without running the state
  machine.
- **Key state is kept across a cancellation, bounded.** Cancelling (sending
  or receiving) a relationship with a peer no longer drops its key-state
  bookkeeping, so cancelling and re-forming a relationship cannot reset a
  refresh back-off or the silence measurement. It is *retired* instead (new
  `KeyStateTracker::retire`): state for live relationships is kept
  unconditionally, and at most `retained_limit` retired peers are kept
  (default `keystate::DEFAULT_RETAINED_KEY_STATE` = 10 000; configurable with
  `KeyStateTracker::with_retained_limit` / `set_retained_limit` and
  `TspAgent::with_retained_key_state_limit`), forgetting the one retired
  longest ago. A forgotten peer that re-forms a relationship starts from no
  record and has its key state confirmed afresh — the behaviour before this
  release. A message accepted inside a relationship un-retires the peer.
- **The invite history is bounded by pairs.** `TspStore` remembers the
  invite history of at most `store::DEFAULT_INVITE_HISTORY_PAIRS` (10 000)
  VID pairs, forgetting the pair first recorded longest ago
  (`TspStore::set_invite_history_limit`, `TspAgent::with_invite_history_limit`).
  A copy of an earlier invite of a forgotten pair is treated as new; a copy of
  the invite its current relationship records is still refused.
- Refusal messages inside `TspError::Discarded` are worded as the SDK's were.

## [0.4.2] - 2026-11-15

One receive path for `TspAgent` and the messaging SDK (#1141)

- **New `receive` module.** `receive::receive` is the TSP receive path —
  addressing, the relationship lookup, key-state freshness (Rev 3 §7.4.2) and
  verification — as one async function over two small traits,
  `AsyncVidResolver` and `RelationshipLookup`. `SyncVidResolver` adapts a
  synchronous `VidResolver`, and `TspStore` implements `RelationshipLookup`.
  `TspAgent::receive` now runs it (completing in one poll, since everything
  the agent hands it is synchronous), and the messaging SDK runs it in place
  of its own copy, so a fix to the freshness rules is made once. Applying a
  control message to relationship state is still each endpoint's own (the two
  keep it in different stores); see the module docs.
- **`receive::message_ids` / `MessageIds`.** The two ids a TSP message has —
  the SHA-256 of the wire bytes (the hop id a mediator and the SDK use,
  `MetaEnvelope::sha256`) and the BLAKE2s-256 the `messaging-core` adapter
  reports as `ReceivedMessage::id` — computed together, so one can be found
  from the other. Neither id changes. `receive::Verified` carries both.
- **New `TspError::KeyStateUnconfirmed { reason, verification }`** and
  `TspError::is_transient()`. `receive::receive` returns it when the sender's
  key state cannot be confirmed for a reason that may clear — a refresh after
  a silence failed, is in flight, or is rate-limited after one failed; or a
  message that did not verify inside a relationship and whose refresh failed
  (`verification` carries that failure). A receiver that can leave the message
  queued should, rather than discard it. A failure against freshly or
  recently-successfully refreshed key state is returned as is (definitive).
  `TspError` is `#[non_exhaustive]`, so the variant is additive.
  `TspAgent::receive` maps it back to what it returned before (`Discarded`,
  or the verification failure).
- `keystate::Clock` documents why it is not the mediator types' `Clock`
  (monotonic interval clock vs. wall-clock Unix time).
- No behaviour change for `TspAgent`: the shared path is the agent's own
  freshness logic, moved. One ordering detail: an agent asked to receive for a
  VID it holds no private key for now reports `VidNotFound` before checking
  the envelope's addressee.

## [0.4.1] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-did-common`
  0.4 -> 0.4.8, `affinidi-did-resolver-cache-sdk` 0.8 -> 0.8.55,
  `affinidi-encoding` 0.1 -> 0.1.7, `url` 2 -> 2.5, `zeroize` 1 -> 1.8.

## [0.4.0] - 2026-11-15

received messages say whether they were sealed; the adapter's relationship calls return what to send

Breaking (#1024, #1027, #1026).

- **`ReceivedMessage::confidential`** (new field): `false` for a signed-only
  (non-confidential, Rev 3 §3.5) message. `TspAgent::receive` accepts those —
  including control messages, which change relationship state like any other —
  so a consumer that requires confidentiality must check this field (an
  opt-in policy to refuse them is tracked in #1141). Adding
  the field breaks code that builds a `ReceivedMessage` with a struct literal.
- **`TspAdapter` (`messaging-core`):** `unpack` sets `encrypted` from
  `confidential` instead of always `true`. A signed-only message now reports
  `encrypted: false`.
- **`TspAdapter` relationship calls (behaviour change, R3.6):**
  `request_relationship_with_control`, `accept_relationship_with_control` and
  `cancel_relationship_with_control` return the packed RFI / RFA / cancel for
  the caller to transmit. The state-only `request_relationship`,
  `accept_relationship` and `cancel_relationship` now fail with
  `MessagingError::NotSupported` and leave the state untouched; before, they
  moved the local FSM, discarded the control message, and reported success,
  so the peer never heard of it and a second call failed on an invalid
  transition. Requires `affinidi-messaging-core` 0.1.13.
- `From` conversions between `affinidi_tsp::RelationshipState` and
  `affinidi_messaging_core::RelationshipState` (under `messaging-core`).
- **Removed:** the `affinidi-cesr` dependency and `TspError::Cesr`, which
  nothing constructed. This crate has its own minimal CESR codec
  (`message::wire`).
- Docs: `send_routed` no longer claims to require a `Bidirectional`
  relationship (it does not check one); the crate and README state the spec
  version once (TSP 1.0; section numbers cite Rev 3 where unchanged); the
  README's version requirements, badge and related-crates links, feature table
  (`pq`, `test-vectors`), crypto table (sealed box, signed-only) and
  relationship state table (every FSM transition) are corrected, and its
  `messaging-core` example now forms a relationship and unpacks on the
  recipient's side. Misplaced rustdoc on `wire::decode_version`,
  `TspStore::set_thread_digest` and `TspAgent::handle_control` is moved to the
  items it describes.


## [0.3.4] - 2026-11-12

HPKE refuses an all-zero X25519 shared secret; derived secrets are wiped

The classical HPKE-Base suite (`crypto::hpke`, DHKEM(X25519, HKDF-SHA256)) now
refuses an all-zero X25519 output, as RFC 9180 §7.1.4 requires of `Encap` and
`Decap`. That output means the recipient key (on seal) or `enc` (on open) has
small order, so the "shared" secret is a constant known in advance. Sealing to
such a key, or opening a message whose `enc` is such a point, returns
`TspError::Hpke`. `crypto::sealed_box` already applied the same check.

The DH output, the KEM shared secret, the key-schedule `secret`, the AEAD key
and base nonce, and the `LabeledExtract` input and PRK are now held in
`Zeroizing` and wiped when dropped. Before, only the DH output was.

No API change: the functions involved are crate-private. Behaviour change
(R3.6): a peer key of small order is refused instead of being used. No real
X25519 key has small order.

## [0.3.3] - 2026-11-12

one encoding per signed message; key state confirmed before use after a silence

**Signature attachment.** The `-C` attachment group and the `-K` indexed
signature group must now hold exactly one signature: the `-K` group ends where
the signature ends and the `-C` group ends where the `-K` group ends. Neither
count is covered by the signature, and the decoder used to verify the first
signature and skip whatever else the counts declared, so the same signed
message could be re-encoded with extra bytes in the attachment, still verify,
and carry a different wire digest (`MetaEnvelope::sha256`). Such a message is
now a `TspError::InvalidMessage`. Applies to the Ed25519 and the ML-DSA-65
(`pq`) attachment alike. Ed25519 signatures are now checked with
`verify_strict`, as `tsp_sdk` does, which also refuses small-order public keys
and `R` components.

**Key-state freshness (§7.4.2).** After a silence longer than the
re-verification threshold, `TspAgent::receive` refreshes the sender's key state
before acting on the message. If that refresh failed, a second message inside
the resolution rate limit used to be verified against the key state held from
before the silence. The key state now counts as confirmed only once a refresh
has succeeded, or, after one failed, once the resolver reports that it has
re-resolved the VID from its provenance chain (new
`VidResolver::completed_refresh`, default `None`). Until then, messages that
need the refresh are discarded with `TspError::Discarded`, whose text says
whether a refresh is in progress or the last one failed (with the count and
when the next is allowed). The rate limit still bounds how often a peer is
resolved. After consecutive failures the interval doubles, up to eight times
`resolution_rate_limit`, and a success resets it. A message inside the rate
limit after a refresh that succeeded is verified against the fresh key state,
as before.

`DidVidResolver` implements `completed_refresh`: its `refresh` still evicts and
fails by design, and once the application calls `resolve_did` (which after an
eviction also drops the `DIDCacheClient`'s cached document) the re-resolved
value confirms the key state. `DelegatingVidResolver` passes it through and
replaces any locally registered copy with it.

Checking the rate limit and stamping the attempt is now one step under one
lock, and an attempt's outcome is recorded against that attempt only, so two
concurrent messages cannot both start a refresh and a slow older refresh cannot
overwrite a newer one's result. A message arriving while another thread's
refresh is in flight is discarded, not held (the agent is synchronous and has
no queue).

The agent records when it last heard from a sender only inside a relationship
(including one a control message has just formed), so the tracker grows with
relationships rather than with every sender whose message verifies, and it
drops a peer's entry when the last relationship any local VID holds with it is
cancelled.

New: `TspAgent::key_state_refresh_failures`; `VidResolver::completed_refresh`;
on `KeyStateTracker`, `try_begin_refresh` (returning a `RefreshToken`),
`record_refresh_succeeded`, `record_refresh_failed`,
`record_confirmed_after_failed_refresh`, `refresh_status` (`RefreshStatus`),
`consecutive_refresh_failures` and `next_resolution_at_ms`. `record_resolved`
and `may_resolve` keep their signatures; `may_resolve` also applies the longer
interval after failed refreshes.

**Behaviour change (R3.6).** A message whose signature attachment declares more
than one signature, or extra bytes after it, is refused. `tsp_sdk` 0.16.0 and
this crate always write exactly one signature, so messages from either are
unaffected; `tsp_sdk` itself still reads a group with further signatures. A
peer whose key-state refresh fails after a silence has its messages discarded
until a refresh succeeds or the resolver re-resolves the VID, where before the
second and later messages inside the rate limit were accepted. With a
`DidVidResolver` this means the application must call `resolve_did` after the
refresh error, as its documentation already asks; until it does, the peer's
messages after a silence are discarded. A custom resolver whose `refresh`
cannot succeed synchronously should implement `completed_refresh`, or its
peers stay unconfirmed after a silence. No wire format changes for conforming encoders.

## [0.3.2] - 2026-11-12

a repeated invite does not reopen a relationship

`TspAgent::receive` applied every verified invite to the relationship FSM. A
signed invite verifies for as long as the sender's key does, so a second copy
of one already handled — re-delivered by a relay, or re-sent by anyone holding
the bytes — took an established relationship back to `InviteReceived` through
the re-establishment edge. `send` then refused until the application accepted
again; followed by a copy of a cancellation it could end the relationship.

The agent now remembers the thread digests of the invites it has acted on for
each VID pair (the most recent 64 per pair, kept across a cancellation; the
set of pairs grows with the number of distinct peers that send a verified
invite) and refuses an invite whose digest it has already seen, with
`TspError::Discarded` and no state change. The losing invite of a
simultaneous-invite race (§7.2.3) is recorded as well, so a late copy of it is
refused once the race is settled. Every invite carries a fresh nonce, so
re-establishment — a peer that lost its half sending a new invite — is
unaffected. A copy of the invite still awaiting our decision
(`InviteReceived`) remains the no-op it was.

The FSM's `Bidirectional` + `ReceiveInvite` edge is unchanged and now
documents that it is for a fresh invite only; a caller driving
`RelationshipState::transition` directly must make the same check. The crate
docs and README now say that TSP gives application messages no identifier to
check, so `receive` returns a repeated message each time and a consumer that
must act once deduplicates it.

**Behaviour change (R3.6).** A peer that re-sends the identical bytes of an
invite we already accepted — rather than a new invite — no longer gets the
relationship reopened; it is refused. A peer still waiting on a lost accept
recovers by sending a new invite. The history is in memory, like the rest of
`TspStore`. No wire format changes.

## [0.3.1] - 2026-11-12

payload frames are read within their `-Z` count

`unpack` panicked on a routed or nested payload whose `-Z` count was shorter
than the fields it framed (for example `-ZAA` followed by a full `XHOP`
layout): the inner message was sliced from past the end of the frame. The
other layouts read their fields from bytes beyond the declared frame instead
of stopping at its end.

The payload frame is now decoded from the extent its `-Z` count declares,
and a field that runs past it is a `TspError::InvalidMessage`. This applies
to every layout, so `unpack` and `forward_routed` return an error for such a
frame rather than panicking or reading past it. Frames this crate builds
always declare their full length and are unaffected. No API change.

## [0.3.0] - 2026-10-22

TSP 1.0 (`YTSP-BAA`

**Breaking on the wire.** Follows the released specification,
trustoverip/tswg-tsp-specification@`ccda6b3` (PR #86), and the reference
implementation `tsp_sdk` 0.16.0.

- **The version marker is `YTSP-BAA` (1.0)**, was `YTSP-AAC` (0.2, Rev 3).
  MAJOR gates processability, so a Rev 3 or Rev 2 message is now refused at
  the envelope (`RevisionMismatch` wrapping `VersionMismatch`), and a 0.2.x
  build refuses ours the same way. Same behaviour as `tsp_sdk` 0.16.0.
- **The ESSR sender field (`VID_sndr`) is mandatory in every confidential
  payload**, HPKE-Base as well as the sealed box (§3.2, §3.7 step 7). Rev 3
  let HPKE-Base write the NULL VID `4BAA`. This crate already carried the
  sender on send, so only the receive side changed: a confidential payload
  whose sender field is NULL is refused with `TspError::Verification`. A
  signed-only (non-confidential) payload may still carry NULL.
- **Keys-free addressing reads any version.** `MetaEnvelope::parse` no longer
  gates on MAJOR, so a mediator still routes between two endpoints that speak
  a revision it has moved past. Full unpack still gates. New
  `wire::read_version` reads a marker without the gate.
- `insecure_deterministic`: `PayloadSender::Null` is now refused for any
  confidential payload, not only the sealed box.
- Spec vectors replaced with the 1.0 Appendix A (all eleven change with the
  version; eight gain the sender VID). Adds the `control-rfi-referral`
  vector, which is unpacked, re-packed byte for byte, and has its
  `Signature_new` checked with `verify_referral`.

## [0.2.2] - 2026-10-01

`salsa20` 0.11, drop `rand_core` 0.6

No behaviour change and no public API change. Sealed-box and control-nonce
randomness now come from `rand` 0.10 instead of `rand_core` 0.6's `OsRng`
(both are the OS CSPRNG), and HSalsa20 takes salsa20 0.11's key type. The
TSP Rev 3 spec vectors pass unchanged.

## [0.2.1] - 2026-09-17

relationship re-establishment (recovery

- **Relationship re-establishment (recovery).** `RelationshipState::transition`
  now accepts `ReceiveInvite` from the established states instead of raising
  `InvalidTransition`: `Bidirectional + ReceiveInvite → InviteReceived` (a peer
  that lost its half re-invites, and the side that kept the relationship
  re-accepts to repair it), and a re-sent invite while `InviteReceived` is
  idempotent. There is no new control message — a re-invite over a live
  relationship *is* the reconcile signal. Strictly more permissive: a transition
  that used to error now succeeds. See the design note
  `tsp-relationship-recovery.md` (D2).

- **Test: the Appendix A vectors re-pack byte for byte.** A new non-default
  `test-vectors` feature adds `message::direct::insecure_deterministic`
  (hidden from the docs): `pack_insecure_deterministic` takes the vector's
  ephemeral material — `ikmE` for HPKE-Base, via RFC 9180 `DeriveKeyPair`, or
  `skEm` for the sealed box — plus an `XPAD` nonce and a NULL ESSR sender
  field, which the vectors use and every public packing function still never
  writes. Reusing an ephemeral key destroys confidentiality, so the module is
  for regenerating vectors and nothing else. This crate's tests enable the
  feature through a dev-dependency on itself, and every vector except the
  post-quantum one, which publishes no ephemeral material, now re-packs to
  the published bytes.
- **Test: the Appendix A vectors are the merged specification's.**
  `tests/vectors/rev3.json` moves from the pre-merge `YTSP-ABA` vectors to
  those of trustoverip/tswg-tsp-specification@`f5b8668`, at `YTSP-AAC`, which
  changed every message and the control vectors' SAIDs. Checked value by value
  against tsp_sdk 0.11.0's own `test_vectors/rev3.json`. No library change:
  the crate already emitted `AAC`, and still reads `ABA` since MINOR does not
  gate processing.
- **Fix: `MAX_HOPS` is 64 (was 16).** The specification sets no maximum, and
  17-hop routes packed by the ToIP reference, Go and Dart implementations were
  refused on decode. The same bound applies when packing a route and when
  decoding any hop list or reply path.
- **Fix: an XSCS/XCTL body holding anything but exactly one Bytes primitive is
  refused.** It was read as its first primitive, silently dropping the rest of
  the `-A##` stream, and data after the stream was ignored. The body is now
  held to the form the specification's vectors and the ToIP reference use: an
  `-A##` stream that ends the payload frame and holds one Bytes primitive. See
  [tswg-tsp-specification#77](https://github.com/trustoverip/tswg-tsp-specification/issues/77).
- **Fix: the accepting endpoint recognises a cancellation that names its own
  accept.** `send_relationship_accept` now records the accept's digest, which
  identifies the other half of the relationship (§7.2.1). A peer that names
  that half, as the Go and Dart implementations do, was refused as naming
  "an unrecognised relationship".

## [0.2.0] - 2026-09-15

Trust Spanning Protocol specification Rev 3

Carries the 0.1.16 dependency move below as well: this branch merged it in,
so if 0.2.0 ships first there is no separate 0.1.16 release and the section
under it describes work that is in this one.

**Breaking: nothing this crate packs can be unpacked by a Rev 2 peer, and
nothing a Rev 2 peer packs can be unpacked here.** There is no compatibility
mode and no negotiation. Rev 3 changed the crypto mode, the version byte, the
long count-code prefix and every payload type code at once, so the two revisions
share no frame either side can even classify — the failure is a decode error,
not a downgrade. See `docs/tsp/rev3-migration.html`.

Wire format:

- **HPKE-Auth → HPKE-Base** (RFC 9180 mode `0x02` → `0x00`). The sender's static
  key no longer enters the KEM; sender authenticity comes from the ESSR
  signature alone, which is where Rev 3 puts it. The ciphertext primitive code
  changes with it, `G` (6) → `F` (5). Suite is unchanged:
  DHKEM(X25519, HKDF-SHA256) with ChaCha20Poly1305. `info` is now `YTSP-`.
- **The version marker is `YTSP-AAC` (0.2)**, was Rev 2's `YTSP-AAB` (0.1), and
  the field is **MAJOR.MINOR — two components, not three**.

  Rev 3 as proposed kept Rev 2's constant across a revision that changes the
  crypto mode, the ciphertext code, the long count-code prefix and every payload
  layout, leaving the two revisions advertising the same version and a structural
  probe on a field Rev 3 *deletes* as the only discriminator. Raised on
  [spec PR #63][pr63]; upstream changed it to `ABA`, reading the three characters
  as MAJOR, MINOR, PATCH.

  We do not follow that reading. PATCH has no role in a wire version — semver
  defines it as a backward-compatible bug fix, a change that by definition cannot
  alter what goes over the wire, so a receiver can never act on it. The two
  readings also disagree about the value: the trailing 12 bits are one number
  under MAJOR.MINOR, so Rev 2 is 1, `ABA` is **64**, and the next version is
  `AAC` = 2. The jump to 64 is an artifact of splitting the field. Raised
  upstream by Sam Smith; this anticipates that resolution rather than waiting
  for it.

  **Nothing about interoperating depends on the choice.** Only MAJOR gates
  processability, MAJOR is the same first character either way, and neither
  implementation refuses a message on MINOR — the reference discards it entirely.
  The published Appendix A vectors carry `ABA` and still verify here, because a
  message's digest and signature cover the version bytes *it* carries, not ours;
  the vector suite and the 14/14 interop run both confirm it.

  A parse that fails against a frame whose version is not ours is re-reported as
  `TspError::RevisionMismatch`, naming both revisions and carrying the underlying
  error — a Rev 2 frame otherwise dies at the ciphertext selector with "missing F
  ciphertext field", which points at the crypto layer for a problem that is
  nothing of the sort.

[pr63]: https://github.com/trustoverip/tswg-tsp-specification/pull/63
- **Long count codes are `--X#####`**, were Rev 2's `-0X#####`.
- **Payload type codes replaced**: `XSCS`, `XHOP`, `XRFI`, `XRFA`, `XRFD`, and
  the new `XCTL` and `XPAD`. Rev 2's `XAAA` / `TSP_TMP` is gone.
- **Rev 2's `-S` signed-only wrapper is gone.** §3.5 makes a message "entirely
  confidential, or entirely non-confidential (signed only), but never mixed": a
  signed-only message is now an `-E` frame whose payload sits where the
  ciphertext would be.
- **A nested message's inner frame is carried raw**, without Rev 2's enclosing
  `B` variable-data field.
- **The nonce is 128-bit**, was 256-bit.
- **An accept's two digests swapped order.** §7 puts the echoed invite digest in
  `Digest` and the accept's own SAID in `Reply_Digest`; we had it the other way
  round. `ControlMessage::reply` holds the echoed one and
  `ControlMessage::digest` the self-addressing one — note which is which, the
  field names read backwards against the spec.
- Digests are §7.2.1 SAIDs: derived over the whole message with the digest slot
  filled by 33 dummy `0x23` bytes, with the padding field excluded.

Protocol behaviour, all new:

- **Application messages are gated on a relationship** (§7.2.2). Default is
  `RelationshipPolicy::Gated`; `Ungated` restores the old accept-anything
  behaviour for deployments that want it. Any recorded relationship admits an
  application message, not only a completed one — §3.6 lets a sender pack user
  data with its invite.
- **The §7.2.3 invite race is broken by digest comparison.** Both endpoints keep
  the invite with the lexicographically lower digest, so simultaneous invites
  converge instead of forming two half-relationships.
- **Cancellation follows §7.3's three cases**, including answering a cancel that
  names a digest belonging to neither half of the relationship we hold.
- **Key state is re-resolved on failure and after silence** (§7.4.2), behind a
  `KeyStatePolicy` with a re-verification threshold and a resolution rate limit,
  and an injectable `Clock` so the timing is testable.
- **`Reply_Path`** (§7.2.4): an invite can ask for its accept over a route.
- **`Referral_Field`** (§7.2.5): a VID can be introduced over an existing
  relationship, carrying that VID's own signature. `verify_referral` checks it,
  and needs the introduced VID's key, so resolution — and therefore the caller —
  supplies it.
- **The padding field is fillable** (§7.5), and `XPAD` sends padding alone.
  Padding is excluded from the digest derivation, so filling it cannot change
  what was signed.
- **`XCTL`** carries an upper-layer control payload.

Bug fixes found on the way, both latent on `main`:

- `decode_count` returned long-form counts with the identifier bits still in
  them. Every long-framed message decoded to a wrong length.
- `is_tsp` and the ingress classifiers in the SDK, mediator and mediator-common
  knew only the short count code `0xF8`, so a long-framed TSP message was not
  recognised as TSP at all. The *constants* had never drifted; the predicates
  had.

- **The libsodium sealed box (§8.3) is implemented**, so a message from a peer
  that has not migrated can be read. `PkaeScheme` names the two schemes,
  `pack_sealed_box` sends under the old one, and `unpack` accepts either — the
  ciphertext field's code (`C` against HPKE-Base's `F`) is the only thing on the
  wire that says which, so nothing is negotiated.

  §8 tells new implementations not to use it: "implementors SHOULD consider
  migrating to the HPKE option specified in this document. We MAY remove this
  option in the future." It is here for reading, not for choosing.

  Two payload rules come with the scheme and are handled by the packing code
  rather than the caller. The sender VID travels *inside* the encrypted payload,
  because a sealed box is anonymous and has no AAD to bind it to — §3.7 step 7
  has the receiver check it against the envelope. And control messages carry a
  Blake2b-256 digest under CESR code `F` rather than SHA-256 under `I`; both are
  32 bytes, so the code is the only thing separating them, and a mismatch is
  refused at the field rather than later at the digest comparison where it would
  read as tampering.

  Built on the same primitives as `affinidi-messaging-didcomm-v1` and for the
  same reason: the RustCrypto `crypto_box` crate would be a drop-in but depends
  on curve25519-dalek 4, which would reintroduce a second dalek generation into a
  workspace that is on 5.

Conformance:

- **The specification's own test vectors now run as a test suite**
  (`tests/spec_vectors.rs`, fixture extracted from spec commit `66a1580` and
  checked value by value against `tsp_sdk` 0.10.0's own
  `tsp_sdk/test_vectors/rev3.json`, which is the file the appendix was rendered
  from). **All ten pass**, including the post-quantum vector.

  The two sealed-box vectors are the reason that scheme is worth having tested
  rather than merely written: a sealed box is non-deterministic, so it cannot be
  checked by re-packing and comparing bytes, and three details of the
  construction are invisible to a round-trip test because an implementation that
  gets them wrong agrees with itself perfectly — the HSalsa20 key-derivation
  step, libsodium's MAC-before-ciphertext layout, and the nonce being derived
  from both public keys rather than random.

  These check something interop cannot. The harness packs with one
  implementation and unpacks with the other, so a *shared* misreading passes it.
  The vectors are fixed and external, and because `unpack` recomputes an invite's
  or accept's SAID and refuses the message on a mismatch, every control vector
  validates the whole §7.2.1 derivation — version, both VIDs, payload fields,
  digest slot dummied — against a value this crate had no part in producing.

- **Found five defects in the published appendix, and all five are now fixed
  upstream.** `control-rfd`'s message was 393 characters, a length base64 cannot
  produce; the scan that followed found the same three-character loss in
  `pq_alice`'s ML-DSA signing key, in the post-quantum vector, and in two long
  forms whose `did:peer:4` self-certifying hash no longer matched the document
  they carried. Every TSP message is its `-E` count code, the content that count
  declares, and a signature group that declares its own length the same way;
  every intact vector satisfies that identity exactly.

  Reported against [spec PR #63][pr63] and repaired there. The suite now asserts
  the identity across all ten vectors rather than the eight that decoded, and
  `control-rfd` carries its real check: a cancel names the relationship-forming
  message it ends by that message's digest, and carries no nonce.

- **Post-quantum is implemented, behind the `pq` feature** (§8.1, §8.2.1):
  HPKE-Base over the `MLKEM768-X25519` hybrid KEM (`crypto::hpke_pq`) and
  ML-DSA-65 signatures under the code `1AAQ` (`crypto::ml_dsa`), with
  `direct::pack_pq` and a key-typed `direct::unpack_with`. `unpack` is unchanged
  and still means Ed25519 and X25519.

  It was held back until now for want of anything to check it against, and that
  is what changed: three of the four things missing were the truncated values
  above, and the fourth was whether the published 32-byte encryption key was a
  whole key. Rev 3 gained a sentence on 8 September saying it is — a seed
  `DeriveKeyPair` expands — and the suite now verifies that expansion reproduces
  each identity's published 1216-byte public key.

  Three choices here are invisible to a round-trip test and each is a plausible
  way to be wrong on the wire: which hybrid (X-Wing and `MLKEM768-X25519` share
  every size, so building the wrong one fails decapsulation with no length
  mismatch to point at), which ML-DSA (pure, prehash and `sign_internal` all
  produce a 3309-byte signature that verifies against itself), and which key
  expansion. The vector settles all three.

  **The VID model does not carry these keys** — `ResolvedVid`'s are `[u8; 32]`
  and an ML-DSA-65 verifying key is 1952 bytes — so nothing above this crate can
  send or receive one yet, and `1AAQ` is still provisional pending CESR issue
  #14. See `docs/tsp/post-quantum.md`. Off by default for both reasons.

Interop: **19/19 against the released `tsp_sdk` 0.10.0**, the reference's first
Rev 3 release — both directions across direct, routed, nested, 2 MiB, the sealed
box, invite, accept, cancel and post-quantum, plus a negative case asserting that
a post-quantum ciphertext offered classical keys is refused rather than misread.
The harness no longer needs a local checkout of the reference or any patches to
it; see `docs/tsp/interop.md`.

## [0.1.16] - 2026-09-07

`sha2` 0.11, `hkdf` 0.13, `blake2` 0.11, `chacha20poly1305` 0.11

No behaviour change and no public API change: these are private dependencies
here, which is what lets each crate move on its own schedule. Verified by
`cargo tree`/grep that no RustCrypto type appears in a public signature anywhere
in the workspace.

One import changed, in the HPKE path: `aead` 0.6 renamed `AeadInPlace` to
`AeadInOut` (the in-place helpers remain provided methods on it) and replaced
generic-array with hybrid-array, so `aead::generic_array::GenericArray` became
`aead::array::Array`.

99 tests green, including the HPKE seal/open round-trips.

## [0.1.15] - 2026-08-31

**Bug fix: a DID-valued `TSPTransport` endpoint was returned as a transport URL.**

`did:` is a valid URL scheme, so `Url::parse("did:webvh:…")` succeeds. The
`TSPTransport` service endpoints were collected with a bare `Url::parse(..).ok()`
and no scheme test, and a `serviceEndpoint` naming a *mediator's DID* — the
"I am mediated" shape a persona document publishes — arrived in
`ResolvedVid::endpoints` indistinguishable from a real endpoint. On a live
mediator it travelled all the way to the HTTP client, which could not build a
request from it (`builder error for url (did:webvh:…/inbound)`) and abandoned
the message after five retries.

- `ResolvedVid::endpoints` now holds **only HTTP-family transport URLs**
  (`http`/`https`/`ws`/`wss`). Anything else with no delivery rule is dropped.
- New `ResolvedVid::mediators: Vec<String>` holds the DID-valued endpoints. The
  advertisement is kept, not discarded: it says who carries this VID's traffic,
  and the transport URL is one resolve away in *that* DID's document. Dropping
  it silently would be its own bug — a mediated peer would read as "does not
  speak TSP".
- New `ResolvedVid::advertises_tsp()` — "advertises TSP transport at all, by URL
  or by mediator DID". Callers testing `!endpoints.is_empty()` as a TSP-capable
  signal want this instead.

**Semver.** `ResolvedVid` is a public struct with public fields and is not
`#[non_exhaustive]`, so adding `mediators` is technically breaking for an
external consumer that builds one with a struct literal (in-workspace, all four
such sites are updated). Released as a **patch** per
[ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk`
pins this crate through `[patch.crates-io]`, and a minor bump would break the
redirect and pull a second copy from crates.io. Deserialization is unaffected —
the new field is `#[serde(default)]`.

## [0.1.14] - 2026-07-31

Moves to **curve25519-dalek 5** (`ed25519-dalek` 2 -> 3, `x25519-dalek` 2 -> 3),
which brings rand_core 0.10 and signature 3 with it. rand 0.10 renamed `OsRng`
to `SysRng` *and* made it fallible (`TryRng<Error = SysError>`), so it no longer
satisfies dalek's `CryptoRng` bound; key generation moves to `rand::rng()`.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk` pins this crate through
`[patch.crates-io]`, and a minor bump would break the redirect and pull a second
copy from crates.io.

## [0.1.13] - 2026-07-19

affinidi-did-common 0.4

- Bumped the `affinidi-did-common` requirement from `"0.3"` to `"0.4"`.
  No functional change to this crate: `Document` gained a typed
  `also_known_as` field, which is additive.

## [0.1.12] - 2026-06-30

rustfmt-only

- Pure `cargo fmt` reformatting (use-statement, function-signature and call wrapping in
  `lib.rs`, `message/envelope.rs`, `message/wire.rs` and the `alice_and_bob` example).
  No code or behaviour change. Restores a clean `cargo fmt --all --check` for the workspace.

## [0.1.11] - 2026-06-29

README: reflect full reference interop

- README now states that `affinidi-tsp` wire-interoperates with the ToIP reference
  (`tsp-sdk`) for all message types (replacing the stale "does not interoperate" note).
  Docs-only; no code change.

## [0.1.10] - 2026-06-29

spec-compliant relationship Control (full tsp_sdk wire parity)

- **Relationship Control (invite / accept / cancel) now matches the ToIP reference and
  interoperates both directions** — completing full TSP wire parity (Direct/Routed/Nested/
  Control all interop with `tsp_sdk`). Control payloads are now CESR-coded per the spec:
  invite → `XRFI` + hop list + 32-byte `TSP_NONCE` + empty VID; accept → `XRFA` + 32-byte
  SHA-256 `reply`; cancel → `XRFD` + 32-byte SHA-256 `reply`. Replaces the previous
  serde-serialized `ACT` marker and 16-byte nonce.
- **Correlation digest = `SHA256(plaintext payload frame)`** (`thread_digest`), computed at
  `pack` (before sealing) and `unpack` (after decrypt), byte-identical to the reference's
  `thread_id`. The accept/cancel `reply` references the invite's `thread_digest`. (BLAKE2s
  `message_digest` is retained only as an opaque message id.)
- `ControlMessage` is now `{ control_type, nonce: Option<[u8;32]>, reply: Option<[u8;32]>,
  route }`; `PackedMessage`/`UnpackedMessage` expose `thread_digest`. The relationship FSM
  records the invite digest per `(our, their)` and verifies an accept's `reply` against the
  invite it sent. States/transitions unchanged.
- Wire-breaking for Control (Direct/Routed/Nested unchanged); accept/cancel APIs now take the
  thread digest.

## [0.1.9] - 2026-06-29

spec-compliant Routed/Nested payloads + reference-aligned size cap

- **Routed and Nested payloads now match the ToIP reference (`tsp_sdk`) and interoperate
  both directions.** The payload frame inside `-Z` is now kind-encoded per the spec:
  Direct=`XSCS`+`B(body)`, Nested=`XHOP`+empty-hop-list+`B(body)`, Routed=`XHOP`+hop-list+
  `B(body)` (hops as `-J<count>` + a `B` field per VID). Replaces the previous
  affinidi-private `ANS`/`ART` markers and the bespoke `encode_route` (the route is now the
  CESR hop list, not baked into the plaintext). `UnpackedMessage` gains `hops`. New
  `direct::pack_with_hops`; `routed::next_hop(&UnpackedMessage)` (was `next_hop(&[u8])`).
  Control stays on its `ACT` marker (relationship interop is a separate follow-up).
- **Size cap aligned with the reference:** `MAX_FIELD_SIZE` is now `3 * (1 << 24)` (~48 MiB,
  the reference's `DATA_LIMIT`) instead of 1 MiB, so affinidi accepts any field the reference
  can validly send; `MAX_MESSAGE_SIZE` (the ciphertext guard) tracks it. `decode_hops` is
  bounded by `MAX_HOPS` so the larger cap can't let a hostile hop count over-allocate.
  Verified by a 2 MiB Direct round-trip in the interop harness (exercises the large CESR
  variable-data code).
- Wire-breaking for Routed/Nested (Direct unchanged/byte-exact); API: `next_hop` signature
  changed, `pack_with_hops` added, `pack_routed`/`pack_nested` public signatures unchanged.

## [0.1.8] - 2026-06-29

spec conformance (2/2): CESR wire framing + RFC-9180 HPKE (tsp-sdk interop)

- Rewrote the Direct-message wire format to the TSP spec's CESR framing (the `-E` envelope
  frame, `YTSP` version, var-data VID codes, `G` ciphertext code, `-Z`/`XSCS` payload frame,
  `-C`/`-K` signature framing). The magic byte is now `0xF8` (the `-E` count code), was
  `0xD4`. The message kind (Direct/Routed/Nested/Control) now travels in the *encrypted*
  payload, not the cleartext envelope (`MetaEnvelope` reports a Direct placeholder).
- Corrected four RFC 9180 deviations in the hand-rolled HPKE — DHKEM KEM context order
  (`enc‖pkR‖pkS`), `LabeledExtract` returning the real PRK, and the DHKEM `eae_prk` /
  `shared_secret` labels. These were latent correctness bugs (the prior output was
  non-standard, only self-consistent).
- With both, a Direct message now round-trips **both directions** against the ToIP reference
  `tsp_sdk` 0.9.0-alpha2 (verified by the `interop/` harness). Routed/Nested/Control build on
  the same framing.
- Wire-breaking but API-stable (`pack`/`unpack`/`pack_routed`/`pack_nested` signatures
  unchanged), so consumers need no code changes beyond rebuilding.

## [0.1.7] - 2026-06-28

spec conformance (1/2): ChaCha20Poly1305 HPKE AEAD + empty HPKE info

- The HPKE AEAD is now **ChaCha20Poly1305** (was AES-128-GCM) and the HPKE `info` is
  now empty/`NULL` (was `"TSP-v1-direct"`), matching the TSP spec (v1.0 Implementor's
  Draft Rev 2), which mandates ChaCha20Poly1305 and `info = NULL`. The HPKE suite ID's
  AEAD code is updated `0x0001 → 0x0003` accordingly.
- **Wire-breaking:** the ciphertext format changed; messages packed by 0.1.6 (or any
  AES-GCM build) will not decrypt under 0.1.7. TSP is pre-adoption / experimental, so
  no migration is provided. The public API is unchanged (`seal`/`open`/`pack`/`unpack`
  signatures identical), so consumers need no code changes.
- This is the first of two spec-conformance steps. The CESR envelope / payload /
  signature **framing** is still being brought to spec (a follow-up); full interop with
  the reference (`tsp-sdk`) lands once both are done. See
  [`docs/tsp/interop.md`](../../../docs/tsp/interop.md).

## [0.1.6] - 2026-06-22

ingress sniff + keys-free envelope metadata

- New `message::meta` module for relays/mediators that must route a message
  without holding keys: `is_tsp` (cheap first-byte classifier — every TSP
  message starts with the CESR `1AAF` magic byte `0xD4`, vs DIDComm's `{`/`ey`),
  the `TSP_MAGIC_BYTE` constant, and `MetaEnvelope::parse` which reads the
  cleartext sender/receiver VIDs + message type and computes the SHA-256 message
  id without decrypting the payload.
- Re-exported at the crate root (`is_tsp`, `MetaEnvelope`, `TSP_MAGIC_BYTE`).
- Purely additive; patch bump 0.1.5 → 0.1.6.

## [0.1.5] - 2026-06-22

routed & nested message modes (§5.3 / §5.5)

- New `message::routed` module implementing TSP routed mode (multi-hop relay
  through intermediaries, with the remaining route carried inside each
  HPKE-sealed routing layer and re-sealed/re-authenticated at every hop) and the
  nested metadata-privacy wrapper. The inner message stays opaque to every
  intermediary. Replaces the previous `MessageType::Nested`/`Routed`
  recognized-but-unimplemented stubs.
- Public primitives `pack_routed`, `pack_nested`, `next_hop`, and the `RouteStep`
  / `MAX_HOPS` exports.
- New high-level `TspAgent` methods `send_routed`, `send_nested`, and
  `forward_routed` (returning `ForwardOutcome::{Relay, Deliver}`), which resolve
  each hop's keys via the agent resolver.
- `TspAdapter::wrap_for_relay` (messaging-core) now implemented (was
  `NotSupported`): relays an opaque packed message to the next hop toward the
  final recipient, as the adapter's default VID.
- Purely additive; patch bump 0.1.4 → 0.1.5. 84 tests incl. a full multi-hop
  crypto round-trip and a two-intermediary agent-level relay.

## [0.1.4] - 2026-06-22

DID-document VID resolver

- New `DidVidResolver` (behind the existing `did-resolver` feature): resolves a
  DID (`did:web` / `did:webvh` / `did:peer` / `did:key`) to a `ResolvedVid` via
  `DIDCacheClient`, reading the Ed25519 signing key from `authentication`, the
  X25519 encryption key from `keyAgreement`, and TSP transport endpoint(s) from a
  `TSPTransport` service entry. DID resolution is async (`resolve_did`) and cached;
  the synchronous `VidResolver` trait serves from that cache.
- New `TspError::DidResolution` variant (additive — `TspError` is already
  `#[non_exhaustive]`) and a new optional `affinidi-encoding` dependency pulled in
  only by the `did-resolver` feature.
- Purely additive; patch bump keeps the `0.1` pin valid. No behaviour change to
  existing APIs.

## [0.1.3] - 2026-06-14

non_exhaustive TspError (W7 sweep)

- `TspError` is now `#[non_exhaustive]` (ADR-0003) so new variants land
  additively. Patch bump keeps the `0.1` pin valid; consumers that `match` it
  must add a `_` wildcard arm. No behaviour change.

## [0.1.2] - 2026-06-14

build fix: drop deprecated `GenericArray::from_slice`

- The HPKE module (`crypto/hpke.rs`) no longer calls the now-deprecated
  `GenericArray::from_slice` for the AES-128-GCM key/nonce — the key is built via
  `KeyInit::new_from_slice` and the nonce via `GenericArray::from([u8; 12])`.
  Keeps the crate compiling under `-D warnings` against `generic-array` 0.14.9+,
  which deprecated `from_slice`. Behaviour-identical (seal/open round-trip tests
  unchanged).
