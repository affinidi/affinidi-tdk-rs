# Changelog

## [0.6.12] - 2026-12-31

A limit for the number of keys a DID document lists

- **Added: `Document::check_key_limits`, with the limits in `key_limits`.** A
  verification relationship may have 64 entries, of which 8 may name a key of
  more than 200 characters, as post-quantum keys are. An entry listed twice
  counts twice. `verificationMethod` may have 320 methods, of which 40 with such
  a key. The new `DocumentError::TooManyKeys` and `TooManyLongKeys` name the list
  and its limit.
- **Changed: the functions that look through a document's keys refuse one over a
  limit.** `negotiate_authcrypt` and `select_anoncrypt_key` return
  `InvalidMaterial`, the `select_*` and `recipient_*` functions `None`.
  `crypto_posture` reads no key of such a document: the report has the new
  `PostureGap::TooManyKeys`, and what the document declares stays its effective
  posture, so a `pq` identity never reads as `classical`.
- **Added: `DocumentKeys`**, a reader that decodes each key of a document once,
  and `posture::crypto_posture_of`, which takes one.

## [0.6.11] - 2026-12-23

did:peer numalgo 4: the hash segment is length-bounded before it is decoded

- **Fixed: unbounded base58 decode of a did:peer:4 hash.** `parse` decoded the hash segment in
  full before any size check, so a crafted identifier with a very long hash cost quadratic
  time. A hash longer than the new `MAX_HASH_LEN` (48 characters, a base58btc sha2-256
  multihash with its multibase prefix) is now refused before decoding.

## [0.6.10] - 2026-12-22

did:peer numalgo 4: the long form resolves, checked against its hash; the short form is refused with its own error

- **Added: did:peer numalgo 4.** `did:peer:4<hash>:<document>` (long form) parses only if
  `<hash>` is the sha2-256 multihash of the encoded document's characters and the document
  is multicodec-`json` JSON. It resolves offline to that document with `id` set to the long
  form, the short form in `alsoKnownAs`, each method's `controller` defaulted to the DID,
  and relative references (`#key-1`) made absolute against the DID. An encoded document
  longer than `MAX_ENCODED_DOCUMENT_LEN` (16 KiB) is refused before it is decoded.
  `did:peer:4<hash>` (short form) parses. Resolving it fails with the new
  `DIDError::PeerShortForm`, because it carries no document. Needed for TSP identifiers and
  shared-connect links (VTI-LNK-152).
- **Added: `PeerNumAlgo::HashedDocument` (`4`). `PeerNumAlgo` is now `#[non_exhaustive]`**
  (ADR 0003). This is technically breaking for a downstream exhaustive `match`, so it ships as
  a patch per ADR 0003 point 3, because affinidi-did-common is pinned externally. No crate in
  the workspace or the local registry matches on it.
- **Added: `DIDError::PeerShortForm`.** `DIDError` is already `#[non_exhaustive]`.
- **Dependency:** `sha2` (workspace version, already in the graph through affinidi-crypto) is
  now named directly.

## [0.6.9] - 2026-12-21

Service accept profile for `HPKE-10-KE`, behind `post-quantum`

- **Added: `PQ_HPKE_PROFILE` (`didcomm/v2;env=pq-hpke`), `advertises_pq_hpke` and
  `recipient_hpke_10_ke_key`.** The recipient's `HPKE-10-KE` key, only when a
  `DIDCommMessaging` service also lists the profile. The profile string is proposed, not yet
  agreed. `select_hpke_10_ke_key` is unchanged and still checks no profile.
- Behaviour: none for existing callers; a sender may emit `HPKE-10-KE` only to a recipient
  that lists the profile.

## [0.6.8] - 2026-12-21

Read an `HPKE-10-KE` key from a DID document, behind `post-quantum`

- **Added: `key_negotiation::select_hpke_10_ke_key`.** The first listed `keyAgreement` key
  whose `publicKeyJwk` is `{kty: AKP, alg: HPKE-10-KE, pub}`, decoded and validated; a JWK
  carrying `priv` or a malformed `pub` is skipped. No service accept profile is defined for
  it, so none is checked.
- `post-quantum` now also enables `affinidi-crypto/hpke-10-ke`. Requires `affinidi-crypto` 0.5.7.

## [0.6.7] - 2026-12-20

did:peer:2 carries and resolves ML-KEM and MLKEM768-X25519 key-agreement keys

- **Changed (behaviour): a did:peer:2 may carry a key-encapsulation public key under
  purpose `E`**: ML-KEM-512 (0x120b), ML-KEM-768 (0x120c), ML-KEM-1024 (0x120d) and the
  TSP `MLKEM768-X25519` key (provisional 0x300000). Each must have its fixed FIPS 203 /
  TSP length (800, 1184, 1568, 1216 bytes). Parsing used to refuse them with
  `unsupported did:peer:2 codec`, so a post-quantum client could not mint a did:peer
  identity with an ML-KEM key. They resolve as a `Multikey` with `publicKeyMultibase`
  under `keyAgreement`, the shape `key_negotiation::select_ml_kem_key` reads.
- **Fixed: `DocumentExt::expand_peer_keys` keeps such a key as it is.** It expanded every
  key through its did:key form, which refuses key-encapsulation codecs, so a did:peer:2
  carrying one failed to resolve through affinidi-did-resolver-traits' `PeerResolver`
  (and so through affinidi-did-resolver-cache-sdk) with `Key expansion error`.
- Such a key under any other purpose (`V`, `A`, `D`, `I`) is refused: it cannot sign.
  did:key and did:peer:0 still refuse key-encapsulation keys.
- **Fixed: a did:peer:2 service's abbreviated `a` (accept) and `r` (routing keys) were
  dropped on resolution.** The abbreviated endpoint deserialized as the long form, which
  ignored them; they now appear as `accept` and `routing_keys` in the resolved service
  endpoint. A did:peer:2 can therefore advertise `didcomm/v2;env=pq-hybrid`. Consumers
  that read routing keys from resolved did:peer:2 services now see the ones the DID lists.
- **Added: bounds on did:peer:2 services.** A service is refused on decode when it has more
  than `MAX_SERVICE_LIST_ENTRIES` (32) endpoints, or an endpoint's `accept` or
  `routing_keys` list has more than 32 entries or an entry longer than
  `MAX_SERVICE_LIST_ENTRY_LEN` (16,384 bytes). A did:peer:2 is self-asserted, so these
  stop one DID handing a consumer an arbitrarily long list.
- Requires affinidi-encoding 0.2.5 (`ML_KEM_512_PUB`).

## [0.6.6] - 2026-12-16

`crypto_posture(&Document)`: one reading of a DID document's cryptographic posture (classical, hybrid or pq)

- **Added: `posture::crypto_posture`, `CryptoPosture`, `PostureReport`, `PqCapabilities`,
  `PostureGap`, `TspEncryptionKey`** and the constants `CRYPTO_POSTURE_MEMBER`,
  `PQ_HYBRID_ACCEPT`, `DIDCOMM_SERVICE_TYPE`, `TSP_SERVICE_TYPE`,
  `TSP_ENCRYPTION_KEY_MEMBER` and `MLKEM768_X25519_PUB`, per `vta/dids/_shared/0.5` §21
  (trustoverip/dtgwg-trust-tasks-tf#1581).
  - `declared` is the top-level `cryptoPosture` member; `effective` caps it at what the
    document publishes (§21.1 item 3); `gaps` says why it is capped.
  - `capabilities` says what a sender can use per channel (DIDComm, TSP, signing,
    attestation), whatever is declared: an ML-KEM key with `didcomm/v2;env=pq-hybrid`
    keeps working for DIDComm on a document that declares nothing.
  - `tsp_encryption_key` is the key a TSP service names in `encryptionKey`, or the only
    TSP key type the document publishes; a document listing both and naming neither is a
    gap, not a guess.
  - Always compiled: it reads multicodecs and key lengths only, so it needs no crypto
    feature.

## [0.6.5] - 2026-12-14

ML-DSA did:keys use the `u` header and the `#vm` fragment (w3c-ccg/did-key-spec#78)

- **Changed (behaviour), behind the `ml-dsa` feature: an ML-DSA did:key's
  verification method is `did:key:u…#vm`.** 0.6.3 and 0.6.4 used `#<multibase>`. Every
  relationship references the `#vm` id. Classical did:keys (Ed25519, P-256,
  P-384, secp256k1, X25519) keep `#<multibase>`, and did:peer:0 keeps the
  multikey fragment for every key type, since the did:peer spec did not change.
- **Changed (behaviour): a did:key whose multibase header is not its key type's
  is refused** at parse, so a base58btc (`z`) ML-DSA did:key is invalid, as the
  spec requires. `DID::generate_key` produces `u` ML-DSA did:keys and sets the
  key id to the `#vm` verification method.
- **Fixed: `expand_peer_keys` re-encodes a key in its key type's header
  before expanding it through did:key**, so a base58btc ML-DSA key in a
  did:peer:2 document still expands. The document keeps its own
  `publicKeyMultibase` string.
- Requires affinidi-encoding 0.2.4.

## [0.6.4] - 2026-12-13

ML-KEM-1024 keyAgreement keys are selected for the hybrid envelope, preferred over ML-KEM-768

- **Added, behind `post-quantum`: `select_ml_kem_key`**, the first
  `keyAgreement` key of a given ML-KEM parameter set (decoded and validated),
  and **`recipient_ml_kem_key`**, the recipient's strongest ML-KEM key when
  its document advertises the `didcomm/v2;env=pq-hybrid` profile:
  ML-KEM-1024 before ML-KEM-768, whatever the document order. An invalid
  1024 key falls back to a valid 768 one.
- `select_pq_key` and `recipient_pq_key` are unchanged and still consider
  ML-KEM-768 only.
- An ML-KEM-1024 `Multikey` (`mlkem-1024-pub`) in `keyAgreement` parses and
  is never picked by classical negotiation.

## [0.6.3] - 2026-12-11

ML-DSA did:key and did:peer:0 resolve; an ML-DSA did:peer:2 key under `E` is refused

- **Fixed, behind the `ml-dsa` feature: an ML-DSA-44/65/87 `did:key` (and
  `did:peer:0`) resolves.** 0.6.2 generated them but resolving one failed with
  `Unsupported key codec: 0x1210`. The document has one `Multikey`
  verification method under `authentication`, `assertionMethod`,
  `capabilityInvocation` and `capabilityDelegation`, and no `keyAgreement`
  (ML-DSA is a signature scheme). The key's length is checked against its
  codec when the DID is parsed, as before. Without the feature, resolution
  refuses an ML-DSA `did:key` with an error naming the feature.
- **Fixed: a `did:peer:2` with an ML-DSA key under purpose `E` is refused
  when parsed.** It used to resolve with a signature-only key in
  `keyAgreement`, where a DIDComm sender would select it. An ML-DSA key under
  a signing purpose (`V`, `A`, `I`, `D`) resolves as before.
- No DID length limit is added: neither DID Core nor the did:key
  specification sets one. ML-DSA DIDs are 1804, 2678 and 3552 characters.

## [0.6.2] - 2026-12-11

ML-DSA keys in `KeyMaterial` and AKP `publicKeyJwk`s; a key type without a multicodec is an error, not codec 0

- **Fixed (security): `KeyMaterial`'s multicodec lookup no longer falls back
  to codec `0`.** A key type with no multicodec here (P-521, for one) used to
  be multibase-encoded under codec `0x00`, a value that names no key type and
  that a verifier might map to anything. `public_multibase` /
  `private_multibase` (and the `did:key` built from them) now return
  `KeyError::UnsupportedKeyType` for such a key.
- **Added, behind a new `ml-dsa` feature:** ML-DSA-44/65/87 in
  `KeyMaterial::generate`, the new `KeyMaterial::generate_ml_dsa`,
  `from_jwk` (RFC 9964 AKP), and the multicodecs (`0x1210`–`0x1212` public,
  `0x131a`–`0x131c` seed), so `DID::generate_key` mints ML-DSA `did:key`s.
- With `ml-dsa`, a verification method's AKP `publicKeyJwk` decodes to its
  ML-DSA public key. A `publicKeyJwk` carrying `priv` is refused.
- Requires affinidi-crypto 0.5.2.

## [0.6.1] - 2026-12-07

Detects DID documents that opt in to hybrid post-quantum DIDComm

- **Added, behind a new `post-quantum` feature: `key_negotiation::{PQ_HYBRID_PROFILE,
  advertises_pq_hybrid, select_pq_key, recipient_pq_key}`.** A document opts in
  with an ML-KEM-768 key in `keyAgreement` *and* the `didcomm/v2;env=pq-hybrid`
  accept profile on a `DIDCommMessaging` service (read from an endpoint
  object, an endpoint array or the legacy service-level `accept`). A key
  without the profile, or the profile without a key, is not an opt-in.
- Classical key negotiation is unchanged and ignores ML-KEM keys.
- Requires affinidi-crypto 0.5.1 and affinidi-encoding 0.2.1.

## [0.6.0] - 2026-12-02

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-crypto's `KeyType` (`PeerKeyType::to_crypto_key_type`) and `KeyMaterial` types appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- A `#[test]` fn loses a stray `pub` (#1202).

## [0.5.0] - 2026-11-17

did:webs parses into `DIDMethod::Webs` (#1166); moves to affinidi-crypto 0.4

**Breaking (R3.6).** Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

- **Added: `DIDMethod::Webs { identifier, domain, path_segments, aid }`.**
  did:webs DIDs parsed as `DIDMethod::Other { method: "webs", .. }` before;
  code that matched that shape must match `DIDMethod::Webs`. `domain` and the
  path segments are as written (a `%3A`-encoded port stays encoded, as for
  `DIDMethod::Web`); `aid` is the last label.
- **Behaviour change: a malformed did:webs no longer parses at all.** The
  parser applies the rules affinidi-did-webs applied after the fact: a host
  and a trailing AID, no empty label, and an AID of four or more characters
  of the CESR base64url alphabet. `"did:webs:example.com".parse::<DID>()`
  (no AID) was `Ok` and is now `Err(InvalidMethodSpecificId)`.
- This variant cannot ship with an older cache SDK: published
  affinidi-did-resolver-cache-sdk <= 0.8.57 dispatches did:webs by the
  `Other` shape. 0.9.0 matches the new variant.
- Moves to affinidi-crypto 0.4 and affinidi-encoding 0.2 (`KeyType`,
  `EncodingError` and others are in this crate's public API).

## [0.4.10] - 2026-11-15

EC JWK public keys must be points on their curve (AgenticSec #535)

- `KeyMaterial::from_jwk` (and so `from_jwk_value` and `KeyMaterial`
  deserialization) checked only the length of an EC JWK's `x`/`y`. It now also
  checks, with `affinidi-crypto`'s curve arithmetic, that `0x04 || x || y` is a
  valid point on the named curve (P-256, P-384, P-521, secp256k1), and refuses
  it with `KeyError::Key` otherwise.
- `VerificationMethod::decode_public_key` applies the same check to an EC
  `publicKeyJwk` (it previously did no length check either), returning
  `DocumentError::VM` for an off-curve or malformed point.
- **Behaviour note (R3.6):** stricter input validation. An EC JWK whose
  coordinates are not a point on its curve used to be accepted and is now an
  error; no public signature changes. Valid keys are unaffected.

## [0.4.9] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-crypto` 0.3
  -> 0.3.2, `url` 2 -> 2.5, `zeroize` 1 -> 1.8.

## [0.4.8] - 2026-11-15

did:peer:0 documents under the peer DID, SEC1 EC keys from JWKs, validated `DID`s, relative ids

Released as a patch, per ADR 0003 (`didwebvh-rs` and `trust-tasks-proof` pin
this crate at `0.4`). Several items change behaviour; see Compatibility.

- **Fixed (#1039):** a `did:peer:0…` DID resolves to a document whose `id`,
  verification method ids and controllers, and every verification
  relationship reference are the `did:peer:0…` DID. Before, the wrapped
  did:key's document came back unchanged, all `did:key:…`. Each method's
  fragment is still its multikey, as for did:key (`did:peer:0z6Mk…#z6Mk…`).
  A DID URL (`did:key:…#frag`, `did:peer:2…#key-1`) resolves to the document
  of its bare DID; before, the URL's fragment or path leaked into the
  document's `id` and, for did:peer:2, into its key ids.
- **Fixed (#1040):** `KeyMaterial::from_jwk` / `from_jwk_value`, and so
  deserializing a `KeyMaterial`, store an EC public key in the SEC1
  uncompressed form a generated key carries (`0x04 || x || y`, 65 bytes for
  P-256 and secp256k1, 97 for P-384), and refuse a JWK whose `x` or `y` is not
  the curve's coordinate length. Before, they stored `x || y` without the
  prefix, so `public_multibase()` failed with "Invalid public key length" and
  `public_bytes()` differed from the generated key's: a serialize/deserialize
  round trip of a generated EC key broke both.
- **Changed (#1044):** `DID::new` validates the `DIDMethod` it is given: the
  method name and identifier are parsed as a DID string's are, and a method
  whose other fields (a did:key's codec and key bytes, a did:web's domain,
  ...) disagree with its identifier is refused with
  `DIDError::InvalidMethodSpecificId`. Deserializing a `DID` runs the same
  validation and refuses fields that disagree with each other (including
  `url`). The serde form is unchanged: still the struct's fields, not the DID
  string.
- **Changed (#1044):** the keys of a `did:peer:2` DID must be public keys of
  their codec's length, as did:key and did:peer:0 keys already had to be
  (`decode_multikey_checked`). A did:peer:2 naming a private-key codec, or an
  EC key not in compressed form, no longer parses.
- **Added (#1044):** borrowing accessors on `DID`: `method_ref`,
  `method_specific_id_ref`, `path_ref`, `query_ref`, `fragment_ref` and
  `as_url`. The owned accessors stay, documented as allocating; did:key
  resolution uses the codec the `DID` already holds instead of decoding the
  identifier again.
- **Added (#1042):** `Document::from_json`, `from_json_with_base` and
  `from_json_slice` parse a DID document whose verification method and
  service ids, controllers or relationship references are relative DID URLs
  (`"#key-1"`), resolving them against the document's `id` (or a given base).
  `document::absolutize_reference` and `document::absolutize_references` do
  the rewriting, and `document::VERIFICATION_RELATIONSHIPS` names the
  relationships. Deserializing into `Document` directly is unchanged.
- **Added (#1043):** `NetworkError` (`network` module): a failed fetch with
  its URL, HTTP status and `Retry-After`, the shape the DID method crates now
  report. `affinidi-did-resolver-traits` 0.1.5 converts it into its
  `NetworkFetchError`.
- Docs (#1044, #1045): `Document::default()` documents its placeholder `id`
  (`did:example:123456789abcdefghi`), which `..Default::default()` carries
  into a document that sets no `id` of its own; the `DID` docs no longer
  claim more than construction checks.
- Requires `affinidi-encoding` 0.1.7.
- **Compatibility (R3.6):** no signature change. Behaviour that changes for a
  caller: a did:peer:0 document's ids are `did:peer:0…`, not `did:key:…` (a
  lookup by the did:key id no longer matches); a JWK-built EC `KeyMaterial`'s
  `public_bytes()` is 1 byte longer, with the `0x04` prefix; a JWK with
  mis-sized EC coordinates, a did:peer:2 with a private or mis-sized key, a
  `DID::new` of an inconsistent `DIDMethod`, and a serialized `DID` whose
  fields disagree are now errors. Checked with `cargo check --workspace
  --all-targets --all-features`; nothing in this workspace relied on any of
  them.

## [0.4.7] - 2026-11-13

affinidi-crypto 0.3

- **Changed:** requires `affinidi-crypto` 0.3. `KeyMaterial::generate_ed25519`,
  `generate_x25519`, `generate_p256`, `generate_p384` and
  `generate_secp256k1` take the key out of the generated key pair with
  `into_parts()`, so the private key moves into the `KeyMaterial` without a
  copy.
- **Compatibility (R3.6):** no signature change in this crate. `KeyType` and
  the `KeyError::Crypto` source now refer to `affinidi-crypto` 0.3; a caller
  that also uses `affinidi-crypto` directly needs 0.3 for the types to match.
  Released as a patch, per ADR 0003, because `didwebvh-rs` and
  `trust-tasks-proof` pin this crate at `0.4`.

## [0.4.6] - 2026-11-12

`Debug` leaves private keys out; created did:peer keys zeroize

- **Changed:** `Debug` for `KeyMaterial` printed `private_bytes` in full, and
  for `KeyMaterialFormat` the `Multibase` and `Base58` private keys, although
  the JWK inside already printed its `d` as `<redacted>`. They now print
  `<redacted>` in their place; every other field prints as before.
- **Changed:** `PeerCreatedKey`, which `DID::generate_peer` returns with each
  generated private key in `d`, prints `d` as `<redacted>` and derives
  `Zeroize` and `ZeroizeOnDrop`, so the key is cleared when the value is
  dropped. `Clone`, `Serialize` and `Deserialize` stay: callers persist the
  generated keys through them.
- **Changed:** `DID::generate_peer` returns
  `DIDError::InvalidMethodSpecificId` if a generated key carries no private
  key, instead of recording an empty `d`. Generated keys always carry one, so
  nothing changes in practice.
- **Compatibility (R3.6):** no signature change. `ZeroizeOnDrop` gives
  `PeerCreatedKey` a `Drop` impl, so code that moves a field out of it by
  destructuring (`let PeerCreatedKey { d, .. } = key;`) or by `let d = key.d;`
  no longer compiles; borrow or clone the field instead. No such use was found
  in this workspace (checked with `cargo check --workspace --all-targets
  --all-features`) or in verifiable-trust-infrastructure, cierge, openvtc,
  affinidi-trust-registry-rs, affinidi-messaging-mediator, vti-message-bridge
  or affinidi-webvh-service. Code that matches on the `Debug` text of these
  types sees `<redacted>`.

## [0.4.5] - 2026-10-26

builds with its default features off

`affinidi-did-common` with `default-features = false` failed to compile:
`KeyMaterial::generate` named every curve's generator, but each is behind its
own feature (`ed25519`, `p256`, `p384`, `k256`). A crate that took did-common
for its identifier helpers alone, and was built on its own (`cargo test -p`),
could not build. `generate` now returns `UnsupportedKeyType` for a curve whose
feature is off. With the default features nothing changes.

## [0.4.4] - 2026-10-21

did:scid references match by DID

- **Added:** the `scid` module: `strip_scid_src`, `scid_src`, `with_scid_src`
  and `same_reference`. A `did:scid` identity is the DID; its `src` query is a
  locator, so `did:scid:vh:1:Qm?src=example.com#key-1` and
  `did:scid:vh:1:Qm#key-1` name the same key. Only a `did:scid` DID URL whose
  sole query parameter is `src` is affected.
- **Behaviour:** `DocumentExt` lookups by id (`contains_*`, `find_*`,
  `get_verification_method`) match a did:scid reference that carries `src`
  against the bare ids its document lists. Every other id still matches
  exactly.

## [0.4.3] - 2026-09-22

a service endpoint's URI is a URI

`Endpoint::get_uri` and `get_uris` return the `uri` member's **value** for the
map and array forms of `serviceEndpoint`, as they already did for the plain
URL form. Before, those forms returned its JSON encoding, quotes included
(`"\"did:example:mediator\""`). A caller that checked the result (a
`starts_with("did:")` to tell a mediator DID from a URL, say) silently found
nothing. A non-string `uri` is now skipped rather than returned as JSON text.

The fix was merged in #785 but never released: that change left the version
at 0.4.2, which was already published, so crates.io kept serving the old
code. Callers that stripped the quotes themselves are unaffected, because
trimming an unquoted string changes nothing.

## [0.4.2] - 2026-08-23

dependency refresh

- Bumps `base64` 0.22 → 0.23.
- No source or API change; the bumps are declaration-only and the crate
  compiles unmodified against them. Bumped workspace-wide in the same
  change so no two versions of these crates are compiled side by side.

## [0.4.1] - 2026-07-31

Moves to **curve25519-dalek 5** (`ed25519-dalek` 2 -> 3, `x25519-dalek` 2 -> 3),
which brings rand_core 0.10 and signature 3 with it. rand 0.10 renamed `OsRng`
to `SysRng` *and* made it fallible (`TryRng<Error = SysError>`), so it no longer
satisfies dalek's `CryptoRng` bound; key generation moves to `rand::rng()`.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk` pins this crate through
`[patch.crates-io]`, and a minor bump would break the redirect and pull a second
copy from crates.io.

All notable changes to `affinidi-did-common` are documented here. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this crate follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-07-19

### Added

- `Document::also_known_as` (`alsoKnownAs`) is now a **typed field** (`Vec<String>`)
  rather than an untyped entry in the flattened `parameters_set` map, plus
  `DocumentBuilder::also_known_as` / `also_known_as_many` to set it.

  The DID specification defines `alsoKnownAs` as a set, so it always *serializes*
  as a JSON array and is omitted entirely when empty. Deserialization is
  deliberately lenient and also accepts a **bare string**, because documents in
  the wild emit that form; a bare string normalizes to a single-element array on
  the next serialization.

  This is groundwork for agent-name (DID shortcut) resolution, where the
  mandatory anti-spoofing check is that a resolved DID Document's `alsoKnownAs`
  contains the agent name that was used to reach it.

  The change itself is additive: `Document` is `#[non_exhaustive]`, so consumers
  already construct it via `Document::new` / `DocumentBuilder` / deserialization
  rather than struct literals, and no consumer code needs to change.

  Note for anyone who previously read the value out of the untyped map:
  `parameters_set["alsoKnownAs"]` is now absent — read `doc.also_known_as`.

### Changed

- **Minor version bump to `0.4.0`.** Although the API change above is additive,
  this is released as a minor rather than a patch, which means every consumer
  must move its requirement from `"0.3"` to `"0.4"`. Per ADR 0003 §3 a minor bump
  of this crate breaks any `[patch.crates-io]` redirect held by an external
  crates.io consumer still pinning `"0.3"`, so those consumers must be released
  first. The one such consumer, `didwebvh-rs`, is updated in lockstep
  (`0.5.8`, requiring `affinidi-did-common "0.4"`); it needed only the dependency
  bump, no code changes.

## [0.3.9] - 2026-06-23

### Fixed

- `did:peer` resolution dropped **non-DIDComm service types**:
  `PeerService::to_did_service` hardcoded the resolved service type to
  `DIDCommMessaging` regardless of the encoded `t` value, so a `did:peer` that
  published e.g. a TSP transport endpoint resolved to a `DIDCommMessaging` service
  and the original type was lost. The service type is now expanded properly: `dm`
  → `DIDCommMessaging`, `tsp` → `TSPTransport`, and any other type is preserved
  verbatim. Existing `dm` services are unchanged.

## [0.3.8] - 2026-06-22

### Fixed

- `DocumentExt::find_authentication(None)` returned the document's **`keyAgreement`**
  ids instead of its **`authentication`** ids (a copy-paste of `find_key_agreement`).
  Callers asking for the default authentication keys got key-agreement (X25519)
  keys. Fixed to return `authentication`, and the regression test now asserts the
  returned ids rather than only their count (the old count-only assertion passed
  coincidentally because the test document had equal numbers of each). This also
  fixes `affinidi-messaging-sdk`'s DIDComm signed-message verification for the
  bare-DID `kid` case, which depends on this method.

## [0.3.7] - 2026-06-14

### Changed

- `DIDError`, `KeyError`, `KeyNegotiationError`, and `PeerError` are now
  `#[non_exhaustive]` (ADR-0003) so future variants are additive. Patch bump to
  keep the `0.3` pin — including the `didwebvh-rs` `[patch.crates-io]` redirect —
  valid; consumers that `match` these must add a `_` arm. No behaviour change.

## [0.3.6] - 2026-06-13

### Changed

- Sealed the public API for future-proofing (semver wave W9, released W11):
  `DocumentError`, `Endpoint`, `VerificationRelationship`, and `OneOrMany` are
  now `#[non_exhaustive]` (match with a wildcard arm); `Document`, `Service`, and
  `VerificationMethod` are `#[non_exhaustive]` (construct via the existing
  builders / `Document::new`; fields stay public for reads). Patch bump preserves
  the `didwebvh-rs` `[patch.crates-io]` coupling — see ADR 0003 and
  `docs/migration/2026-06-semver-wave.md`.

## [0.3.5] - 2026-06-06

### Added

- `key_negotiation` module (behind the new opt-in `key-agreement` feature)
  — the single home for sender/recipient key-agreement curve negotiation,
  shared by the messaging SDK and the DID-authentication layer (#357). It
  exposes `negotiate_authcrypt` (bidirectional best-curve match over the
  cross-product of sender×recipient keys, by a documented preference order
  `X25519 > P-256 > secp256k1`), `select_anoncrypt_key` (first recipient KA
  key that resolves to a supported curve, skipping undecodable codecs),
  `resolve_public_key_agreement`, the `DEFAULT_CURVE_PREFERENCE` constant,
  and a neutral `KeyNegotiationError` (whose `NoCommonCurve` names the curve
  set each side offered). The curve-preference policy is overridable at
  runtime: both `negotiate_authcrypt` and `select_anoncrypt_key` take a
  `preference: &[Curve]` argument (pass `DEFAULT_CURVE_PREFERENCE` for the
  standard policy, or a custom order to force e.g. P-256 first). The default
  policy and key resolution now span all five key-agreement curves —
  `X25519 > P-256 > P-384 > P-521 > secp256k1` (#357) — including JWK
  decoding of `crv: "P-521"`. Anoncrypt
  uses the **same** preference-ordered selection as authcrypt — it picks the
  recipient's most-preferred usable curve rather than the document-first
  key — so signed and anonymous encryption never diverge. The feature gates
  an `affinidi-crypto/jose` dependency, so the default build of this crate is
  unchanged. This replaces the byte-for-byte-duplicated negotiation helpers
  that previously lived in both call-site crates.

## [0.3.4] - 2026-05-31

### Added

- `VerificationMethod::decode_public_key() -> (multicodec, bytes)` —
  a single decoder for verification material that handles both
  `publicKeyMultibase` (Multikey) and `publicKeyJwk` (via
  `affinidi-crypto`), returning the multicodec + raw key bytes (32 octets
  for Ed25519/X25519, uncompressed SEC1 for the EC curves). This is the
  shared source of truth used by the messaging SDK and the
  DID-authentication layer, replacing their previously-duplicated
  JWK/multibase parsing (which had drifted — see the ECDH-1PU interop
  work in `affinidi-messaging-didcomm` 0.14).
