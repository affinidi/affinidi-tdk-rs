/*!
 * W3C `bbs-2023` transformation primitives (RDF-canonical, interoperable).
 *
 * This is the standards-track replacement for the affinidi-internal statement
 * encoding in [`crate::bbs_2023`]. It implements the
 * [W3C vc-di-bbs](https://www.w3.org/TR/vc-di-bbs/) `bbs-2023` cryptosuite over
 * the conformant RDFC-1.0 canonicalizer in `affinidi-rdf-encoding`.
 *
 * Every step is pinned byte-for-byte against the official `w3c/vc-di-bbs`
 * `TestVectors/` (see the KATs at the bottom). All three roles are implemented
 * and interoperate with the reference implementation end-to-end:
 *
 * - [`create_base_proof_value`] (issuer) — `proofHash`, the HMAC blank-node
 *   label map ([`hmac_canonicalize`]), mandatory/non-mandatory grouping
 *   ([`canonicalize_and_group`]), BBS sign, and the CBOR base `proofValue`
 *   (`0xd95d02`). Matches the W3C base proof exactly.
 * - [`create_derived_proof`] (holder) — selective disclosure: combined
 *   grouping, BBS `proof_gen`, the reveal label map, and the CBOR derived
 *   `proofValue` (`0xd95d03`).
 * - [`verify_derived_proof_with`] (verifier) — relabel + recompute hashes + BBS
 *   `proof_verify`; accepts the reference derived proof byte-for-byte.
 *
 * Grouping uses the vc-di-ecdsa `selectJsonLd` / `parsePointer` / skolemize
 * algorithms; skolem labels are self-consistent (grouping matches by statement
 * content), so they never leak into the output.
 */

use std::collections::{BTreeMap, BTreeSet};

use affinidi_bbs as bbs;
use affinidi_rdf_encoding::jsonld::context::Context as JsonLdContext;
use affinidi_rdf_encoding::{jsonld, nquads, rdfc1};
// `new_from_slice` moved from `Mac` to `KeyInit` in the digest 0.11 generation.
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::DataIntegrityError;

type HmacSha256 = Hmac<Sha256>;

/// Skolemization URN prefix (vc-di-ecdsa).
const URN_BNID: &str = "urn:bnid:";

/// CBOR prefix bytes for a `bbs-2023` **base** proof value.
const CBOR_PREFIX_BASE: [u8; 3] = [0xd9, 0x5d, 0x02];

/// Produce a `bbs-2023` **base proof** value (issuer side), per W3C vc-di-bbs.
///
/// Computes `proofHash`, groups statements by `mandatory_pointers`, signs the
/// non-mandatory statements with BBS (header = `proofHash || mandatoryHash`),
/// and serializes the multibase CBOR `proofValue`.
pub fn create_base_proof_value(
    document: &Value,
    proof_config: &Value,
    mandatory_pointers: &[&str],
    sk: &bbs::SecretKey,
    pk: &bbs::PublicKey,
    hmac_key: &[u8],
) -> Result<String, DataIntegrityError> {
    let proof_hash = proof_hash(proof_config)?;
    let grouped = canonicalize_and_group(document, mandatory_pointers, hmac_key)?;

    let mut bbs_header = proof_hash.to_vec();
    bbs_header.extend_from_slice(&grouped.mandatory_hash);

    let non_mandatory = grouped.non_mandatory();
    let messages: Vec<&[u8]> = non_mandatory.iter().map(|s| s.as_bytes()).collect();
    let signature =
        bbs::sign(sk, pk, &bbs_header, &messages).map_err(DataIntegrityError::signing)?;

    serialize_base_proof_value(
        &signature.to_bytes(),
        &bbs_header,
        &pk.to_bytes(),
        hmac_key,
        mandatory_pointers,
    )
}

/// Sign a VC document with a `bbs-2023` **base proof** (issuer side, document
/// API). Builds the proof configuration, signs, and returns the document with a
/// `proof` (cryptosuite `bbs-2023`). `created` is an ISO-8601 timestamp.
///
/// `hmac_key` is a per-credential secret (32 random bytes) that the holder needs
/// to derive presentations; it is carried inside the base `proofValue`.
#[allow(clippy::too_many_arguments)]
pub fn sign_base_document(
    document: &Value,
    mandatory_pointers: &[&str],
    verification_method: &str,
    created: &str,
    sk: &bbs::SecretKey,
    pk: &bbs::PublicKey,
    hmac_key: &[u8],
) -> Result<Value, DataIntegrityError> {
    let conformance = |m: &str| DataIntegrityError::Conformance(m.to_string());
    let context = document
        .get("@context")
        .cloned()
        .ok_or_else(|| conformance("document must have an @context"))?;

    // The proof config (for hashing) carries the document's @context; the proof
    // object attached to the document does NOT (it is re-added at verify time).
    let proof_config = serde_json::json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "bbs-2023",
        "created": created,
        "verificationMethod": verification_method,
        "proofPurpose": "assertionMethod",
        "@context": context,
    });
    let proof_value = create_base_proof_value(
        document,
        &proof_config,
        mandatory_pointers,
        sk,
        pk,
        hmac_key,
    )?;

    let mut proof = proof_config;
    let obj = proof.as_object_mut().expect("proof config is an object");
    obj.remove("@context");
    obj.insert("proofValue".to_string(), Value::String(proof_value));

    let mut base = document.clone();
    base.as_object_mut()
        .ok_or_else(|| conformance("document must be an object"))?
        .insert("proof".to_string(), proof);
    Ok(base)
}

/// `serializeBaseProofValue`: `multibase-base64url-no-pad("u" + 0xd95d02 +
/// CBOR([bbsSignature, bbsHeader, publicKey, hmacKey, mandatoryPointers]))`.
pub fn serialize_base_proof_value(
    bbs_signature: &[u8],
    bbs_header: &[u8],
    public_key: &[u8],
    hmac_key: &[u8],
    mandatory_pointers: &[&str],
) -> Result<String, DataIntegrityError> {
    let components = ciborium::Value::Array(vec![
        ciborium::Value::Bytes(bbs_signature.to_vec()),
        ciborium::Value::Bytes(bbs_header.to_vec()),
        ciborium::Value::Bytes(public_key.to_vec()),
        ciborium::Value::Bytes(hmac_key.to_vec()),
        ciborium::Value::Array(
            mandatory_pointers
                .iter()
                .map(|p| ciborium::Value::Text((*p).to_string()))
                .collect(),
        ),
    ]);

    let mut buf = CBOR_PREFIX_BASE.to_vec();
    ciborium::into_writer(&components, &mut buf)
        .map_err(|e| DataIntegrityError::MalformedProof(format!("CBOR encode: {e}")))?;
    Ok(multibase::encode(multibase::Base::Base64Url, &buf))
}

/// CBOR prefix bytes for a `bbs-2023` **pseudonym base** proof value
/// (`featureOption: pseudonym`).
const CBOR_PREFIX_BASE_PSEUDONYM: [u8; 3] = [0xd9, 0x5d, 0x08];

/// Convert 32 entropy/secret bytes to a BBS scalar.
fn scalar_from_32(bytes: &[u8], what: &str) -> Result<bbs::Scalar, DataIntegrityError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| DataIntegrityError::Conformance(format!("{what} must be 32 bytes")))?;
    bbs::hash::scalar_from_bytes(&arr)
        .ok_or_else(|| DataIntegrityError::Conformance(format!("{what} is not a valid scalar")))
}

/// Produce a `bbs-2023` **pseudonym base proof** value (issuer side), per
/// vc-di-bbs `featureOption: pseudonym`.
///
/// Identical to [`create_base_proof_value`] except the non-mandatory statements
/// are **blind-signed** over the holder's `commitment_with_proof` (from
/// `affinidi_bbs::nym_commit`, committing the holder's `prover_nym`) with the
/// issuer's `signer_nym_entropy` mixed in, and the serialized `proofValue`
/// carries `signer_nym_entropy` under the `0xd95d08` prefix.
#[allow(clippy::too_many_arguments)]
pub fn create_pseudonym_base_proof_value(
    document: &Value,
    proof_config: &Value,
    mandatory_pointers: &[&str],
    sk: &bbs::SecretKey,
    pk: &bbs::PublicKey,
    hmac_key: &[u8],
    commitment_with_proof: &[u8],
    signer_nym_entropy: &[u8],
) -> Result<String, DataIntegrityError> {
    let proof_hash = proof_hash(proof_config)?;
    let grouped = canonicalize_and_group(document, mandatory_pointers, hmac_key)?;

    let mut bbs_header = proof_hash.to_vec();
    bbs_header.extend_from_slice(&grouped.mandatory_hash);

    let non_mandatory = grouped.non_mandatory();
    let messages: Vec<&[u8]> = non_mandatory.iter().map(|s| s.as_bytes()).collect();

    let entropy = scalar_from_32(signer_nym_entropy, "signer_nym_entropy")?;
    let signature = bbs::blind_sign_with_nym(
        sk,
        pk,
        commitment_with_proof,
        entropy,
        &bbs_header,
        &messages,
        bbs::Ciphersuite::default(),
    )
    .map_err(DataIntegrityError::signing)?;

    serialize_pseudonym_base_proof_value(
        &signature.to_bytes(),
        &bbs_header,
        &pk.to_bytes(),
        hmac_key,
        mandatory_pointers,
        signer_nym_entropy,
    )
}

/// `serializeBaseProofValue` (pseudonym): `multibase("u" + 0xd95d08 +
/// CBOR([bbsSignature, bbsHeader, publicKey, hmacKey, mandatoryPointers,
/// signerNymEntropy]))`. `featureOption` is implied by the prefix.
pub fn serialize_pseudonym_base_proof_value(
    bbs_signature: &[u8],
    bbs_header: &[u8],
    public_key: &[u8],
    hmac_key: &[u8],
    mandatory_pointers: &[&str],
    signer_nym_entropy: &[u8],
) -> Result<String, DataIntegrityError> {
    let components = ciborium::Value::Array(vec![
        ciborium::Value::Bytes(bbs_signature.to_vec()),
        ciborium::Value::Bytes(bbs_header.to_vec()),
        ciborium::Value::Bytes(public_key.to_vec()),
        ciborium::Value::Bytes(hmac_key.to_vec()),
        ciborium::Value::Array(
            mandatory_pointers
                .iter()
                .map(|p| ciborium::Value::Text((*p).to_string()))
                .collect(),
        ),
        // signer_nym_entropy is a scalar → CBOR tag 2 (positive bignum).
        ciborium::Value::Tag(
            2,
            Box::new(ciborium::Value::Bytes(signer_nym_entropy.to_vec())),
        ),
    ]);

    let mut buf = CBOR_PREFIX_BASE_PSEUDONYM.to_vec();
    ciborium::into_writer(&components, &mut buf)
        .map_err(|e| DataIntegrityError::MalformedProof(format!("CBOR encode: {e}")))?;
    Ok(multibase::encode(multibase::Base::Base64Url, &buf))
}

/// CBOR prefix bytes for a `bbs-2023` **derived** proof value.
const CBOR_PREFIX_DERIVED: [u8; 3] = [0xd9, 0x5d, 0x03];

/// A parsed derived (`0xd95d03`) proof value.
struct DerivedProofValue {
    bbs_proof: Vec<u8>,
    /// `c14nN → bM` label map (decompressed from the integer→integer CBOR map).
    label_map: BTreeMap<String, String>,
    mandatory_indexes: Vec<usize>,
    selective_indexes: Vec<usize>,
    presentation_header: Vec<u8>,
}

/// `parseDisclosureProofValue`: decode the multibase CBOR derived proof value.
fn parse_derived_proof_value(proof_value: &str) -> Result<DerivedProofValue, DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    if !proof_value.starts_with('u') {
        return Err(malformed("proofValue must be multibase base64url ('u')"));
    }
    let bytes = crate::proof_value::decode(proof_value)
        .map_err(|e| malformed(&format!("multibase: {e}")))?;
    if bytes.len() < 3 || bytes[..3] != CBOR_PREFIX_DERIVED {
        return Err(malformed("proofValue is not a bbs-2023 derived proof"));
    }
    let value: ciborium::Value =
        ciborium::from_reader(&bytes[3..]).map_err(|e| malformed(&format!("CBOR: {e}")))?;
    let arr = value
        .as_array()
        .ok_or_else(|| malformed("derived proofValue must be a CBOR array"))?;
    if arr.len() != 5 {
        return Err(malformed("derived proofValue must have 5 elements"));
    }

    let bbs_proof = arr[0]
        .as_bytes()
        .ok_or_else(|| malformed("bbsProof must be bytes"))?
        .clone();

    // compressedLabelMap: CBOR map of integer → integer → c14nN → bM.
    let mut label_map = BTreeMap::new();
    for (k, v) in arr[1]
        .as_map()
        .ok_or_else(|| malformed("labelMap must be a CBOR map"))?
    {
        let n = cbor_int(k).ok_or_else(|| malformed("labelMap key"))?;
        let m = cbor_int(v).ok_or_else(|| malformed("labelMap value"))?;
        label_map.insert(format!("c14n{n}"), format!("b{m}"));
    }

    let mandatory_indexes =
        cbor_index_array(&arr[2]).ok_or_else(|| malformed("mandatoryIndexes"))?;
    let selective_indexes =
        cbor_index_array(&arr[3]).ok_or_else(|| malformed("selectiveIndexes"))?;
    let presentation_header = arr[4]
        .as_bytes()
        .ok_or_else(|| malformed("presentationHeader must be bytes"))?
        .clone();

    Ok(DerivedProofValue {
        bbs_proof,
        label_map,
        mandatory_indexes,
        selective_indexes,
        presentation_header,
    })
}

fn cbor_int(v: &ciborium::Value) -> Option<usize> {
    let i: i128 = v.as_integer()?.into();
    usize::try_from(i).ok()
}

fn cbor_index_array(v: &ciborium::Value) -> Option<Vec<usize>> {
    v.as_array()?.iter().map(cbor_int).collect()
}

/// Options for [`verify_derived_proof_with`] and
/// [`verify_pseudonym_derived_proof_with`].
///
/// `verify` carries the checks shared with
/// [`DataIntegrityProof::verify`](crate::DataIntegrityProof): verification
/// time and clock skews for `created` / `expires`, `expected_domain`,
/// `expected_challenge`, `allowed_suites`, and `expected_context` (compared
/// with the reveal document's `@context`, which is the context the derived
/// proof configuration is hashed under).
///
/// `expected_presentation_header` is the value the verifier gave the holder
/// (typically a nonce). When set, the presentation header inside the derived
/// proof must equal it; a proof derived for another header is refused before
/// any BBS work. When `None`, any header is accepted, as before, and it is
/// still bound into the BBS proof.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct DerivedProofVerifyOptions {
    /// Shared proof checks.
    pub verify: crate::VerifyOptions,
    /// The presentation header the derived proof must carry, if any.
    pub expected_presentation_header: Option<Vec<u8>>,
}

impl DerivedProofVerifyOptions {
    /// Default options: current time, default skews, no expected values.
    #[must_use = "constructed options must be passed to verify to take effect"]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the shared proof checks.
    #[must_use = "chained builder call returns self; assign or chain further"]
    pub fn with_verify_options(mut self, verify: crate::VerifyOptions) -> Self {
        self.verify = verify;
        self
    }

    /// Requires the derived proof's presentation header to equal `header`.
    #[must_use = "chained builder call returns self; assign or chain further"]
    pub fn with_expected_presentation_header(mut self, header: impl Into<Vec<u8>>) -> Self {
        self.expected_presentation_header = Some(header.into());
        self
    }
}

/// Verify a `bbs-2023` **derived proof** (verifier side), per W3C vc-di-bbs,
/// with default [`DerivedProofVerifyOptions`].
///
/// Accepts whatever presentation header the holder used. A verifier that
/// gave the holder a nonce should call [`verify_derived_proof_with`] and set
/// [`DerivedProofVerifyOptions::with_expected_presentation_header`].
#[deprecated(
    since = "0.8.5",
    note = "cannot check the presentation header; use verify_derived_proof_with"
)]
pub fn verify_derived_proof(
    reveal_document: &Value,
    pk: &bbs::PublicKey,
) -> Result<bool, DataIntegrityError> {
    verify_derived_proof_with(reveal_document, pk, &DerivedProofVerifyOptions::default())
}

/// Verify a `bbs-2023` **derived proof** (verifier side), per W3C vc-di-bbs.
///
/// Reconstructs the verify data from the disclosed `reveal_document` and its
/// derived `proofValue`, then BBS-`proof_verify`s. `pk` is the issuer's BBS
/// public key (resolved from the proof's verification method by the caller).
///
/// Before any BBS work the proof configuration is checked: `type` must be
/// `DataIntegrityProof` and `cryptosuite` `bbs-2023`; `verificationMethod`
/// and `proofPurpose` must be strings; `created`, `expires`, `id`,
/// `previousProof`, `domain` and `challenge` are checked as
/// `DataIntegrityProof::verify` checks them under `options.verify`; and the
/// presentation header must equal `options.expected_presentation_header`
/// when that is set.
pub fn verify_derived_proof_with(
    reveal_document: &Value,
    pk: &bbs::PublicKey,
    options: &DerivedProofVerifyOptions,
) -> Result<bool, DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    let proof = reveal_document
        .get("proof")
        .ok_or_else(|| malformed("reveal document has no proof"))?;
    let proof_value = proof
        .get("proofValue")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("proof has no proofValue"))?;
    let parsed = parse_derived_proof_value(proof_value)?;

    // proofHash = SHA-256(RDFC(proofConfig)); proofConfig = proof - proofValue,
    // carrying the document's @context.
    let mut proof_config = proof.clone();
    let cfg = proof_config
        .as_object_mut()
        .ok_or_else(|| malformed("proof must be an object"))?;
    cfg.remove("proofValue");
    check_derived_proof_config(
        cfg,
        reveal_document.get("@context"),
        &parsed.presentation_header,
        options,
    )?;
    if let Some(ctx) = reveal_document.get("@context") {
        cfg.insert("@context".to_string(), ctx.clone());
    }
    let proof_hash = proof_hash(&proof_config)?;

    // Canonicalize the reveal document (minus proof), relabel via the label map.
    // Safe mode: reject a reveal document carrying any term not defined by its
    // @context — such a term would be dropped from the RDF and thus escape the
    // BBS check while still appearing in the JSON (issue #381).
    let mut doc = reveal_document.clone();
    doc.as_object_mut()
        .ok_or_else(|| malformed("document must be an object"))?
        .remove("proof");
    let dataset = jsonld::expand_and_to_rdf_safe(&doc).map_err(canon_err)?;
    let (canonical_c14n, _) = rdfc1::canonicalize_with_label_map(&dataset).map_err(canon_err)?;
    let labeled = lines_with_newline(&relabel_and_sort(&canonical_c14n, &parsed.label_map));

    // Split mandatory vs disclosed non-mandatory by index.
    let mandatory_set: BTreeSet<usize> = parsed.mandatory_indexes.iter().copied().collect();
    let mut mandatory = Vec::new();
    let mut non_mandatory = Vec::new();
    for (i, nq) in labeled.iter().enumerate() {
        if mandatory_set.contains(&i) {
            mandatory.push(nq.clone());
        } else {
            non_mandatory.push(nq.clone());
        }
    }

    let mut hasher = Sha256::new();
    for m in &mandatory {
        hasher.update(m.as_bytes());
    }
    let mandatory_hash: [u8; 32] = hasher.finalize().into();

    let mut bbs_header = proof_hash.to_vec();
    bbs_header.extend_from_slice(&mandatory_hash);

    let disclosed: Vec<&[u8]> = non_mandatory.iter().map(|s| s.as_bytes()).collect();
    let bbs_proof = bbs::Proof::from_bytes(&parsed.bbs_proof);
    bbs::proof_verify(
        pk,
        &bbs_proof,
        &bbs_header,
        &parsed.presentation_header,
        &disclosed,
        &parsed.selective_indexes,
    )
    .map_err(|e| {
        tracing::debug!("bbs-2023 derived proof verification failed: {e}");
        DataIntegrityError::InvalidSignature {
            suite: crate::crypto_suites::CryptoSuite::Bbs2023,
            reason: crate::error::SignatureFailure::Invalid,
        }
    })
}

/// The result of grouping canonical statements by mandatory pointers.
#[derive(Debug)]
pub struct GroupedStatements {
    /// All HMAC-canonical statements (sorted), one per line including `\n`.
    pub canonical: Vec<String>,
    /// Indices (into `canonical`) of the mandatory statements, ascending.
    pub mandatory_indexes: Vec<usize>,
    /// Indices of the non-mandatory statements, ascending.
    pub non_mandatory_indexes: Vec<usize>,
    /// `mandatoryHash = SHA-256(concat(mandatory statements in index order))`.
    pub mandatory_hash: [u8; 32],
}

impl GroupedStatements {
    /// The mandatory statements (in `mandatory_indexes` order).
    pub fn mandatory(&self) -> Vec<&str> {
        self.mandatory_indexes
            .iter()
            .map(|&i| self.canonical[i].as_str())
            .collect()
    }

    /// The non-mandatory statements — the BBS messages — in index order.
    pub fn non_mandatory(&self) -> Vec<&str> {
        self.non_mandatory_indexes
            .iter()
            .map(|&i| self.canonical[i].as_str())
            .collect()
    }
}

/// A document canonicalized with the HMAC label map, plus everything needed to
/// group its statements by JSON-pointer selection.
struct CanonicalizedHmac {
    /// The document with `urn:bnid:` skolem ids on its node objects.
    skolemized: Value,
    /// Sorted, `bK`-labeled canonical statements (each with trailing `\n`).
    canonical: Vec<String>,
    /// Skolem blank-node id → `bK` label.
    input_to_b: BTreeMap<String, String>,
}

/// `labelReplacementCanonicalizeJsonLd` with the HMAC label map factory.
fn canonicalize_hmac(
    document: &Value,
    hmac_key: &[u8],
) -> Result<CanonicalizedHmac, DataIntegrityError> {
    let skolemized = skolemize_compact(document);
    let deskolemized = to_deskolemized_nquads(&skolemized)?;
    let joined: String = deskolemized.iter().cloned().collect();
    let dataset = nquads::parse(&joined).map_err(canon_err)?;
    let (canonical_c14n, input_to_c14n) =
        rdfc1::canonicalize_with_label_map(&dataset).map_err(canon_err)?;

    let c14n_to_b = hmac_label_map(&canonical_c14n, hmac_key)?;
    let input_to_b: BTreeMap<String, String> = input_to_c14n
        .iter()
        .filter_map(|(input, c14n)| c14n_to_b.get(c14n).map(|b| (input.clone(), b.clone())))
        .collect();
    let canonical = lines_with_newline(&relabel_and_sort(&canonical_c14n, &c14n_to_b));

    Ok(CanonicalizedHmac {
        skolemized,
        canonical,
        input_to_b,
    })
}

/// Indices (into `c.canonical`) of the statements selected by `pointers`.
fn select_indices(
    c: &CanonicalizedHmac,
    pointers: &[&str],
) -> Result<Vec<usize>, DataIntegrityError> {
    if pointers.is_empty() {
        return Ok(Vec::new());
    }
    let selection =
        select_json_ld(&c.skolemized, pointers).ok_or_else(|| canon_err("empty selection"))?;
    let sel_nquads = to_deskolemized_nquads(&selection)?;
    let mut idx = BTreeSet::new();
    for line in &sel_nquads {
        let relabeled = relabel_blank_line(line, &c.input_to_b);
        let pos = c
            .canonical
            .iter()
            .position(|x| *x == relabeled)
            .ok_or_else(|| canon_err(format!("selected statement not found: {relabeled:?}")))?;
        idx.insert(pos);
    }
    Ok(idx.into_iter().collect())
}

/// `canonicalizeAndGroup` for the base proof: split `document`'s HMAC-canonical
/// statements into mandatory (selected by `mandatory_pointers`) and
/// non-mandatory, and compute `mandatoryHash`.
pub fn canonicalize_and_group(
    document: &Value,
    mandatory_pointers: &[&str],
    hmac_key: &[u8],
) -> Result<GroupedStatements, DataIntegrityError> {
    let c = canonicalize_hmac(document, hmac_key)?;
    let mandatory_indexes = select_indices(&c, mandatory_pointers)?;

    let mandatory_set: BTreeSet<usize> = mandatory_indexes.iter().copied().collect();
    let non_mandatory_indexes: Vec<usize> = (0..c.canonical.len())
        .filter(|i| !mandatory_set.contains(i))
        .collect();

    let mut hasher = Sha256::new();
    for &i in &mandatory_indexes {
        hasher.update(c.canonical[i].as_bytes());
    }
    let mandatory_hash: [u8; 32] = hasher.finalize().into();

    Ok(GroupedStatements {
        canonical: c.canonical,
        mandatory_indexes,
        non_mandatory_indexes,
        mandatory_hash,
    })
}

fn canon_err(e: impl std::fmt::Display) -> DataIntegrityError {
    DataIntegrityError::Canonicalization(e.to_string())
}

/// A parsed base (`0xd95d02`) proof value.
struct BaseProofValue {
    bbs_signature: Vec<u8>,
    bbs_header: Vec<u8>,
    hmac_key: Vec<u8>,
    mandatory_pointers: Vec<String>,
}

/// `parseBaseProofValue`: decode the multibase CBOR base proof value.
fn parse_base_proof_value(proof_value: &str) -> Result<BaseProofValue, DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    if !proof_value.starts_with('u') {
        return Err(malformed("proofValue must be multibase base64url ('u')"));
    }
    let bytes = crate::proof_value::decode(proof_value)
        .map_err(|e| malformed(&format!("multibase: {e}")))?;
    if bytes.len() < 3 || bytes[..3] != CBOR_PREFIX_BASE {
        return Err(malformed("proofValue is not a bbs-2023 base proof"));
    }
    let value: ciborium::Value =
        ciborium::from_reader(&bytes[3..]).map_err(|e| malformed(&format!("CBOR: {e}")))?;
    let arr = value
        .as_array()
        .ok_or_else(|| malformed("base proofValue must be a CBOR array"))?;
    if arr.len() != 5 {
        return Err(malformed("base proofValue must have 5 elements"));
    }
    let bytes_at = |i: usize, what: &str| {
        arr[i]
            .as_bytes()
            .cloned()
            .ok_or_else(|| malformed(&format!("{what} must be bytes")))
    };
    let mandatory_pointers = arr[4]
        .as_array()
        .ok_or_else(|| malformed("mandatoryPointers must be an array"))?
        .iter()
        .map(|p| {
            p.as_text()
                .map(str::to_string)
                .ok_or_else(|| malformed("mandatory pointer must be text"))
        })
        .collect::<Result<_, _>>()?;
    Ok(BaseProofValue {
        bbs_signature: bytes_at(0, "bbsSignature")?,
        bbs_header: bytes_at(1, "bbsHeader")?,
        hmac_key: bytes_at(3, "hmacKey")?,
        mandatory_pointers,
    })
}

/// Create a `bbs-2023` **derived proof** (holder side), selectively disclosing
/// the claims under `selective_pointers` (plus the issuer's mandatory ones).
///
/// `base_document` is the issuer's base-proof VC; `pk` is the issuer's BBS
/// public key; `presentation_header` is the verifier's nonce. Returns the
/// disclosed reveal document with a derived `proof`.
pub fn create_derived_proof(
    base_document: &Value,
    selective_pointers: &[&str],
    presentation_header: &[u8],
    pk: &bbs::PublicKey,
) -> Result<Value, DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    let proof = base_document
        .get("proof")
        .ok_or_else(|| malformed("base document has no proof"))?;
    let base = parse_base_proof_value(
        proof
            .get("proofValue")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("proof has no proofValue"))?,
    )?;

    let mut document = base_document.clone();
    document
        .as_object_mut()
        .ok_or_else(|| malformed("document must be an object"))?
        .remove("proof");

    let mandatory_ptrs: Vec<&str> = base.mandatory_pointers.iter().map(String::as_str).collect();
    let combined_ptrs: Vec<&str> = mandatory_ptrs
        .iter()
        .copied()
        .chain(selective_pointers.iter().copied())
        .collect();

    // Group the full document and compute the index sets.
    let c = canonicalize_hmac(&document, &base.hmac_key)?;
    let mandatory_indexes = select_indices(&c, &mandatory_ptrs)?;
    let selective_indexes = select_indices(&c, selective_pointers)?;
    let combined_indexes = select_indices(&c, &combined_ptrs)?;

    let mandatory_set: BTreeSet<usize> = mandatory_indexes.iter().copied().collect();
    let selective_set: BTreeSet<usize> = selective_indexes.iter().copied().collect();
    let non_mandatory_indexes: Vec<usize> = (0..c.canonical.len())
        .filter(|i| !mandatory_set.contains(i))
        .collect();

    // Mandatory indices relative to the revealed (combined) statement set.
    let adj_mandatory: Vec<usize> = mandatory_indexes
        .iter()
        .map(|m| {
            combined_indexes
                .iter()
                .position(|x| x == m)
                .expect("mandatory ⊆ combined")
        })
        .collect();
    // Selectively-disclosed indices relative to the non-mandatory message list
    // (these are the BBS proof's disclosed indexes).
    let adj_selective: Vec<usize> = non_mandatory_indexes
        .iter()
        .enumerate()
        .filter(|(_, nm)| selective_set.contains(nm))
        .map(|(pos, _)| pos)
        .collect();

    // BBS proof over the non-mandatory messages, disclosing the selective ones.
    let non_mandatory: Vec<&str> = non_mandatory_indexes
        .iter()
        .map(|&i| c.canonical[i].as_str())
        .collect();
    let messages: Vec<&[u8]> = non_mandatory.iter().map(|s| s.as_bytes()).collect();
    let signature = bbs::Signature::from_bytes(&base.bbs_signature)
        .map_err(|e| malformed(&format!("decode bbsSignature: {e}")))?;
    let bbs_proof = bbs::proof_gen(
        pk,
        &signature,
        &base.bbs_header,
        presentation_header,
        &messages,
        &adj_selective,
    )
    .map_err(DataIntegrityError::signing)?;

    // Derived label map: reveal-document c14n labels → original bK labels.
    let label_map = build_derived_label_map(&c, &combined_ptrs)?;

    let proof_value = serialize_derived_proof_value(
        bbs_proof.to_bytes(),
        &label_map,
        &adj_mandatory,
        &adj_selective,
        presentation_header,
    )?;

    // Reveal document = the disclosed sub-document + the derived proof.
    let mut reveal = select_json_ld(&document, &combined_ptrs)
        .ok_or_else(|| malformed("empty reveal selection"))?;
    let mut proof_obj = proof.clone();
    proof_obj
        .as_object_mut()
        .ok_or_else(|| malformed("proof must be an object"))?
        .insert("proofValue".to_string(), Value::String(proof_value));
    reveal
        .as_object_mut()
        .ok_or_else(|| malformed("reveal must be an object"))?
        .insert("proof".to_string(), proof_obj);
    Ok(reveal)
}

/// Build the derived proof's label map (`reveal c14nN → original bM`) by
/// canonicalizing the skolemized reveal selection and composing through the
/// full document's `input → bM` map.
fn build_derived_label_map(
    c: &CanonicalizedHmac,
    combined_ptrs: &[&str],
) -> Result<BTreeMap<String, String>, DataIntegrityError> {
    let selection =
        select_json_ld(&c.skolemized, combined_ptrs).ok_or_else(|| canon_err("empty selection"))?;
    let sel_nquads = to_deskolemized_nquads(&selection)?;
    let joined: String = sel_nquads.concat();
    let dataset = nquads::parse(&joined).map_err(canon_err)?;
    let (_canonical, reveal_input_to_c14n) =
        rdfc1::canonicalize_with_label_map(&dataset).map_err(canon_err)?;

    let mut label_map = BTreeMap::new();
    for (reveal_input, reveal_c14n) in &reveal_input_to_c14n {
        if let Some(b) = c.input_to_b.get(reveal_input) {
            label_map.insert(reveal_c14n.clone(), b.clone());
        }
    }
    Ok(label_map)
}

/// `serializeDisclosureProofValue`: `multibase("u" + 0xd95d03 + CBOR([bbsProof,
/// compressedLabelMap, mandatoryIndexes, selectiveIndexes, presentationHeader]))`.
fn serialize_derived_proof_value(
    bbs_proof: &[u8],
    label_map: &BTreeMap<String, String>,
    mandatory_indexes: &[usize],
    selective_indexes: &[usize],
    presentation_header: &[u8],
) -> Result<String, DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    // Compress `c14nN → bM` to a CBOR integer→integer map.
    let mut compressed = Vec::with_capacity(label_map.len());
    for (k, v) in label_map {
        let n: i64 = k
            .strip_prefix("c14n")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| malformed("label map key"))?;
        let m: i64 = v
            .strip_prefix('b')
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| malformed("label map value"))?;
        compressed.push((
            ciborium::Value::Integer(n.into()),
            ciborium::Value::Integer(m.into()),
        ));
    }
    let index_array = |idx: &[usize]| {
        ciborium::Value::Array(
            idx.iter()
                .map(|&i| ciborium::Value::Integer((i as i64).into()))
                .collect(),
        )
    };
    let payload = ciborium::Value::Array(vec![
        ciborium::Value::Bytes(bbs_proof.to_vec()),
        ciborium::Value::Map(compressed),
        index_array(mandatory_indexes),
        index_array(selective_indexes),
        ciborium::Value::Bytes(presentation_header.to_vec()),
    ]);
    let mut buf = CBOR_PREFIX_DERIVED.to_vec();
    ciborium::into_writer(&payload, &mut buf)
        .map_err(|e| malformed(&format!("CBOR encode: {e}")))?;
    Ok(multibase::encode(multibase::Base::Base64Url, &buf))
}

/// CBOR prefix bytes for a `bbs-2023` **pseudonym derived** proof value.
const CBOR_PREFIX_DERIVED_PSEUDONYM: [u8; 3] = [0xd9, 0x5d, 0x09];

/// Parse a pseudonym base (`0xd95d08`) proof value: returns the common base
/// fields plus the issuer's `signer_nym_entropy` scalar.
fn parse_pseudonym_base_proof_value(
    proof_value: &str,
) -> Result<(BaseProofValue, bbs::Scalar), DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    if !proof_value.starts_with('u') {
        return Err(malformed("proofValue must be multibase base64url ('u')"));
    }
    let bytes = crate::proof_value::decode(proof_value)
        .map_err(|e| malformed(&format!("multibase: {e}")))?;
    if bytes.len() < 3 || bytes[..3] != CBOR_PREFIX_BASE_PSEUDONYM {
        return Err(malformed(
            "proofValue is not a bbs-2023 pseudonym base proof",
        ));
    }
    let value: ciborium::Value =
        ciborium::from_reader(&bytes[3..]).map_err(|e| malformed(&format!("CBOR: {e}")))?;
    let arr = value
        .as_array()
        .ok_or_else(|| malformed("pseudonym base proofValue must be a CBOR array"))?;
    if arr.len() != 6 {
        return Err(malformed("pseudonym base proofValue must have 6 elements"));
    }
    let bytes_at = |i: usize, what: &str| {
        arr[i]
            .as_bytes()
            .cloned()
            .ok_or_else(|| malformed(&format!("{what} must be bytes")))
    };
    let mandatory_pointers = arr[4]
        .as_array()
        .ok_or_else(|| malformed("mandatoryPointers must be an array"))?
        .iter()
        .map(|p| {
            p.as_text()
                .map(str::to_string)
                .ok_or_else(|| malformed("mandatory pointer must be text"))
        })
        .collect::<Result<_, _>>()?;
    // signer_nym_entropy is a CBOR bignum (tag 2) wrapping the 32-byte scalar.
    let entropy_bytes = match &arr[5] {
        ciborium::Value::Tag(2, inner) => inner
            .as_bytes()
            .cloned()
            .ok_or_else(|| malformed("signerNymEntropy bignum must wrap bytes"))?,
        ciborium::Value::Bytes(b) => b.clone(),
        _ => return Err(malformed("signerNymEntropy must be a bignum")),
    };
    let signer_nym_entropy = scalar_from_32(&entropy_bytes, "signerNymEntropy")?;

    Ok((
        BaseProofValue {
            bbs_signature: bytes_at(0, "bbsSignature")?,
            bbs_header: bytes_at(1, "bbsHeader")?,
            hmac_key: bytes_at(3, "hmacKey")?,
            mandatory_pointers,
        },
        signer_nym_entropy,
    ))
}

/// Create a `bbs-2023` **pseudonym derived proof** (holder side): a
/// selective-disclosure presentation bound to a per-verifier pseudonym derived
/// from `verifier_id`.
///
/// `prover_nym` / `secret_prover_blind` are the holder's secrets from
/// [`crate::bbs_2023_transform::create_pseudonym_base_proof_value`]'s issuance
/// (the `nym_commit` the holder made); `verifier_id` is the verifier's identity
/// (the pseudonym context). Returns the reveal document with a `0xd95d09` proof.
#[allow(clippy::too_many_arguments)]
pub fn create_pseudonym_derived_proof(
    base_document: &Value,
    selective_pointers: &[&str],
    presentation_header: &[u8],
    pk: &bbs::PublicKey,
    prover_nym: &[u8],
    secret_prover_blind: &[u8],
    verifier_id: &str,
) -> Result<Value, DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    let proof = base_document
        .get("proof")
        .ok_or_else(|| malformed("base document has no proof"))?;
    let (base, signer_nym_entropy) = parse_pseudonym_base_proof_value(
        proof
            .get("proofValue")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("proof has no proofValue"))?,
    )?;

    let mut document = base_document.clone();
    document
        .as_object_mut()
        .ok_or_else(|| malformed("document must be an object"))?
        .remove("proof");

    let mandatory_ptrs: Vec<&str> = base.mandatory_pointers.iter().map(String::as_str).collect();
    let combined_ptrs: Vec<&str> = mandatory_ptrs
        .iter()
        .copied()
        .chain(selective_pointers.iter().copied())
        .collect();

    let c = canonicalize_hmac(&document, &base.hmac_key)?;
    let mandatory_indexes = select_indices(&c, &mandatory_ptrs)?;
    let selective_indexes = select_indices(&c, selective_pointers)?;
    let combined_indexes = select_indices(&c, &combined_ptrs)?;

    let mandatory_set: BTreeSet<usize> = mandatory_indexes.iter().copied().collect();
    let selective_set: BTreeSet<usize> = selective_indexes.iter().copied().collect();
    let non_mandatory_indexes: Vec<usize> = (0..c.canonical.len())
        .filter(|i| !mandatory_set.contains(i))
        .collect();

    let adj_mandatory: Vec<usize> = mandatory_indexes
        .iter()
        .map(|m| {
            combined_indexes
                .iter()
                .position(|x| x == m)
                .expect("mandatory ⊆ combined")
        })
        .collect();
    let adj_selective: Vec<usize> = non_mandatory_indexes
        .iter()
        .enumerate()
        .filter(|(_, nm)| selective_set.contains(nm))
        .map(|(pos, _)| pos)
        .collect();

    let non_mandatory: Vec<&str> = non_mandatory_indexes
        .iter()
        .map(|&i| c.canonical[i].as_str())
        .collect();
    let messages: Vec<&[u8]> = non_mandatory.iter().map(|s| s.as_bytes()).collect();
    let length_bbs_messages = messages.len();

    let signature = bbs::Signature::from_bytes(&base.bbs_signature)
        .map_err(|e| malformed(&format!("decode bbsSignature: {e}")))?;
    let nym_secret = scalar_from_32(prover_nym, "prover_nym")? + signer_nym_entropy;
    let spb = scalar_from_32(secret_prover_blind, "secret_prover_blind")?;

    let (bbs_proof, pseudonym) = bbs::proof_gen_with_nym(
        pk,
        &signature,
        &base.bbs_header,
        presentation_header,
        nym_secret,
        verifier_id.as_bytes(),
        &messages,
        &adj_selective,
        &[],
        &[],
        spb,
        bbs::Ciphersuite::default(),
    )
    .map_err(DataIntegrityError::signing)?;

    let label_map = build_derived_label_map(&c, &combined_ptrs)?;

    let proof_value = serialize_pseudonym_derived_proof_value(
        bbs_proof.to_bytes(),
        &label_map,
        &adj_mandatory,
        &adj_selective,
        presentation_header,
        &pseudonym.to_bytes(),
        length_bbs_messages,
    )?;

    let mut reveal = select_json_ld(&document, &combined_ptrs)
        .ok_or_else(|| malformed("empty reveal selection"))?;
    let mut proof_obj = proof.clone();
    proof_obj
        .as_object_mut()
        .ok_or_else(|| malformed("proof must be an object"))?
        .insert("proofValue".to_string(), Value::String(proof_value));
    reveal
        .as_object_mut()
        .ok_or_else(|| malformed("reveal must be an object"))?
        .insert("proof".to_string(), proof_obj);
    Ok(reveal)
}

/// `serializeDisclosureProofValue` (pseudonym): `0xd95d09 + CBOR([bbsProof,
/// compressedLabelMap, mandatoryIndexes, selectiveIndexes, presentationHeader,
/// pseudonym, lengthBBSMessages])`.
#[allow(clippy::too_many_arguments)]
fn serialize_pseudonym_derived_proof_value(
    bbs_proof: &[u8],
    label_map: &BTreeMap<String, String>,
    mandatory_indexes: &[usize],
    selective_indexes: &[usize],
    presentation_header: &[u8],
    pseudonym: &[u8],
    length_bbs_messages: usize,
) -> Result<String, DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    let mut compressed = Vec::with_capacity(label_map.len());
    for (k, v) in label_map {
        let n: i64 = k
            .strip_prefix("c14n")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| malformed("label map key"))?;
        let m: i64 = v
            .strip_prefix('b')
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| malformed("label map value"))?;
        compressed.push((
            ciborium::Value::Integer(n.into()),
            ciborium::Value::Integer(m.into()),
        ));
    }
    let index_array = |idx: &[usize]| {
        ciborium::Value::Array(
            idx.iter()
                .map(|&i| ciborium::Value::Integer((i as i64).into()))
                .collect(),
        )
    };
    let payload = ciborium::Value::Array(vec![
        ciborium::Value::Bytes(bbs_proof.to_vec()),
        ciborium::Value::Map(compressed),
        index_array(mandatory_indexes),
        index_array(selective_indexes),
        ciborium::Value::Bytes(presentation_header.to_vec()),
        ciborium::Value::Bytes(pseudonym.to_vec()),
        ciborium::Value::Integer((length_bbs_messages as i64).into()),
    ]);
    let mut buf = CBOR_PREFIX_DERIVED_PSEUDONYM.to_vec();
    ciborium::into_writer(&payload, &mut buf)
        .map_err(|e| malformed(&format!("CBOR encode: {e}")))?;
    Ok(multibase::encode(multibase::Base::Base64Url, &buf))
}

/// A parsed pseudonym derived (`0xd95d09`) proof value.
struct PseudonymDerivedProofValue {
    bbs_proof: Vec<u8>,
    label_map: BTreeMap<String, String>,
    mandatory_indexes: Vec<usize>,
    selective_indexes: Vec<usize>,
    presentation_header: Vec<u8>,
    pseudonym: Vec<u8>,
    /// Total non-mandatory signer message count `L` (the verifier needs it to
    /// rebuild the BBS generators; the reveal document only carries the disclosed
    /// subset).
    length_bbs_messages: usize,
}

fn parse_pseudonym_derived_proof_value(
    proof_value: &str,
) -> Result<PseudonymDerivedProofValue, DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    if !proof_value.starts_with('u') {
        return Err(malformed("proofValue must be multibase base64url ('u')"));
    }
    let bytes = crate::proof_value::decode(proof_value)
        .map_err(|e| malformed(&format!("multibase: {e}")))?;
    if bytes.len() < 3 || bytes[..3] != CBOR_PREFIX_DERIVED_PSEUDONYM {
        return Err(malformed(
            "proofValue is not a bbs-2023 pseudonym derived proof",
        ));
    }
    let value: ciborium::Value =
        ciborium::from_reader(&bytes[3..]).map_err(|e| malformed(&format!("CBOR: {e}")))?;
    let arr = value
        .as_array()
        .ok_or_else(|| malformed("derived proofValue must be a CBOR array"))?;
    if arr.len() != 7 {
        return Err(malformed(
            "pseudonym derived proofValue must have 7 elements",
        ));
    }
    let mut label_map = BTreeMap::new();
    for (k, v) in arr[1]
        .as_map()
        .ok_or_else(|| malformed("labelMap must be a CBOR map"))?
    {
        let n = cbor_int(k).ok_or_else(|| malformed("labelMap key"))?;
        let m = cbor_int(v).ok_or_else(|| malformed("labelMap value"))?;
        label_map.insert(format!("c14n{n}"), format!("b{m}"));
    }
    Ok(PseudonymDerivedProofValue {
        bbs_proof: arr[0]
            .as_bytes()
            .cloned()
            .ok_or_else(|| malformed("bbsProof must be bytes"))?,
        label_map,
        mandatory_indexes: cbor_index_array(&arr[2])
            .ok_or_else(|| malformed("mandatoryIndexes"))?,
        selective_indexes: cbor_index_array(&arr[3])
            .ok_or_else(|| malformed("selectiveIndexes"))?,
        presentation_header: arr[4]
            .as_bytes()
            .cloned()
            .ok_or_else(|| malformed("presentationHeader must be bytes"))?,
        pseudonym: arr[5]
            .as_bytes()
            .cloned()
            .ok_or_else(|| malformed("pseudonym must be bytes"))?,
        length_bbs_messages: cbor_int(&arr[6])
            .ok_or_else(|| malformed("lengthBBSMessages must be an integer"))?,
    })
}

/// Verify a `bbs-2023` **pseudonym derived proof** with default
/// [`DerivedProofVerifyOptions`]. `verifier_id` must match the one used at
/// derivation (the pseudonym context).
///
/// Accepts whatever presentation header the holder used; see
/// [`verify_pseudonym_derived_proof_with`].
#[deprecated(
    since = "0.8.5",
    note = "cannot check the presentation header; use verify_pseudonym_derived_proof_with"
)]
pub fn verify_pseudonym_derived_proof(
    reveal_document: &Value,
    pk: &bbs::PublicKey,
    verifier_id: &str,
) -> Result<bool, DataIntegrityError> {
    verify_pseudonym_derived_proof_with(
        reveal_document,
        pk,
        verifier_id,
        &DerivedProofVerifyOptions::default(),
    )
}

/// Verify a `bbs-2023` **pseudonym derived proof**: checks the selective
/// disclosure and the per-verifier pseudonym binding. `verifier_id` must match
/// the one used at derivation (the pseudonym context).
///
/// The proof configuration and presentation header are checked as
/// [`verify_derived_proof_with`] checks them, before any BBS work.
pub fn verify_pseudonym_derived_proof_with(
    reveal_document: &Value,
    pk: &bbs::PublicKey,
    verifier_id: &str,
    options: &DerivedProofVerifyOptions,
) -> Result<bool, DataIntegrityError> {
    let malformed = |m: &str| DataIntegrityError::MalformedProof(m.to_string());
    let proof = reveal_document
        .get("proof")
        .ok_or_else(|| malformed("reveal document has no proof"))?;
    let parsed = parse_pseudonym_derived_proof_value(
        proof
            .get("proofValue")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("proof has no proofValue"))?,
    )?;

    let mut proof_config = proof.clone();
    let cfg = proof_config
        .as_object_mut()
        .ok_or_else(|| malformed("proof must be an object"))?;
    cfg.remove("proofValue");
    check_derived_proof_config(
        cfg,
        reveal_document.get("@context"),
        &parsed.presentation_header,
        options,
    )?;
    if let Some(ctx) = reveal_document.get("@context") {
        cfg.insert("@context".to_string(), ctx.clone());
    }
    let proof_hash = proof_hash(&proof_config)?;

    // Safe mode (issue #381): see verify_derived_proof — an unmapped term in the
    // reveal document must not slip past the BBS check.
    let mut doc = reveal_document.clone();
    doc.as_object_mut()
        .ok_or_else(|| malformed("document must be an object"))?
        .remove("proof");
    let dataset = jsonld::expand_and_to_rdf_safe(&doc).map_err(canon_err)?;
    let (canonical_c14n, _) = rdfc1::canonicalize_with_label_map(&dataset).map_err(canon_err)?;
    let labeled = lines_with_newline(&relabel_and_sort(&canonical_c14n, &parsed.label_map));

    let mandatory_set: BTreeSet<usize> = parsed.mandatory_indexes.iter().copied().collect();
    let mut mandatory = Vec::new();
    let mut non_mandatory = Vec::new();
    for (i, nq) in labeled.iter().enumerate() {
        if mandatory_set.contains(&i) {
            mandatory.push(nq.clone());
        } else {
            non_mandatory.push(nq.clone());
        }
    }

    let mut hasher = Sha256::new();
    for m in &mandatory {
        hasher.update(m.as_bytes());
    }
    let mandatory_hash: [u8; 32] = hasher.finalize().into();
    let mut bbs_header = proof_hash.to_vec();
    bbs_header.extend_from_slice(&mandatory_hash);

    let pseudonym_bytes: [u8; 48] = parsed
        .pseudonym
        .as_slice()
        .try_into()
        .map_err(|_| malformed("pseudonym must be 48 bytes"))?;
    let pseudonym = bbs::Pseudonym::from_bytes(&pseudonym_bytes)
        .map_err(|e| malformed(&format!("invalid pseudonym: {e}")))?;

    // `l` is the total signer message count at signing time (lengthBBSMessages);
    // the reveal document only carries the disclosed non-mandatory subset.
    let l = parsed.length_bbs_messages;
    let disclosed: Vec<&[u8]> = non_mandatory.iter().map(|s| s.as_bytes()).collect();
    let bbs_proof = bbs::Proof::from_bytes(&parsed.bbs_proof);
    bbs::proof_verify_with_nym(
        pk,
        &bbs_proof,
        &bbs_header,
        &parsed.presentation_header,
        &pseudonym,
        verifier_id.as_bytes(),
        l,
        &disclosed,
        &parsed.selective_indexes,
        &[],
        &[],
        bbs::Ciphersuite::default(),
    )
    .map_err(|e| {
        tracing::debug!("bbs-2023 pseudonym derived proof verification failed: {e}");
        DataIntegrityError::InvalidSignature {
            suite: crate::crypto_suites::CryptoSuite::Bbs2023,
            reason: crate::error::SignatureFailure::Invalid,
        }
    })
}

/// Checks a derived proof's configuration (the proof without `proofValue`)
/// and presentation header before any BBS work:
///
/// - `type` is `DataIntegrityProof` and `cryptosuite` is `bbs-2023`
///   ([`DataIntegrityError::Conformance`]), and `bbs-2023` is in
///   `allowed_suites` when that is non-empty;
/// - `verificationMethod` and `proofPurpose` are present strings
///   ([`DataIntegrityError::MalformedProof`]);
/// - `created`, `expires`, `id` and `previousProof` as
///   [`crate::DataIntegrityProof::verify`] checks them, at
///   `verification_time` (or now) with the given skews;
/// - `expected_context`, `expected_domain` and `expected_challenge` when set
///   ([`DataIntegrityError::Conformance`]);
/// - the presentation header equals `expected_presentation_header` when set
///   ([`DataIntegrityError::Conformance`]).
fn check_derived_proof_config(
    proof: &Map<String, Value>,
    document_context: Option<&Value>,
    presentation_header: &[u8],
    options: &DerivedProofVerifyOptions,
) -> Result<(), DataIntegrityError> {
    let verify = &options.verify;
    let malformed = |m: String| DataIntegrityError::MalformedProof(m);
    let conformance = |m: &str| DataIntegrityError::Conformance(m.to_string());
    let string = |member: &str| -> Result<Option<&str>, DataIntegrityError> {
        match proof.get(member) {
            None => Ok(None),
            Some(Value::String(value)) => Ok(Some(value)),
            Some(_) => Err(malformed(format!("{member} must be a string"))),
        }
    };

    if string("type")? != Some("DataIntegrityProof") {
        return Err(conformance(
            "Invalid proof type, expected 'DataIntegrityProof'",
        ));
    }
    if string("cryptosuite")? != Some("bbs-2023") {
        return Err(conformance("Invalid cryptosuite, expected 'bbs-2023'"));
    }
    if !verify.allowed_suites.is_empty()
        && !verify
            .allowed_suites
            .contains(&crate::crypto_suites::CryptoSuite::Bbs2023)
    {
        return Err(conformance(
            "cryptosuite bbs-2023 is not in the caller's allowed suites",
        ));
    }
    for member in ["verificationMethod", "proofPurpose"] {
        if string(member)?.is_none_or(str::is_empty) {
            return Err(malformed(format!("proof has no {member}")));
        }
    }

    let previous_proof = proof
        .get("previousProof")
        .map(|value| serde_json::from_value::<crate::StringOrList>(value.clone()))
        .transpose()
        .map_err(|_| malformed("previousProof must be a string or a list of strings".into()))?;
    crate::check_proof_id_values(string("id")?, previous_proof.as_ref())?;
    crate::check_proof_times(
        string("created")?,
        string("expires")?,
        &crate::ProofClock {
            now: verify.verification_time.unwrap_or_else(chrono::Utc::now),
            created_skew: verify.clock_skew,
            expiry_skew: verify.expiry_clock_skew,
        },
    )?;

    if let Some(expected) = &verify.expected_context {
        let matches = match document_context {
            Some(Value::String(single)) => expected.len() == 1 && expected[0] == *single,
            Some(Value::Array(items)) => {
                items.len() == expected.len()
                    && items
                        .iter()
                        .zip(expected)
                        .all(|(item, want)| item.as_str() == Some(want.as_str()))
            }
            _ => false,
        };
        if !matches {
            return Err(conformance(
                "Document context does not match the expected context",
            ));
        }
    }

    if let Some(expected) = &verify.expected_domain {
        let domain = proof
            .get("domain")
            .map(|value| serde_json::from_value::<crate::StringOrList>(value.clone()))
            .transpose()
            .map_err(|_| malformed("domain must be a string or a list of strings".into()))?;
        if !domain.is_some_and(|domain| domain.contains(expected)) {
            return Err(conformance(
                "proof domain does not match the expected domain",
            ));
        }
    }

    if let Some(expected) = &verify.expected_challenge
        && string("challenge")? != Some(expected.as_str())
    {
        return Err(conformance(
            "proof challenge does not match the expected challenge",
        ));
    }

    if let Some(expected) = &options.expected_presentation_header
        && !bytes_equal(expected, presentation_header)
    {
        return Err(conformance(
            "presentation header does not match the expected value",
        ));
    }
    Ok(())
}

/// Byte equality whose running time depends only on the lengths.
fn bytes_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `proofHash = SHA-256(RDFC-1.0(proofConfig))`.
///
/// `proof_config` is the proof options as a JSON-LD object (its `@context` must
/// match the secured document's). Returns the 32-byte hash.
pub fn proof_hash(proof_config: &Value) -> Result<[u8; 32], DataIntegrityError> {
    let dataset = jsonld::expand_and_to_rdf(proof_config).map_err(canon_err)?;
    let canonical = rdfc1::canonicalize(&dataset).map_err(canon_err)?;
    Ok(Sha256::digest(canonical.as_bytes()).into())
}

/// Apply the `bbs-2023` HMAC blank-node label map to a JSON-LD document and
/// return the relabeled, re-sorted canonical N-Quads.
///
/// Algorithm (vc-di-bbs / vc-di-ecdsa `createShuffledIdLabelMapFunction`):
/// 1. RDFC-1.0 canonicalize → `c14n0, c14n1, …` labels.
/// 2. For each canonical label (the bare `c14nN` string), compute
///    `HMAC-SHA-256(hmac_key, label)`.
/// 3. Sort the labels by the multibase-base64url-no-pad encoding of the digest
///    (`u…`), then assign `b0, b1, …` in that order.
/// 4. Relabel the canonical N-Quads and re-sort the lines.
pub fn hmac_canonicalize(document: &Value, hmac_key: &[u8]) -> Result<String, DataIntegrityError> {
    // Safe mode (issue #381): undefined terms must not be silently dropped.
    let dataset = jsonld::expand_and_to_rdf_safe(document).map_err(canon_err)?;
    let canonical = rdfc1::canonicalize(&dataset).map_err(canon_err)?;
    let label_map = hmac_label_map(&canonical, hmac_key)?;
    Ok(relabel_and_sort(&canonical, &label_map))
}

/// Build the `c14nN → bM` label map by HMAC-and-sort.
fn hmac_label_map(
    canonical: &str,
    hmac_key: &[u8],
) -> Result<BTreeMap<String, String>, DataIntegrityError> {
    // Distinct canonical labels (`c14n0`, `c14n1`, …) in lexicographic order.
    let labels = distinct_c14n_labels(canonical);

    // HMAC each label; the sort key is the multibase-base64url-no-pad digest.
    let mut keyed: Vec<(String, String)> = labels
        .into_iter()
        .map(|label| {
            let mut mac = HmacSha256::new_from_slice(hmac_key)
                .map_err(|e| canon_err(format!("HMAC key: {e}")))?;
            mac.update(label.as_bytes());
            let digest = mac.finalize().into_bytes();
            let sort_key = multibase::encode(multibase::Base::Base64Url, digest);
            Ok((sort_key, label))
        })
        .collect::<Result<_, DataIntegrityError>>()?;
    keyed.sort();

    Ok(keyed
        .into_iter()
        .enumerate()
        .map(|(i, (_, label))| (label, format!("b{i}")))
        .collect())
}

/// Distinct `c14nN` blank-node labels appearing in canonical N-Quads.
fn distinct_c14n_labels(canonical: &str) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for line in canonical.lines() {
        let mut rest = line;
        while let Some(pos) = rest.find("_:c14n") {
            let after = &rest[pos + 2..]; // skip "_:"
            let end = after
                .char_indices()
                .find(|(_, c)| !(c.is_ascii_alphanumeric()))
                .map(|(i, _)| i)
                .unwrap_or(after.len());
            set.insert(after[..end].to_string());
            rest = &after[end..];
        }
    }
    set.into_iter().collect()
}

/// Replace each `_:c14nN` with `_:bM` per `label_map`, then re-sort the lines.
fn relabel_and_sort(canonical: &str, label_map: &BTreeMap<String, String>) -> String {
    let mut lines: Vec<String> = canonical
        .lines()
        .map(|line| {
            let mut out = String::with_capacity(line.len() + 1);
            let mut rest = line;
            while let Some(pos) = rest.find("_:c14n") {
                out.push_str(&rest[..pos]);
                let after = &rest[pos + 2..]; // after "_:"
                let end = after
                    .char_indices()
                    .find(|(_, c)| !c.is_ascii_alphanumeric())
                    .map(|(i, _)| i)
                    .unwrap_or(after.len());
                let label = &after[..end];
                out.push_str("_:");
                out.push_str(label_map.get(label).map(String::as_str).unwrap_or(label));
                rest = &after[end..];
            }
            out.push_str(rest);
            out.push('\n');
            out
        })
        .collect();
    lines.sort();
    lines.concat()
}

// --- skolemization, selection, grouping helpers ----------------------------

/// Split a joined N-Quads string into lines, each terminated with `\n`.
fn lines_with_newline(joined: &str) -> Vec<String> {
    joined
        .lines()
        .map(|l| {
            let mut s = l.to_string();
            s.push('\n');
            s
        })
        .collect()
}

/// Skolemize a compact JSON-LD document: give every node object that lacks an
/// id a stable `urn:bnid:` `@id`. Self-consistent labeling is sufficient —
/// grouping matches statements by content against the canonical set, so the
/// exact skolem ids never leak into the output.
fn skolemize_compact(document: &Value) -> Value {
    let mut counter = 0u64;
    let mut out = document.clone();
    // Build the JSON-LD context so `@json`-typed values — which are opaque
    // literals, not nodes — are not skolemized. Adding skolem `@id`s inside a
    // `@json` value would pollute its canonical-JSON serialization (the reference
    // skolemizes the *expanded* form, where `@json` is an opaque `@value` object).
    let mut ctx = JsonLdContext::default();
    if let Some(c) = document.get("@context") {
        let _ = ctx.process(c);
    }
    skolemize_value(&mut out, &mut counter, &ctx);
    out
}

/// Apply the type-scoped contexts of a node's `@type` to `ctx`, so terms defined
/// under a type (e.g. `drivingPrivileges` typed `@json` under the driver's
/// licence type) become visible.
fn apply_type_scoped(ctx: &mut JsonLdContext, map: &Map<String, Value>) {
    let type_val = map.get("@type").or_else(|| {
        map.get("type")
            .filter(|_| ctx.get_term("type").is_some_and(|t| t.iri == "@type"))
    });
    let types: Vec<String> = match type_val {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    };
    let scoped: Vec<Value> = types
        .iter()
        .filter_map(|t| ctx.get_term(t).and_then(|td| td.context.clone()))
        .collect();
    for sc in scoped {
        let _ = ctx.process(&sc);
    }
}

fn skolemize_value(v: &mut Value, counter: &mut u64, ctx: &JsonLdContext) {
    match v {
        Value::Object(map) => {
            // Value objects are literals, not nodes.
            if map.contains_key("@value") {
                return;
            }
            // Active context for this node: parent + local @context + type scopes.
            let mut node_ctx = ctx.clone();
            if let Some(c) = map.get("@context") {
                let _ = node_ctx.process(c);
            }
            apply_type_scoped(&mut node_ctx, map);

            for (k, val) in map.iter_mut() {
                // Skip JSON-LD keywords except @list, whose members are nodes.
                if k.starts_with('@') && k != "@list" {
                    continue;
                }
                // Do not descend into `@json`-typed values (opaque literals).
                if node_ctx
                    .get_term(k)
                    .is_some_and(|td| td.type_mapping.as_deref() == Some("@json"))
                {
                    continue;
                }
                // Apply the property's scoped context, if any, while descending.
                let mut prop_ctx = node_ctx.clone();
                if let Some(sc) = node_ctx.get_term(k).and_then(|td| td.context.clone()) {
                    let _ = prop_ctx.process(&sc);
                }
                skolemize_value(val, counter, &prop_ctx);
            }
            if !map.contains_key("@id") && !map.contains_key("id") {
                let id = format!("{URN_BNID}_skolem_{counter}");
                *counter += 1;
                map.insert("@id".to_string(), Value::String(id));
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                skolemize_value(item, counter, ctx);
            }
        }
        _ => {}
    }
}

/// Convert a (skolemized) JSON-LD document to deskolemized N-Quads: expand →
/// RDF → serialize, then map `<urn:bnid:X>` back to blank nodes `_:X`. Each
/// returned line is newline-terminated.
fn to_deskolemized_nquads(document: &Value) -> Result<Vec<String>, DataIntegrityError> {
    // Safe mode (issue #381): this is the canonicalization used for both signing
    // (issuer) and deriving (holder); reject documents whose claims are not all
    // defined by the active @context, so no claim is signed/disclosed out-of-band.
    let dataset = jsonld::expand_and_to_rdf_safe(document).map_err(canon_err)?;
    let mut lines: Vec<String> = dataset
        .quads()
        .iter()
        .map(|q| {
            let mut line = deskolemize_line(&nquads::serialize_quad(q));
            line.push('\n');
            line
        })
        .collect();
    lines.sort();
    Ok(lines)
}

/// Replace every `<urn:bnid:X>` IRI in an N-Quad line with the blank node `_:X`.
fn deskolemize_line(line: &str) -> String {
    let needle = format!("<{URN_BNID}");
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find(&needle) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + needle.len()..];
        let end = after.find('>').unwrap_or(after.len());
        out.push_str("_:");
        out.push_str(&after[..end]);
        rest = if end < after.len() {
            &after[end + 1..]
        } else {
            ""
        };
    }
    out.push_str(rest);
    out
}

/// Relabel blank nodes `_:X` in an N-Quad line per `label_map` (`X → bK`).
fn relabel_blank_line(line: &str, label_map: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find("_:") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        // A blank-node label runs until whitespace.
        let end = after
            .find(|c: char| c.is_whitespace())
            .unwrap_or(after.len());
        let label = &after[..end];
        out.push_str("_:");
        out.push_str(label_map.get(label).map(String::as_str).unwrap_or(label));
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// Parse an RFC-6901 JSON pointer into path segments (with `~0`/`~1` unescaped).
fn parse_pointer(pointer: &str) -> Vec<String> {
    pointer
        .split('/')
        .skip(1)
        .map(|p| p.replace("~1", "/").replace("~0", "~"))
        .collect()
}

/// `selectJsonLd` (vc-di-ecdsa): build a sub-document containing only the values
/// at `pointers`, always carrying `@context`, non-blank ids, and `type`.
fn select_json_ld(document: &Value, pointers: &[&str]) -> Option<Value> {
    if pointers.is_empty() {
        return None;
    }
    let mut selection = Map::new();
    if let Some(ctx) = document.get("@context") {
        selection.insert("@context".to_string(), ctx.clone());
    }
    init_selection(&mut selection, document);

    let mut selection = Value::Object(selection);
    for pointer in pointers {
        let paths = parse_pointer(pointer);
        if paths.is_empty() {
            return Some(document.clone());
        }
        select_path(document, &paths, &mut selection);
    }
    compact_arrays(&mut selection);
    Some(selection)
}

/// Remove the null placeholders introduced when selecting sparse array indices.
fn compact_arrays(v: &mut Value) {
    match v {
        Value::Array(arr) => {
            arr.retain(|x| !x.is_null());
            arr.iter_mut().for_each(compact_arrays);
        }
        Value::Object(map) => map.values_mut().for_each(compact_arrays),
        _ => {}
    }
}

/// Carry over `@id`/`id` (when not a blank node) and `type`/`@type`.
fn init_selection(selection: &mut Map<String, Value>, source: &Value) {
    for id_key in ["@id", "id"] {
        if let Some(id) = source.get(id_key).and_then(Value::as_str)
            && !id.starts_with("_:")
        {
            selection.insert(id_key.to_string(), Value::String(id.to_string()));
        }
    }
    for type_key in ["@type", "type"] {
        if let Some(t) = source.get(type_key) {
            selection.insert(type_key.to_string(), t.clone());
        }
    }
}

/// Walk one pointer's path (recursively), materializing intermediate node/array
/// selections and copying the targeted leaf value.
fn select_path(source: &Value, paths: &[String], selection: &mut Value) {
    let path = &paths[0];
    let child_source = match index_value(source, path) {
        Some(v) => v,
        None => return, // pointer does not match; skip
    };

    if paths.len() == 1 {
        let new_value = match child_source {
            Value::Object(obj) => {
                // Merge already-selected fields (e.g. id/type) with the value.
                let mut merged = index_value(selection, path)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                for (k, v) in obj {
                    merged.insert(k.clone(), v.clone());
                }
                Value::Object(merged)
            }
            other => other.clone(),
        };
        set_index(selection, path, new_value);
    } else {
        ensure_intermediate(selection, path, child_source);
        let child_sel = index_value_mut(selection, path).expect("intermediate exists");
        select_path(child_source, &paths[1..], child_sel);
    }
}

/// Index a JSON value by an object key or array index path segment.
fn index_value<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => map.get(path),
        Value::Array(arr) => path.parse::<usize>().ok().and_then(|i| arr.get(i)),
        _ => None,
    }
}

fn index_value_mut<'a>(value: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    match value {
        Value::Object(map) => map.get_mut(path),
        Value::Array(arr) => path.parse::<usize>().ok().and_then(|i| arr.get_mut(i)),
        _ => None,
    }
}

/// Set `selected[path] = new_value`, growing arrays with nulls as needed.
fn set_index(selected: &mut Value, path: &str, new_value: Value) {
    match selected {
        Value::Object(map) => {
            map.insert(path.to_string(), new_value);
        }
        Value::Array(arr) => {
            if let Ok(i) = path.parse::<usize>() {
                while arr.len() <= i {
                    arr.push(Value::Null);
                }
                arr[i] = new_value;
            }
        }
        _ => {}
    }
}

/// Ensure `selected[path]` is an initialized container matching `source` (an
/// array placeholder or a node-selection object carrying id/type).
fn ensure_intermediate(selected: &mut Value, path: &str, source: &Value) {
    if index_value(selected, path).is_some() {
        return;
    }
    let init = if source.is_array() {
        Value::Array(Vec::new())
    } else {
        let mut node = Map::new();
        init_selection(&mut node, source);
        Value::Object(node)
    };
    set_index(selected, path, init);
}

#[cfg(test)]
// The two-argument verifiers stay covered until they are removed.
#[allow(deprecated)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/tests/fixtures/vc-di-bbs/{}",
            env!("CARGO_MANIFEST_DIR"),
            name
        ))
        .unwrap()
    }

    fn json(name: &str) -> Value {
        serde_json::from_str(&fixture(name)).unwrap()
    }

    #[test]
    fn proof_hash_matches_w3c_vector() {
        let got = proof_hash(&json("addProofConfig.json")).unwrap();
        let expected = json("addHashData.json")["proofHash"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(hex_lower(&got), expected);
    }

    #[test]
    fn hmac_canonicalize_matches_w3c_vector() {
        let key_hex = json("BBSKeyMaterial.json")["hmacKeyString"]
            .as_str()
            .unwrap()
            .to_string();
        let key = hex_decode(&key_hex);
        let got = hmac_canonicalize(&json("windDoc.json"), &key).unwrap();
        let expected: String =
            serde_json::from_str::<Vec<String>>(&fixture("addBaseDocHMACCanon.json"))
                .unwrap()
                .concat();
        assert_eq!(
            got, expected,
            "HMAC canonicalization diverges from the W3C vc-di-bbs vector"
        );
    }

    #[test]
    fn canonicalize_and_group_matches_w3c_vector() {
        let key = hex_decode(
            json("BBSKeyMaterial.json")["hmacKeyString"]
                .as_str()
                .unwrap(),
        );
        let transform = json("addBaseTransform.json");
        let pointers: Vec<String> = transform["mandatoryPointers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect();
        let refs: Vec<&str> = pointers.iter().map(String::as_str).collect();

        let grouped = canonicalize_and_group(&json("windDoc.json"), &refs, &key).unwrap();

        let idxs = |v: &Value| -> Vec<usize> {
            v["value"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e[0].as_u64().unwrap() as usize)
                .collect()
        };
        assert_eq!(
            grouped.mandatory_indexes,
            idxs(&transform["mandatory"]),
            "mandatory indices"
        );
        assert_eq!(
            grouped.non_mandatory_indexes,
            idxs(&transform["nonMandatory"]),
            "non-mandatory indices"
        );
        assert_eq!(
            hex_lower(&grouped.mandatory_hash),
            json("addHashData.json")["mandatoryHash"].as_str().unwrap(),
            "mandatoryHash"
        );
    }

    #[test]
    fn create_base_proof_value_matches_w3c_vector() {
        let km = json("BBSKeyMaterial.json");
        let sk_bytes: [u8; 32] = hex_decode(km["privateKeyHex"].as_str().unwrap())
            .try_into()
            .unwrap();
        let pk_bytes: [u8; 96] = hex_decode(km["publicKeyHex"].as_str().unwrap())
            .try_into()
            .unwrap();
        let sk = bbs::SecretKey::from_bytes(&sk_bytes).unwrap();
        let pk = bbs::PublicKey::from_bytes(&pk_bytes).unwrap();
        let hmac_key = hex_decode(km["hmacKeyString"].as_str().unwrap());

        let pointers: Vec<String> = json("addBaseTransform.json")["mandatoryPointers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect();
        let refs: Vec<&str> = pointers.iter().map(String::as_str).collect();

        let proof_value = create_base_proof_value(
            &json("windDoc.json"),
            &json("addProofConfig.json"),
            &refs,
            &sk,
            &pk,
            &hmac_key,
        )
        .unwrap();

        let expected = json("addSignedSDBase.json")["proof"]["proofValue"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            proof_value, expected,
            "base proofValue diverges from the W3C vc-di-bbs vector"
        );
    }

    #[test]
    fn serialize_pseudonym_base_proof_value_matches_w3c_vector() {
        // Gate the 0xd95d08 framing byte-exact from the published base signature
        // components (independent of the AAMVA-document canonicalization).
        let raw = json("pseudonym/addRawBaseSignatureInfo.json");
        let h = |k: &str| hex_decode(raw[k].as_str().unwrap());
        let pointers: Vec<String> = raw["mandatoryPointers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect();
        let refs: Vec<&str> = pointers.iter().map(String::as_str).collect();

        let proof_value = serialize_pseudonym_base_proof_value(
            &h("bbsSignature"),
            &h("bbsHeader"),
            &h("publicKey"),
            &h("hmacKey"),
            &refs,
            &h("signerNymEntropyHex"),
        )
        .unwrap();

        let expected = json("pseudonym/addSignedSDBase.json")["proof"]["proofValue"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            proof_value, expected,
            "pseudonym base 0xd95d08 framing diverges from the W3C vc-di-bbs vector"
        );
    }

    #[test]
    fn create_pseudonym_base_proof_value_matches_w3c_vector() {
        let km = json("BBSKeyMaterial.json");
        let sk_bytes: [u8; 32] = hex_decode(km["privateKeyHex"].as_str().unwrap())
            .try_into()
            .unwrap();
        let pk_bytes: [u8; 96] = hex_decode(km["publicKeyHex"].as_str().unwrap())
            .try_into()
            .unwrap();
        let sk = bbs::SecretKey::from_bytes(&sk_bytes).unwrap();
        let pk = bbs::PublicKey::from_bytes(&pk_bytes).unwrap();
        let hmac_key = hex_decode(km["hmacKeyString"].as_str().unwrap());

        let raw = json("pseudonym/addRawBaseSignatureInfo.json");
        let pointers: Vec<String> = raw["mandatoryPointers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect();
        let refs: Vec<&str> = pointers.iter().map(String::as_str).collect();

        let commitment_with_proof = hex_decode(
            json("pseudonym/commitmentInfo.json")["commitmentWithProof"]
                .as_str()
                .unwrap(),
        );
        let signer_nym_entropy = hex_decode(
            json("pseudonym/signerNymEntropy.json")["signerNymEntropyHex"]
                .as_str()
                .unwrap(),
        );

        let proof_value = create_pseudonym_base_proof_value(
            &json("pseudonym/license.json"),
            &json("pseudonym/addProofConfig.json"),
            &refs,
            &sk,
            &pk,
            &hmac_key,
            &commitment_with_proof,
            &signer_nym_entropy,
        )
        .unwrap();

        let expected = json("pseudonym/addSignedSDBase.json")["proof"]["proofValue"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            proof_value, expected,
            "end-to-end pseudonym base proof diverges from the W3C vc-di-bbs vector"
        );
    }

    fn pseudonym_pk() -> bbs::PublicKey {
        let pk_bytes: [u8; 96] = hex_decode(
            json("BBSKeyMaterial.json")["publicKeyHex"]
                .as_str()
                .unwrap(),
        )
        .try_into()
        .unwrap();
        bbs::PublicKey::from_bytes(&pk_bytes).unwrap()
    }

    const VERIFIER_ID: &str = "https://car.rental.verifier.example/";

    #[test]
    fn verify_pseudonym_derived_proof_accepts_w3c_reference() {
        // The strongest interop gate: our verifier accepts the W3C reference
        // pseudonym derived proof (0xd95d09) byte-for-byte.
        let reveal = json("pseudonym/derivedRevealDocument.json");
        assert!(
            verify_pseudonym_derived_proof(&reveal, &pseudonym_pk(), VERIFIER_ID).unwrap(),
            "failed to verify the W3C reference pseudonym derived proof"
        );
    }

    #[test]
    fn verify_pseudonym_derived_proof_rejects_wrong_verifier() {
        let reveal = json("pseudonym/derivedRevealDocument.json");
        // A different verifier id ⇒ different OP ⇒ pseudonym binding fails to
        // verify (returns false, or errors).
        assert!(
            !verify_pseudonym_derived_proof(&reveal, &pseudonym_pk(), "https://other.example/")
                .unwrap_or(false)
        );
    }

    #[test]
    fn pseudonym_derive_verify_round_trip() {
        let base_doc = json("pseudonym/addSignedSDBase.json");
        let pk = pseudonym_pk();
        let prover_nym = hex_decode(
            json("pseudonym/proverNym.json")["proverNymHex"]
                .as_str()
                .unwrap(),
        );
        let spb = hex_decode(
            json("pseudonym/commitmentInfo.json")["secretProverBlind"]
                .as_str()
                .unwrap(),
        );

        // Holder derives a presentation (disclosing only the issuer-mandatory
        // claims) bound to the verifier's pseudonym.
        let reveal = create_pseudonym_derived_proof(
            &base_doc,
            &[],
            b"test-ph",
            &pk,
            &prover_nym,
            &spb,
            VERIFIER_ID,
        )
        .unwrap();

        assert!(
            verify_pseudonym_derived_proof(&reveal, &pk, VERIFIER_ID).unwrap(),
            "round-trip pseudonym derived proof failed to verify"
        );

        // The pseudonym is deterministic (OP·nym_secret) and must match the W3C
        // vector regardless of the randomized BBS proof.
        let parsed =
            parse_pseudonym_derived_proof_value(reveal["proof"]["proofValue"].as_str().unwrap())
                .unwrap();
        assert_eq!(
            hex_lower(&parsed.pseudonym),
            json("pseudonym/derivedDisclosureData.json")["pseudonym"]
                .as_str()
                .unwrap(),
            "pseudonym diverges from the W3C vc-di-bbs vector"
        );

        // A presentation for a different verifier yields a different pseudonym.
        let reveal2 = create_pseudonym_derived_proof(
            &base_doc,
            &[],
            b"test-ph",
            &pk,
            &prover_nym,
            &spb,
            "https://other.example/",
        )
        .unwrap();
        let parsed2 =
            parse_pseudonym_derived_proof_value(reveal2["proof"]["proofValue"].as_str().unwrap())
                .unwrap();
        assert_ne!(
            parsed.pseudonym, parsed2.pseudonym,
            "pseudonyms must be per-verifier"
        );
    }

    #[test]
    fn verify_derived_proof_accepts_w3c_reference_proof() {
        let pk_bytes: [u8; 96] = hex_decode(
            json("BBSKeyMaterial.json")["publicKeyHex"]
                .as_str()
                .unwrap(),
        )
        .try_into()
        .unwrap();
        let pk = bbs::PublicKey::from_bytes(&pk_bytes).unwrap();

        let reveal = json("derivedRevealDocument.json");
        let ok = verify_derived_proof(&reveal, &pk).unwrap();
        assert!(ok, "must verify the reference-generated derived proof");
    }

    #[test]
    fn verify_derived_proof_rejects_tampered_claim() {
        let pk_bytes: [u8; 96] = hex_decode(
            json("BBSKeyMaterial.json")["publicKeyHex"]
                .as_str()
                .unwrap(),
        )
        .try_into()
        .unwrap();
        let pk = bbs::PublicKey::from_bytes(&pk_bytes).unwrap();

        let mut reveal = json("derivedRevealDocument.json");
        reveal["credentialSubject"]["sailNumber"] = Value::String("Tampered".into());
        let r = verify_derived_proof(&reveal, &pk);
        assert!(
            !matches!(r, Ok(true)),
            "tampered claim must not verify: {r:?}"
        );
    }

    #[test]
    fn create_derived_proof_matches_w3c_structure_and_round_trips() {
        let pk_bytes: [u8; 96] = hex_decode(
            json("BBSKeyMaterial.json")["publicKeyHex"]
                .as_str()
                .unwrap(),
        )
        .try_into()
        .unwrap();
        let pk = bbs::PublicKey::from_bytes(&pk_bytes).unwrap();
        let ph = hex_decode(
            json("BBSDeriveMaterial.json")["presentationHeaderHex"]
                .as_str()
                .unwrap(),
        );
        let selective: Vec<String> = serde_json::from_value(json("windSelective.json")).unwrap();
        let refs: Vec<&str> = selective.iter().map(String::as_str).collect();

        // Derive from the reference base-proof document.
        let reveal = create_derived_proof(&json("addSignedSDBase.json"), &refs, &ph, &pk).unwrap();

        // Round-trip: our own verifier accepts our derived proof.
        assert!(
            verify_derived_proof(&reveal, &pk).unwrap(),
            "round-trip derive→verify must hold"
        );

        // Structural match against the W3C disclosure-data vector (the BBS proof
        // bytes themselves are randomized, so we check the deterministic parts).
        let parsed =
            parse_derived_proof_value(reveal["proof"]["proofValue"].as_str().unwrap()).unwrap();
        let dd = json("derivedDisclosureData.json");

        let exp_label: BTreeMap<String, String> = dd["labelMap"]["value"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e[0].as_str().unwrap().to_string(),
                    e[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(parsed.label_map, exp_label, "derived label map");

        let usizes = |v: &Value| -> Vec<usize> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap() as usize)
                .collect()
        };
        assert_eq!(
            parsed.mandatory_indexes,
            usizes(&dd["mandatoryIndexes"]),
            "adjusted mandatory indexes"
        );
        assert_eq!(
            parsed.selective_indexes,
            usizes(&dd["adjSelectiveIndexes"]),
            "adjusted selective indexes"
        );
        assert_eq!(parsed.presentation_header, ph, "presentation header");
    }

    #[test]
    fn end_to_end_sign_derive_verify_round_trip() {
        // Full document-level vc-di-bbs round trip with a fresh HMAC key and
        // arbitrary mandatory/selective pointers (not the vector's), exercising
        // issuer → holder → verifier entirely through our own code.
        let km = json("BBSKeyMaterial.json");
        let sk = bbs::SecretKey::from_bytes(
            &hex_decode(km["privateKeyHex"].as_str().unwrap())
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let pk = bbs::PublicKey::from_bytes(
            &hex_decode(km["publicKeyHex"].as_str().unwrap())
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let hmac_key = [0x42u8; 32];

        let doc = json("windDoc.json");
        let mandatory = ["/issuer", "/credentialSubject/sailNumber"];
        let base = sign_base_document(
            &doc,
            &mandatory,
            "did:key:zHolder#bbs",
            "2024-01-01T00:00:00Z",
            &sk,
            &pk,
            &hmac_key,
        )
        .unwrap();
        assert_eq!(base["proof"]["cryptosuite"], "bbs-2023");

        // Holder discloses one board selectively.
        let reveal =
            create_derived_proof(&base, &["/credentialSubject/boards/0"], b"nonce-xyz", &pk)
                .unwrap();

        // Verifier accepts; mandatory + disclosed present, others hidden.
        assert!(verify_derived_proof(&reveal, &pk).unwrap());
        let cs = &reveal["credentialSubject"];
        assert_eq!(cs["sailNumber"], "Earth101"); // mandatory
        assert!(
            cs["boards"].as_array().unwrap()[0]
                .get("boardName")
                .is_some()
        ); // disclosed
        assert!(
            cs.get("sails").is_none(),
            "undisclosed sails must be absent"
        );

        // Tampering with a disclosed claim fails.
        let mut bad = reveal.clone();
        bad["credentialSubject"]["sailNumber"] = Value::String("Mallory".into());
        assert!(!matches!(verify_derived_proof(&bad, &pk), Ok(true)));
    }

    /// Base document whose proof configuration carries `expires`, signed the
    /// way [`sign_base_document`] signs, which has no `expires` parameter.
    fn sign_base_document_expiring(created: &str, expires: &str) -> (Value, bbs::PublicKey) {
        let (sk, pk) = bbs_keys();
        let doc = json("windDoc.json");
        let proof_config = serde_json::json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "bbs-2023",
            "created": created,
            "expires": expires,
            "verificationMethod": "did:key:zHolder#bbs",
            "proofPurpose": "assertionMethod",
            "@context": doc["@context"].clone(),
        });
        let mandatory = ["/issuer"];
        let proof_value =
            create_base_proof_value(&doc, &proof_config, &mandatory, &sk, &pk, &[0x42u8; 32])
                .unwrap();
        let mut proof = proof_config;
        let fields = proof.as_object_mut().unwrap();
        fields.remove("@context");
        fields.insert("proofValue".to_string(), Value::String(proof_value));
        let mut base = doc;
        base["proof"] = proof;
        (base, pk)
    }

    #[test]
    fn derived_proof_with_expires_verifies_until_it_passes() {
        let (base, pk) =
            sign_base_document_expiring("2024-01-01T00:00:00Z", "2999-01-01T00:00:00Z");
        let reveal =
            create_derived_proof(&base, &["/credentialSubject/sailNumber"], b"ph", &pk).unwrap();
        assert_eq!(reveal["proof"]["expires"], "2999-01-01T00:00:00Z");
        assert!(verify_derived_proof(&reveal, &pk).unwrap());

        // `expires` is in the hashed proof configuration.
        let mut later = reveal.clone();
        later["proof"]["expires"] = Value::String("2999-06-01T00:00:00Z".into());
        assert!(!matches!(verify_derived_proof(&later, &pk), Ok(true)));

        let (base, pk) =
            sign_base_document_expiring("2000-01-01T00:00:00Z", "2001-01-01T00:00:00+02:00");
        let reveal =
            create_derived_proof(&base, &["/credentialSubject/sailNumber"], b"ph", &pk).unwrap();
        assert!(matches!(
            verify_derived_proof(&reveal, &pk),
            Err(DataIntegrityError::ProofExpired { .. })
        ));

        let mut malformed = reveal.clone();
        malformed["proof"]["expires"] = Value::String("2999-02-30T00:00:00Z".into());
        assert!(matches!(
            verify_derived_proof(&malformed, &pk),
            Err(DataIntegrityError::MalformedProof(_))
        ));
        malformed["proof"]["expires"] = serde_json::json!(4102444800u64);
        assert!(matches!(
            verify_derived_proof(&malformed, &pk),
            Err(DataIntegrityError::MalformedProof(_))
        ));
    }

    /// The expiry check runs on the proof configuration before any BBS work,
    /// so a pseudonym presentation carrying a passed `expires` is refused as
    /// expired rather than as an invalid signature.
    #[test]
    fn pseudonym_derived_proof_with_passed_expires_is_refused() {
        let pk = pseudonym_pk();
        let prover_nym = hex_decode(
            json("pseudonym/proverNym.json")["proverNymHex"]
                .as_str()
                .unwrap(),
        );
        let secret_prover_blind = hex_decode(
            json("pseudonym/commitmentInfo.json")["secretProverBlind"]
                .as_str()
                .unwrap(),
        );
        let mut reveal = create_pseudonym_derived_proof(
            &json("pseudonym/addSignedSDBase.json"),
            &[],
            b"test-ph",
            &pk,
            &prover_nym,
            &secret_prover_blind,
            VERIFIER_ID,
        )
        .unwrap();
        // The fixture's `created` is 2023-08-15T23:36:38Z.
        reveal["proof"]["expires"] = Value::String("2024-01-01T00:00:00Z".into());
        assert!(matches!(
            verify_pseudonym_derived_proof(&reveal, &pk, VERIFIER_ID),
            Err(DataIntegrityError::ProofExpired { .. })
        ));
    }

    // --- issue #381 soundness regression tests --------------------------------
    //
    // #381: a holder could change a credential attribute that was NOT defined by
    // the document's @context, re-derive a fresh proof, and have it verify — the
    // undefined term is dropped from the signed RDF yet remains readable in the
    // JSON. The fix enforces JSON-LD safe-mode expansion on every sign/derive/
    // verify path. These tests encode the threat model directly.

    fn bbs_keys() -> (bbs::SecretKey, bbs::PublicKey) {
        let km = json("BBSKeyMaterial.json");
        let sk = bbs::SecretKey::from_bytes(
            &hex_decode(km["privateKeyHex"].as_str().unwrap())
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let pk = bbs::PublicKey::from_bytes(
            &hex_decode(km["publicKeyHex"].as_str().unwrap())
                .try_into()
                .unwrap(),
        )
        .unwrap();
        (sk, pk)
    }

    /// (B) Coverage/completeness: the issuer must REFUSE to sign a credential
    /// carrying a claim (`memberLevel`) that the bare `credentials/v2` context
    /// does not define — otherwise the claim is signed by nobody yet travels in
    /// the JSON. This is the exact document from issue #381.
    #[test]
    fn issue_381_unmapped_claim_rejected_at_issuance() {
        let sk = bbs::keygen(b"key-material-at-least-32-bytes!!", b"").unwrap();
        let pk = bbs::sk_to_pk(&sk);
        let did = affinidi_crypto::bls12381::g2_pub_to_did_key(&pk.to_bytes());
        let vc = serde_json::json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "MembershipCredential"],
            "issuer": did,
            "credentialSubject": { "id": "did:key:zMember", "memberLevel": "gold" }
        });
        let mandatory = ["/@context", "/type", "/issuer", "/credentialSubject/id"];
        let r = sign_base_document(
            &vc,
            &mandatory,
            &format!("{did}#bbs-key-0"),
            "2020-01-01T00:00:00Z",
            &sk,
            &pk,
            b"32-byte-hmac-key-padding-xxxxxxx",
        );
        assert!(
            r.is_err(),
            "issuer must refuse to sign a VC with an undefined claim (memberLevel); got {r:?}"
        );
    }

    /// (B) Verifier-side defense in depth: a reveal document carrying a term not
    /// defined by its `@context` must be rejected, even before the BBS check —
    /// the term would be dropped from the verified RDF while remaining in the
    /// JSON. (The reference proof bytes are retained; safe-mode expansion trips
    /// first, so this exercises the verifier's safe-mode guard specifically.)
    #[test]
    fn issue_381_verifier_rejects_unmapped_term_in_reveal() {
        let (_sk, pk) = bbs_keys();
        let mut reveal = json("derivedRevealDocument.json");
        // A context with no catch-all @vocab — so the injected term is undefined.
        reveal["@context"] = serde_json::json!(["https://www.w3.org/ns/credentials/v2"]);
        reveal["credentialSubject"]["forgedAttribute"] = Value::String("anything".into());
        let r = verify_derived_proof(&reveal, &pk);
        assert!(
            r.is_err(),
            "verifier must reject a reveal document carrying an undefined term; got {r:?}"
        );
    }

    /// (A) Adversarial re-derivation harness — encodes the actual threat model:
    /// the holder owns the base credential and re-derives at will. For every leaf
    /// claim, tampering it in the base and deriving a FRESH proof must never
    /// verify. Uses `windDoc` (a `@vocab`-mapped document, so the claims ARE
    /// signed) to exercise the BBS message↔statement binding under re-derivation,
    /// not just the safe-mode guard.
    #[test]
    fn issue_381_adversarial_rederivation_rejects_single_field_tampers() {
        let (sk, pk) = bbs_keys();
        let hmac_key = [0x42u8; 32];
        let doc = json("windDoc.json");
        let mandatory = ["/issuer", "/credentialSubject/sailNumber"];
        let base = sign_base_document(
            &doc,
            &mandatory,
            "did:key:zHolder#bbs",
            "2024-01-01T00:00:00Z",
            &sk,
            &pk,
            &hmac_key,
        )
        .unwrap();

        // Control: an HONEST re-derivation of an untampered claim must verify, so
        // the harness is not vacuously passing because derivation always fails.
        let honest =
            create_derived_proof(&base, &["/credentialSubject/boards/0"], b"nonce", &pk).unwrap();
        assert!(
            verify_derived_proof(&honest, &pk).unwrap(),
            "control: honest re-derivation must verify"
        );

        // (pointer to tamper and disclose, forged value). Covers a mandatory
        // claim, non-mandatory strings, and a non-mandatory number.
        let cases: [(&str, Value); 4] = [
            ("/credentialSubject/sailNumber", serde_json::json!("FORGED")), // mandatory
            (
                "/credentialSubject/boards/0/boardName",
                serde_json::json!("FORGED"),
            ),
            ("/credentialSubject/boards/0/year", serde_json::json!(1999)),
            (
                "/credentialSubject/sails/0/sailName",
                serde_json::json!("FORGED"),
            ),
        ];
        for (ptr, forged) in cases {
            let mut tampered = base.clone();
            *tampered
                .pointer_mut(ptr)
                .unwrap_or_else(|| panic!("pointer {ptr} not present in base")) = forged.clone();

            // The holder re-derives a fresh proof disclosing the tampered claim.
            // Derivation itself refusing the tamper is also a safe outcome; only
            // a successful derive that then verifies is a soundness break.
            if let Ok(reveal) = create_derived_proof(&tampered, &[ptr], b"nonce", &pk) {
                assert!(
                    !matches!(verify_derived_proof(&reveal, &pk), Ok(true)),
                    "SOUNDNESS: forged {ptr} = {forged} re-derived and verified"
                );
            }
        }
    }

    fn w3c_reference_pk() -> bbs::PublicKey {
        let (_sk, pk) = bbs_keys();
        pk
    }

    fn at(text: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn derived_proof_presentation_header_is_checked_when_expected() {
        let (sk, pk) = bbs_keys();
        let base = sign_base_document(
            &json("windDoc.json"),
            &["/issuer"],
            "did:key:zHolder#bbs",
            "2024-01-01T00:00:00Z",
            &sk,
            &pk,
            &[0x42u8; 32],
        )
        .unwrap();
        let reveal =
            create_derived_proof(&base, &["/credentialSubject/sailNumber"], b"nonce-1", &pk)
                .unwrap();

        let expecting = |header: &[u8]| {
            DerivedProofVerifyOptions::new().with_expected_presentation_header(header)
        };
        assert!(verify_derived_proof_with(&reveal, &pk, &expecting(b"nonce-1")).unwrap());
        assert!(
            verify_derived_proof_with(&reveal, &pk, &DerivedProofVerifyOptions::new()).unwrap(),
            "no expected header: any header is accepted"
        );
        let others: [&[u8]; 4] = [b"nonce-2", b"nonce-", b"nonce-12", b""];
        for other in others {
            assert!(
                matches!(
                    verify_derived_proof_with(&reveal, &pk, &expecting(other)),
                    Err(DataIntegrityError::Conformance(_))
                ),
                "header {other:?} must be refused"
            );
        }
    }

    #[test]
    fn pseudonym_derived_proof_presentation_header_is_checked_when_expected() {
        let pk = pseudonym_pk();
        let reveal = create_pseudonym_derived_proof(
            &json("pseudonym/addSignedSDBase.json"),
            &[],
            b"test-ph",
            &pk,
            &hex_decode(
                json("pseudonym/proverNym.json")["proverNymHex"]
                    .as_str()
                    .unwrap(),
            ),
            &hex_decode(
                json("pseudonym/commitmentInfo.json")["secretProverBlind"]
                    .as_str()
                    .unwrap(),
            ),
            VERIFIER_ID,
        )
        .unwrap();

        let expecting = |header: &[u8]| {
            DerivedProofVerifyOptions::new().with_expected_presentation_header(header)
        };
        assert!(
            verify_pseudonym_derived_proof_with(&reveal, &pk, VERIFIER_ID, &expecting(b"test-ph"))
                .unwrap()
        );
        assert!(matches!(
            verify_pseudonym_derived_proof_with(&reveal, &pk, VERIFIER_ID, &expecting(b"other")),
            Err(DataIntegrityError::Conformance(_))
        ));
    }

    #[test]
    fn derived_proof_type_cryptosuite_and_members_are_checked() {
        let pk = w3c_reference_pk();
        let reference = json("derivedRevealDocument.json");
        let options = DerivedProofVerifyOptions::new();
        assert!(verify_derived_proof_with(&reference, &pk, &options).unwrap());

        let mut wrong_type = reference.clone();
        wrong_type["proof"]["type"] = Value::String("Ed25519Signature2020".into());
        assert!(matches!(
            verify_derived_proof_with(&wrong_type, &pk, &options),
            Err(DataIntegrityError::Conformance(_))
        ));
        assert!(matches!(
            verify_derived_proof(&wrong_type, &pk),
            Err(DataIntegrityError::Conformance(_))
        ));

        let mut wrong_suite = reference.clone();
        wrong_suite["proof"]["cryptosuite"] = Value::String("ecdsa-rdfc-2019".into());
        assert!(matches!(
            verify_derived_proof_with(&wrong_suite, &pk, &options),
            Err(DataIntegrityError::Conformance(_))
        ));

        for member in ["type", "cryptosuite"] {
            let mut missing = reference.clone();
            missing["proof"].as_object_mut().unwrap().remove(member);
            assert!(
                matches!(
                    verify_derived_proof_with(&missing, &pk, &options),
                    Err(DataIntegrityError::Conformance(_))
                ),
                "missing {member} must be refused"
            );
        }
        for member in ["verificationMethod", "proofPurpose"] {
            let mut missing = reference.clone();
            missing["proof"].as_object_mut().unwrap().remove(member);
            assert!(
                matches!(
                    verify_derived_proof_with(&missing, &pk, &options),
                    Err(DataIntegrityError::MalformedProof(_))
                ),
                "missing {member} must be refused"
            );
            let mut not_string = reference.clone();
            not_string["proof"][member] = serde_json::json!(7);
            assert!(matches!(
                verify_derived_proof_with(&not_string, &pk, &options),
                Err(DataIntegrityError::MalformedProof(_))
            ));
        }

        let mut pseudonym_wrong_type = json("pseudonym/derivedRevealDocument.json");
        pseudonym_wrong_type["proof"]["type"] = Value::String("Other".into());
        assert!(matches!(
            verify_pseudonym_derived_proof_with(
                &pseudonym_wrong_type,
                &pseudonym_pk(),
                VERIFIER_ID,
                &options
            ),
            Err(DataIntegrityError::Conformance(_))
        ));
    }

    #[test]
    fn derived_proof_verify_options_are_applied() {
        let pk = w3c_reference_pk();
        let reference = json("derivedRevealDocument.json");
        // The reference proof's `created` is 2023-08-15T23:36:38Z.
        let with = |verify: crate::VerifyOptions| {
            DerivedProofVerifyOptions::new().with_verify_options(verify)
        };

        let after = crate::VerifyOptions::new().with_verification_time(at("2024-01-01T00:00:00Z"));
        assert!(verify_derived_proof_with(&reference, &pk, &with(after)).unwrap());
        let before = crate::VerifyOptions::new().with_verification_time(at("2023-01-01T00:00:00Z"));
        assert!(matches!(
            verify_derived_proof_with(&reference, &pk, &with(before)),
            Err(DataIntegrityError::Conformance(_))
        ));

        let domain = crate::VerifyOptions::new().with_expected_domain("verifier.example");
        assert!(matches!(
            verify_derived_proof_with(&reference, &pk, &with(domain)),
            Err(DataIntegrityError::Conformance(_))
        ));
        let challenge = crate::VerifyOptions::new().with_expected_challenge("abc");
        assert!(matches!(
            verify_derived_proof_with(&reference, &pk, &with(challenge)),
            Err(DataIntegrityError::Conformance(_))
        ));

        let other_suites = crate::VerifyOptions::new()
            .with_allowed_suites(vec![crate::crypto_suites::CryptoSuite::EcdsaJcs2019]);
        assert!(matches!(
            verify_derived_proof_with(&reference, &pk, &with(other_suites)),
            Err(DataIntegrityError::Conformance(_))
        ));
        let bbs_allowed = crate::VerifyOptions::new()
            .with_allowed_suites(vec![crate::crypto_suites::CryptoSuite::Bbs2023]);
        assert!(verify_derived_proof_with(&reference, &pk, &with(bbs_allowed)).unwrap());

        // The reference document's @context holds an inline object, so no
        // list of IRIs matches it.
        let other_context = crate::VerifyOptions::new()
            .with_expected_context(vec!["https://www.w3.org/ns/credentials/v2".into()]);
        assert!(matches!(
            verify_derived_proof_with(&reference, &pk, &with(other_context)),
            Err(DataIntegrityError::Conformance(_))
        ));
    }

    #[test]
    fn expected_context_is_compared_with_the_document_context() {
        let proof = json("derivedRevealDocument.json")["proof"]
            .as_object()
            .unwrap()
            .clone();
        let expecting = |context: &[&str]| {
            DerivedProofVerifyOptions::new().with_verify_options(
                crate::VerifyOptions::new()
                    .with_expected_context(context.iter().map(|c| c.to_string()).collect()),
            )
        };
        let v2 = "https://www.w3.org/ns/credentials/v2";
        let other = "https://example.org/context";
        let list = serde_json::json!([v2, other]);
        let single = serde_json::json!(v2);

        let check = |context: Option<&Value>, expected: &[&str]| {
            check_derived_proof_config(&proof, context, b"", &expecting(expected))
        };
        assert!(check(Some(&list), &[v2, other]).is_ok());
        assert!(check(Some(&single), &[v2]).is_ok());
        for (context, expected) in [
            (Some(&list), &[other, v2][..]),
            (Some(&list), &[v2][..]),
            (Some(&single), &[v2, other][..]),
            (None, &[v2][..]),
        ] {
            assert!(
                matches!(
                    check(context, expected),
                    Err(DataIntegrityError::Conformance(_))
                ),
                "{context:?} against {expected:?}"
            );
        }
    }

    #[test]
    fn bytes_equal_compares_length_and_content() {
        assert!(bytes_equal(b"", b""));
        assert!(bytes_equal(b"abc", b"abc"));
        assert!(!bytes_equal(b"abc", b"abd"));
        assert!(!bytes_equal(b"abc", b"ab"));
        assert!(!bytes_equal(b"", b"a"));
    }

    fn hex_lower(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
