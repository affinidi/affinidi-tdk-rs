//! did:peer numalgo 4: a DID that is the hash of its own document.
//!
//! Per the did:peer method specification
//! (<https://identity.foundation/peer-did-method-spec/#method-4>):
//!
//! - the **encoded document** is the JSON input document, prefixed with the
//!   multicodec `json` code (`0x0200`, varint `0x80 0x04`), multibase
//!   base58btc (`z…`);
//! - the **hash** is the sha2-256 multihash (`0x12 0x20` + digest) of the
//!   encoded document's characters, multibase base58btc;
//! - the **short form** is `did:peer:4<hash>`, the **long form**
//!   `did:peer:4<hash>:<encoded document>`.
//!
//! Only the long form carries a document, so only the long form resolves
//! here, and only once its hash is checked against the document it carries:
//! a long form whose hash does not match is not a DID at all, and is refused
//! when it is parsed. A short form parses, and resolving it fails with
//! [`DIDError::PeerShortForm`], so a caller that holds the long form it came
//! from can tell that case from a malformed DID.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{DIDError, Document};

/// The multicodec `json` code (`0x0200`) as an unsigned varint.
const JSON_MULTICODEC: [u8; 2] = [0x80, 0x04];

/// The multihash header of a sha2-256 digest: code `0x12`, length 32.
const SHA2_256_MULTIHASH: [u8; 2] = [0x12, 0x20];

/// The longest encoded document accepted, in characters.
///
/// The document travels inside the DID, and base58 decoding is quadratic in
/// its length, so an unbounded long form would let any peer that can present
/// a DID spend this node's CPU. 16 KiB holds a document with a post-quantum
/// signing key and a hybrid encryption key (TSP Appendix A's `pq_alice` is
/// about 6.4 KiB) with room to spare.
pub const MAX_ENCODED_DOCUMENT_LEN: usize = 16 * 1024;

/// The longest hash segment a did:peer:4 can carry: a base58btc sha2-256
/// multihash is at most 48 characters with its multibase prefix.
pub const MAX_HASH_LEN: usize = 48;

/// The verification relationships whose entries are references or embedded
/// verification methods.
const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// A did:peer:4 method-specific id (after `did:peer:`), split into its hash
/// and, for the long form, its encoded document.
pub(crate) struct Peer4<'a> {
    pub(crate) hash: &'a str,
    pub(crate) document: Option<&'a str>,
}

/// Split and check a did:peer:4 method-specific id (`4<hash>[:<document>]`).
///
/// The hash must be a base58btc sha2-256 multihash. A long form's hash must
/// be the hash of the document it carries, and that document must decode to
/// a JSON object.
pub(crate) fn parse(identifier: &str) -> Result<Peer4<'_>, DIDError> {
    let rest = identifier.strip_prefix('4').ok_or_else(|| {
        DIDError::InvalidMethodSpecificId("did:peer:4 must start with '4'".into())
    })?;
    let (hash, document) = match rest.split_once(':') {
        Some((hash, document)) => (hash, Some(document)),
        None => (rest, None),
    };
    // A sha2-256 multihash is 34 bytes: at most 47 base58 characters plus the
    // multibase prefix. Bound the segment before decoding it, since base58
    // decoding costs grow with the square of the input.
    if hash.len() > MAX_HASH_LEN {
        return Err(DIDError::InvalidMethodSpecificId(format!(
            "did:peer:4 hash is longer than {MAX_HASH_LEN} characters"
        )));
    }
    let digest = affinidi_encoding::decode_base58btc(hash)
        .map_err(|e| DIDError::InvalidMethodSpecificId(format!("invalid did:peer:4 hash: {e}")))?;
    if digest.len() != 34 || digest[..2] != SHA2_256_MULTIHASH {
        return Err(DIDError::InvalidMethodSpecificId(
            "did:peer:4 hash is not a sha2-256 multihash".into(),
        ));
    }
    if let Some(document) = document {
        if document.len() > MAX_ENCODED_DOCUMENT_LEN {
            return Err(DIDError::InvalidMethodSpecificId(format!(
                "did:peer:4 document is longer than {MAX_ENCODED_DOCUMENT_LEN} characters"
            )));
        }
        // The hash is over the encoded document's characters, not the
        // decoded JSON (method 4, "Generating a did:peer:4").
        if Sha256::digest(document.as_bytes()).as_slice() != &digest[2..] {
            return Err(DIDError::InvalidMethodSpecificId(
                "did:peer:4 hash does not match its document".into(),
            ));
        }
        decode_document(document)?;
    }
    Ok(Peer4 { hash, document })
}

/// Decode an encoded did:peer:4 document to its JSON object.
fn decode_document(encoded: &str) -> Result<Map<String, Value>, DIDError> {
    let bytes = affinidi_encoding::decode_base58btc(encoded).map_err(|e| {
        DIDError::InvalidMethodSpecificId(format!("invalid did:peer:4 document: {e}"))
    })?;
    let json = bytes.strip_prefix(&JSON_MULTICODEC[..]).ok_or_else(|| {
        DIDError::InvalidMethodSpecificId("did:peer:4 document is not multicodec json".into())
    })?;
    match serde_json::from_slice(json) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(DIDError::InvalidMethodSpecificId(
            "did:peer:4 document is not a JSON object".into(),
        )),
        Err(e) => Err(DIDError::InvalidMethodSpecificId(format!(
            "did:peer:4 document is not JSON: {e}"
        ))),
    }
}

/// Resolve a did:peer:4 whose method-specific id is `identifier`, under the
/// DID `did` (`did:peer:4…`, no path, query or fragment).
///
/// The long form resolves to its document, contextualised as method 4's
/// resolution describes: `id` is the long-form DID, `alsoKnownAs` lists the
/// short form, a verification method without a `controller` is controlled by
/// the DID, and each relative reference (`#key-1`) is made absolute against
/// the DID, since [`Document`] holds absolute URLs. The short form fails with
/// [`DIDError::PeerShortForm`].
pub(crate) fn resolve(did: &str, identifier: &str) -> Result<Document, DIDError> {
    let peer4 = parse(identifier)?;
    let short = format!("did:peer:4{}", peer4.hash);
    let Some(encoded) = peer4.document else {
        return Err(DIDError::PeerShortForm(short));
    };
    let mut doc = decode_document(encoded)?;

    let absolute = |value: &mut Value| {
        if let Value::String(s) = value
            && s.starts_with('#')
        {
            *s = format!("{did}{s}");
        }
    };
    let method = |vm: &mut Value| {
        if let Value::Object(vm) = vm {
            if let Some(id) = vm.get_mut("id") {
                absolute(id);
            }
            vm.entry("controller")
                .or_insert_with(|| Value::String(did.to_string()));
        }
    };

    if let Some(Value::Array(methods)) = doc.get_mut("verificationMethod") {
        methods.iter_mut().for_each(method);
    }
    for relationship in RELATIONSHIPS {
        if let Some(Value::Array(entries)) = doc.get_mut(relationship) {
            for entry in entries {
                match entry {
                    Value::String(_) => absolute(entry),
                    Value::Object(_) => method(entry),
                    _ => {}
                }
            }
        }
    }
    if let Some(Value::Array(services)) = doc.get_mut("service") {
        for service in services {
            if let Some(id) = service.get_mut("id") {
                absolute(id);
            }
        }
    }

    // The input document has no `id` (method 4): whatever it says, the
    // document is the DID's.
    doc.insert("id".into(), Value::String(did.to_string()));
    let aliases = doc
        .entry("alsoKnownAs")
        .or_insert_with(|| Value::Array(Vec::new()));
    match aliases {
        Value::Array(list) => {
            if !list.iter().any(|a| a.as_str() == Some(short.as_str())) {
                list.insert(0, Value::String(short));
            }
        }
        _ => {
            return Err(DIDError::ResolutionError(
                "did:peer:4 document's alsoKnownAs is not an array".into(),
            ));
        }
    }

    serde_json::from_value(Value::Object(doc))
        .map_err(|e| DIDError::ResolutionError(format!("invalid did:peer:4 document: {e}")))
}

#[cfg(test)]
mod tests {
    use super::parse;
    use crate::{DID, DIDError};

    /// `alice` of TSP Release 1.0 Appendix A: a long-form did:peer:4 with an
    /// Ed25519 authentication key, an X25519 key-agreement key and a `tsp`
    /// service.
    const ALICE_SHORT: &str = "did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq";
    const ALICE_LONG: &str = "did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq:z25NRJMKpQKwnUm6k9FbTSp1eqANorDtFimHW9nGdLSgAbN1UhsQANFAnhij8VXrrwnDDG5Rb7HGrYpBGZRy3EbgmxirqJi3WuNfiajavps6kAfnvk9ykxGqcxH4u7P2TJohfbvigGMTMGxAhqkU4JDkWYi1sBp266n8tzTzD3DfRUAMspuGDnE6KM7r55U1tmXkDtRRWy97BFdh9HKfA3CPhA3gFdwRRV45CP1kGiaYU2rfwYAncrd1vfsAsZS8CoqbDWBgm7wGQNBXkjE8SuhKA8zv64cwpvbjJZioW7tx6Jo986sMDshig678dSR8whhc1zq4ZeaeDzGB6SbUZrpXXpd4aHy5AQQF7fwmStceXXEsNa4zL8xAhTszp2yFhLF399Q83hTdka8gUWyyQ26LUFDXCUivSfPxFRyUZZEQEK54sZZFP44MQoC4dDRrDqd2tyKMjTkdxVTg1Tvk1k9CNRUoHzdrboeESKmmdN39Ms3xRCVTN7cU6qGFW7Uz9xqhCinaKpzgRLp6ZSvmX4NcCTbruQeb3vMvHvJLCkMghQp";

    #[test]
    fn long_form_resolves_to_its_contextualised_document() {
        let did: DID = ALICE_LONG.parse().expect("long form parses");
        let doc = did.method().resolve(&did).expect("long form resolves");

        assert_eq!(doc.id.as_str(), ALICE_LONG);
        assert_eq!(doc.also_known_as, vec![ALICE_SHORT.to_string()]);
        assert_eq!(doc.verification_method.len(), 2);
        let key_1 = format!("{ALICE_LONG}#key-1");
        assert_eq!(doc.verification_method[0].id.as_str(), key_1);
        assert_eq!(doc.verification_method[0].controller.as_str(), ALICE_LONG);
        let value = serde_json::to_value(&doc).unwrap();
        assert_eq!(value["authentication"][0], key_1);
        assert_eq!(value["keyAgreement"][0], format!("{ALICE_LONG}#key-2"));
        assert_eq!(value["service"][0]["id"], format!("{ALICE_LONG}#tsp"));
        assert_eq!(doc.service[0].type_, vec!["tsp".to_string()]);
        assert_eq!(value["service"][0]["serviceEndpoint"]["uri"], "tsp://");
    }

    #[test]
    fn an_overlong_hash_is_refused_before_it_is_decoded() {
        let long = format!("4z{}", "1".repeat(100_000));
        let error = parse(&long).err().expect("an overlong hash is refused");
        assert!(error.to_string().contains("longer than"), "{error}");
        let long_form = format!("{long}:z1");
        assert!(parse(&long_form).is_err());
    }

    #[test]
    fn short_form_parses_but_is_refused_with_its_own_error() {
        let did: DID = ALICE_SHORT.parse().expect("short form parses");
        assert_eq!(
            did.method().resolve(&did).expect_err("short form"),
            DIDError::PeerShortForm(ALICE_SHORT.to_string())
        );
    }

    #[test]
    fn a_long_form_whose_hash_does_not_match_is_not_a_did() {
        // Same document, another document's hash (bob's short form hash would
        // do; a single changed character of the document is simplest).
        let tampered = format!("{}x", &ALICE_LONG[..ALICE_LONG.len() - 1]);
        let err = tampered.parse::<DID>().expect_err("hash mismatch");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn a_hash_that_is_not_a_sha2_256_multihash_is_refused() {
        // A base58btc string that decodes, but not to `0x12 0x20` + 32 bytes.
        let err = "did:peer:4z6MkmxmKn3HK5yuyyxUKRdxzee72attgMjqZSYLZPxpGQHDy"
            .parse::<DID>()
            .expect_err("not a multihash");
        assert!(err.to_string().contains("multihash"), "{err}");
    }

    #[test]
    fn a_document_that_is_not_multicodec_json_is_refused() {
        use sha2::{Digest, Sha256};
        // Correctly hashed, but the document lacks the json multicodec.
        let encoded = affinidi_encoding::encode_base58btc(b"{\"a\":1}");
        let mut multihash = vec![0x12, 0x20];
        multihash.extend_from_slice(&Sha256::digest(encoded.as_bytes()));
        let did = format!(
            "did:peer:4{}:{encoded}",
            affinidi_encoding::encode_base58btc(&multihash)
        );
        let err = did.parse::<DID>().expect_err("not multicodec json");
        assert!(err.to_string().contains("multicodec json"), "{err}");
    }

    #[test]
    fn an_oversized_document_is_refused_before_it_is_decoded() {
        let did = format!(
            "{ALICE_SHORT}:z{}",
            "1".repeat(super::MAX_ENCODED_DOCUMENT_LEN)
        );
        let err = did.parse::<DID>().expect_err("too long");
        assert!(err.to_string().contains("longer than"), "{err}");
    }
}
