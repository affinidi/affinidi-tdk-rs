//! Documents that list as many keys as is allowed, and one more.

use std::time::{Duration, Instant};

use affinidi_did_common::{
    Document, DocumentError, crypto_posture,
    key_limits::{
        DocumentKeys, LONG_KEY_CHARS, MAX_LISTED_KEYS, MAX_LISTED_LONG_KEYS,
        MAX_LONG_VERIFICATION_METHODS, MAX_VERIFICATION_METHODS,
    },
    posture::{CryptoPosture, PostureGap},
};
use affinidi_encoding::{
    MAX_MULTIKEY_LEN, ML_DSA_65_PUB, ML_KEM_1024_PUB, X25519_PUB, encode_multikey,
};
use serde_json::{Value, json};

const DID: &str = "did:web:keys.example";
const LISTS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

fn method(id: usize, key: &str) -> Value {
    json!({"id": format!("{DID}#k{id}"), "type": "Multikey", "controller": DID,
           "publicKeyMultibase": key})
}

fn short(id: usize) -> Value {
    method(id, &encode_multikey(X25519_PUB, &[(id % 251) as u8; 32]))
}

fn long(id: usize) -> Value {
    method(
        id,
        &encode_multikey(ML_KEM_1024_PUB, &[(id % 251) as u8; 1568]),
    )
}

/// `entries` methods, the first `long_ones` with a long key.
fn methods(entries: usize, long_ones: usize) -> Vec<Value> {
    (0..entries)
        .map(|i| if i < long_ones { long(i) } else { short(i) })
        .collect()
}

/// A key as long as the decoder takes.
fn longest(id: usize) -> Value {
    method(id, &("z".to_string() + &"z".repeat(MAX_MULTIKEY_LEN - 1)))
}

fn reference(id: usize) -> Value {
    json!(format!("{DID}#k{id}"))
}

fn document(methods: Vec<Value>, list: &str, entries: Vec<Value>) -> Document {
    let mut doc = json!({"id": DID, "verificationMethod": methods});
    doc[list] = json!(entries);
    serde_json::from_value(doc).unwrap()
}

#[test]
fn each_list_takes_as_many_keys_as_the_limit_and_no_more() {
    for list in LISTS {
        let with = |entries: usize, long_ones: usize| {
            document(
                methods(entries, long_ones),
                list,
                (0..entries).map(reference).collect(),
            )
        };
        with(MAX_LISTED_KEYS, MAX_LISTED_LONG_KEYS)
            .check_key_limits()
            .unwrap();
        let err = with(65, 0).check_key_limits().unwrap_err();
        assert!(
            matches!(err, DocumentError::TooManyKeys { name, entries: 65, max: 64 } if name == list)
        );
        assert!(err.to_string().contains("64") && err.to_string().contains(list));
        let err = with(9, 9).check_key_limits().unwrap_err();
        assert!(
            matches!(err, DocumentError::TooManyLongKeys { name, entries: 9, max: 8 } if name == list)
        );
        assert!(err.to_string().contains("limit of 8") && err.to_string().contains(list));
    }
}

#[test]
fn an_entry_listed_twice_counts_twice() {
    let times = |n: usize, key: Value| document(vec![key], "keyAgreement", vec![reference(0); n]);
    times(64, short(0)).check_key_limits().unwrap();
    assert!(times(65, short(0)).check_key_limits().is_err());
    times(8, long(0)).check_key_limits().unwrap();
    assert!(times(9, long(0)).check_key_limits().is_err());
}

#[test]
fn embedded_methods_and_relative_references_count_too() {
    let embedded = |n: usize| document(vec![], "authentication", (0..n).map(long).collect());
    embedded(8).check_key_limits().unwrap();
    assert!(embedded(9).check_key_limits().is_err());
    let relative = document(vec![long(0)], "authentication", vec![json!("#k0"); 9]);
    assert!(relative.check_key_limits().is_err());
}

#[test]
fn the_methods_have_a_limit_of_their_own() {
    let with = |entries, long_ones| document(methods(entries, long_ones), LISTS[0], vec![]);
    with(MAX_VERIFICATION_METHODS, MAX_LONG_VERIFICATION_METHODS)
        .check_key_limits()
        .unwrap();
    for over in [with(321, 0), with(41, 41)] {
        let err = over.check_key_limits().unwrap_err().to_string();
        assert!(err.contains("verificationMethod"), "{err}");
    }
}

#[test]
fn a_key_is_long_above_the_limit_only() {
    let of = |chars: usize| {
        let key = "z".to_string() + &"2".repeat(chars - 1);
        document(vec![method(0, &key)], "keyAgreement", vec![reference(0); 9])
    };
    of(LONG_KEY_CHARS).check_key_limits().unwrap();
    assert!(of(LONG_KEY_CHARS + 1).check_key_limits().is_err());
}

#[test]
fn a_key_is_decoded_once() {
    let doc = document(methods(2, 1), "keyAgreement", vec![reference(0); 8]);
    let keys = DocumentKeys::new(&doc).unwrap();
    let read: Vec<_> = keys
        .listed(&doc.key_agreement)
        .map(|(_, key)| key)
        .collect();
    assert_eq!(read.len(), 8);
    assert!(read.iter().all(|key| std::rc::Rc::ptr_eq(key, &read[0])));
}

fn posture_of(declared: &str, entries: usize) -> affinidi_did_common::PostureReport {
    let key = method(0, &encode_multikey(ML_DSA_65_PUB, &[7; 1952]));
    let mut doc = json!({"id": DID, "verificationMethod": [key], "keyRoles": {},
                         "authentication": vec![reference(0); entries]});
    if !declared.is_empty() {
        doc["cryptoPosture"] = declared.into();
    }
    crypto_posture(&serde_json::from_value(doc).unwrap())
}

#[test]
fn a_pq_document_over_the_limit_does_not_read_as_classical() {
    assert_eq!(posture_of("pq", 8).effective, CryptoPosture::Pq);
    let over = posture_of("pq", 9);
    assert!(over.requires_pq());
    assert_eq!(over.declared, Some(CryptoPosture::Pq));
    assert!(!over.capabilities.signing);
    assert!(
        matches!(&over.gaps[..], [PostureGap::TooManyKeys(why)] if why.contains("authentication"))
    );
    assert_eq!(posture_of("hybrid", 9).effective, CryptoPosture::Hybrid);
    assert_eq!(posture_of("", 9).effective, CryptoPosture::Classical);
}

fn under_three_lists(entries: Vec<Value>, methods: Vec<Value>) -> Document {
    let mut doc = json!({"id": DID, "verificationMethod": methods, "cryptoPosture": "pq"});
    for name in &LISTS[..3] {
        doc[*name] = json!(entries);
    }
    serde_json::from_value(doc).unwrap()
}

/// About 1 MiB: one long key and as many references to it as fit, in three lists
/// or in `keyAgreement` alone, and as many different long keys as fit.
#[test]
fn a_large_document_is_refused_at_once() {
    for doc in [
        under_three_lists(vec![reference(0); 14_000], vec![longest(0)]),
        under_three_lists(
            (0..125).map(reference).collect(),
            (0..125).map(longest).collect(),
        ),
        document(vec![longest(0)], "keyAgreement", vec![reference(0); 38_000]),
    ] {
        let start = Instant::now();
        assert!(doc.check_key_limits().is_err());
        assert!(DocumentKeys::new(&doc).is_err());
        let gaps = crypto_posture(&doc).gaps;
        assert!(matches!(gaps[..], [PostureGap::TooManyKeys(_)]));
        #[cfg(feature = "key-agreement")]
        {
            use affinidi_did_common::{DocumentExt, key_negotiation::*};
            let kids = doc.find_key_agreement(None);
            let curves = &DEFAULT_CURVE_PREFERENCE;
            for err in [
                select_anoncrypt_key(&doc, &kids, curves).err(),
                negotiate_authcrypt(curves, &doc, &kids, curves).err(),
            ] {
                assert!(matches!(err, Some(KeyNegotiationError::InvalidMaterial(_))));
            }
            #[cfg(feature = "post-quantum")]
            assert!(select_pq_key(&doc, &kids).is_none());
        }
        let took = start.elapsed();
        println!("refused in {took:?}");
        assert!(took < Duration::from_secs(10), "{took:?}");
    }
}

/// The most work a document within the limits asks for: each list has 8 keys as
/// long as the decoder takes, and 56 others, all different.
#[test]
fn the_largest_document_allowed_is_read_fast() {
    let mut doc = json!({"id": DID, "cryptoPosture": "pq", "verificationMethod": []});
    for (list, name) in LISTS.iter().enumerate() {
        let ids = 64 * list..64 * (list + 1);
        for id in ids.clone() {
            let key = if id < 64 * list + 8 {
                longest(id)
            } else {
                point(id)
            };
            doc["verificationMethod"].as_array_mut().unwrap().push(key);
        }
        doc[*name] = json!(ids.map(reference).collect::<Vec<_>>());
    }
    let doc: Document = serde_json::from_value(doc).unwrap();
    let time = |name: &str, read: &dyn Fn()| {
        let began = Instant::now();
        read();
        let took = began.elapsed();
        println!("allowed: {name} {took:?}");
        assert!(took < Duration::from_secs(10), "{name}: {took:?}");
    };
    time("check", &|| doc.check_key_limits().unwrap());
    time("posture", &|| drop(crypto_posture(&doc)));
    time("every method", &|| {
        for vm in &doc.verification_method {
            let _ = vm.decode_public_key();
        }
    });
    #[cfg(feature = "key-agreement")]
    time("key negotiation", &|| {
        use affinidi_did_common::{DocumentExt, key_negotiation::*};
        let kids = doc.find_key_agreement(None);
        drop(select_anoncrypt_key(&doc, &kids, &DEFAULT_CURVE_PREFERENCE));
    });
}

/// A point on the largest curve.
fn point(id: usize) -> Value {
    use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
    let key = PrivateKeyAgreement::generate(Curve::P521).public_key();
    method(
        id,
        &encode_multikey(affinidi_encoding::P521_PUB, &key.to_public_bytes()),
    )
}
