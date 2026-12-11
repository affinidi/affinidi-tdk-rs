//! Conformance KAT: the official **W3C `rdf-canon` (RDFC-1.0) test suite**.
//!
//! Each `testNNN-in.nq` is parsed to a dataset, canonicalized, and compared
//! byte-for-byte against the suite's expected `testNNN-rdfc10.nq`. The
//! SHA-256 cases are in `fixtures/rdfc10`; the single SHA-384 case
//! (`test075`), which the ML-DSA-65 cryptosuites need, is in
//! `fixtures/rdfc10-sha384` and runs under [`rdfc1::HashAlgorithm::Sha384`].
//!
//! Source: `w3c/rdf-canon` `tests/rdfc10/`.

use affinidi_rdf_encoding::{nquads, rdfc1};

/// Known-failing cases. Empty — the full 63-case `rdfc10` suite passes
/// byte-for-byte, including the "poison – evil" symmetric graphs
/// (`test044`-`046`) and the deep `t-graph` (`test054`). Kept as a hook so a
/// future regression can be quarantined explicitly rather than silently.
const KNOWN_FAILING: &[&str] = &[];

#[test]
fn rdfc10_official_w3c_suite() {
    let dir = format!("{}/tests/fixtures/rdfc10", env!("CARGO_MANIFEST_DIR"));

    let mut inputs: Vec<String> = std::fs::read_dir(&dir)
        .expect("fixtures dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with("-in.nq"))
        .collect();
    inputs.sort();
    assert!(!inputs.is_empty(), "no rdfc10 fixtures found in {dir}");

    let mut ran = 0usize;
    let mut skipped: Vec<&str> = Vec::new();
    let mut failures: Vec<String> = Vec::new();

    for in_name in &inputs {
        let test_id = in_name.trim_end_matches("-in.nq");
        if KNOWN_FAILING.contains(&test_id) {
            skipped.push(test_id);
            continue;
        }
        let input = std::fs::read_to_string(format!("{dir}/{in_name}")).unwrap();
        let expected = std::fs::read_to_string(format!("{dir}/{test_id}-rdfc10.nq")).unwrap();

        match nquads::parse(&input).and_then(|ds| rdfc1::canonicalize(&ds)) {
            Ok(got) if got == expected => ran += 1,
            Ok(got) => failures.push(format!(
                "{test_id}: MISMATCH\n--- got ---\n{got}--- expected ---\n{expected}"
            )),
            Err(e) => failures.push(format!("{test_id}: ERROR {e}")),
        }
    }

    eprintln!(
        "rdfc10 W3C suite: {ran} passed, {} skipped (known-hard: {:?})",
        skipped.len(),
        skipped
    );
    assert!(
        failures.is_empty(),
        "{} RDFC-1.0 conformance failure(s):\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

fn sha384_fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/rdfc10-sha384/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn canonicalize_sha384(input: &str) -> String {
    let dataset = nquads::parse(input).unwrap();
    let options = rdfc1::CanonicalizeOptions::default().with_hash(rdfc1::HashAlgorithm::Sha384);
    rdfc1::canonicalize_with_options(&dataset, &options)
        .unwrap()
        .0
}

/// The suite's one SHA-384 case, `test075` ("blank node - diamond (uses
/// SHA-384)", `hashAlgorithm: SHA384`), vendored apart from the SHA-256
/// cases above.
#[test]
fn rdfc10_official_w3c_suite_sha384_case() {
    let expected = sha384_fixture("test075-rdfc10.nq");
    assert_eq!(
        canonicalize_sha384(&sha384_fixture("test075-in.nq")),
        expected
    );
    // SHA-256 labels this dataset differently, so the hash really is used.
    let sha256 =
        rdfc1::canonicalize(&nquads::parse(&sha384_fixture("test075-in.nq")).unwrap()).unwrap();
    assert_ne!(sha256, expected);
}

/// W3C Quantum-Resistant Cryptosuites v1.0 test vectors: the same credential
/// canonicalized for the SHA-256 suites (`transform-rdfc-sha256.txt`) and for
/// the SHA-384 `mldsa65-rdfc-2024` (`transform-rdfc-sha384.txt`). Relabelling
/// the SHA-256 form under SHA-384 gives the SHA-384 form, byte for byte.
///
/// Source: `w3c/vc-di-quantum-resistant` `testVectors/commonAlgs/`.
#[test]
fn quantum_resistant_vectors_relabel_under_sha384() {
    let sha256 = sha384_fixture("transform-rdfc-sha256.txt");
    let sha384 = sha384_fixture("transform-rdfc-sha384.txt");
    assert_ne!(sha256, sha384);
    assert_eq!(canonicalize_sha384(&sha256), sha384);
    assert_eq!(
        rdfc1::canonicalize(&nquads::parse(&sha384).unwrap()).unwrap(),
        sha256
    );
}
