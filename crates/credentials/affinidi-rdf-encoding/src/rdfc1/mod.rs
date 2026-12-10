pub mod hash_first_degree;
pub mod hash_ndegree;
pub mod hash_related;
pub mod identifier_issuer;

use std::collections::{BTreeMap, HashMap};

use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::error::Result;
use crate::model::{BlankNode, Dataset, GraphLabel, Object, Quad, Subject};
use crate::nquads;

use hash_first_degree::{hash_first_degree_quads_with, hex_encode};
use identifier_issuer::IdentifierIssuer;

/// The hash function RDFC-1.0 uses to label blank nodes (RDFC-1.0 §4.4.3
/// lets it be chosen; SHA-256 is the default).
///
/// The choice changes the canonical labels whenever a dataset has blank
/// nodes, because labels are issued in hash order. A cryptosuite that names
/// SHA-384 (the W3C Quantum-Resistant Cryptosuites' ML-DSA-65 suites) must
/// canonicalize with it, or its canonical form differs from every other
/// implementation's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// SHA-256, the RDFC-1.0 default.
    #[default]
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl HashAlgorithm {
    /// The digest of `data`: 32 bytes for SHA-256, 48 for SHA-384, 64 for
    /// SHA-512.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    /// The digest length in bytes.
    pub fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// Canonicalize an RDF dataset using RDFC-1.0 and return the canonical N-Quads string.
///
/// Implements the W3C RDF Dataset Canonicalization algorithm (RDFC-1.0).
pub fn canonicalize(dataset: &Dataset) -> Result<String> {
    Ok(canonicalize_with_label_map(dataset)?.0)
}

/// Limits for one canonicalization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CanonicalizeOptions {
    /// The most Hash N-Degree Quads work (calls plus permutations examined)
    /// the whole canonicalization may do before it fails. Defaults to
    /// [`hash_ndegree::DEFAULT_MAX_NDEGREE_WORK`].
    pub max_ndegree_work: usize,
    /// The hash function that labels blank nodes. Defaults to SHA-256.
    pub hash: HashAlgorithm,
}

impl Default for CanonicalizeOptions {
    fn default() -> Self {
        Self {
            max_ndegree_work: hash_ndegree::DEFAULT_MAX_NDEGREE_WORK,
            hash: HashAlgorithm::default(),
        }
    }
}

impl CanonicalizeOptions {
    /// Set the Hash N-Degree Quads work limit.
    pub fn with_max_ndegree_work(mut self, max_ndegree_work: usize) -> Self {
        self.max_ndegree_work = max_ndegree_work;
        self
    }

    /// Set the hash function that labels blank nodes.
    pub fn with_hash(mut self, hash: HashAlgorithm) -> Self {
        self.hash = hash;
        self
    }
}

/// Canonicalize and also return the **label map** — `input blank-node id →
/// canonical c14n label` — needed by selective-disclosure schemes (vc-di-bbs /
/// vc-di-ecdsa) to correlate selected statements with canonical statements.
///
/// Uses the default [`CanonicalizeOptions`].
pub fn canonicalize_with_label_map(
    dataset: &Dataset,
) -> Result<(String, BTreeMap<String, String>)> {
    canonicalize_with_options(dataset, &CanonicalizeOptions::default())
}

/// [`canonicalize_with_label_map`] with explicit limits. The Hash N-Degree
/// Quads work limit covers the whole canonicalization, not each call.
pub fn canonicalize_with_options(
    dataset: &Dataset,
    options: &CanonicalizeOptions,
) -> Result<(String, BTreeMap<String, String>)> {
    // An RDF dataset is a SET of quads: deduplicate identical quads up front so
    // a duplicate in the input cannot perturb first-degree hashes or appear
    // twice in the canonical output. Identity is by serialized N-Quad form.
    let mut seen = std::collections::HashSet::new();
    let deduped: Vec<Quad> = dataset
        .quads()
        .iter()
        .filter(|q| seen.insert(nquads::serialize_quad(q)))
        .cloned()
        .collect();
    let quads = deduped.as_slice();

    // Step 1: Build blank_node_to_quads map
    let mut blank_node_to_quads: HashMap<String, Vec<&Quad>> = HashMap::new();
    for quad in quads {
        for bn_id in quad_blank_node_ids(quad) {
            blank_node_to_quads
                .entry(bn_id.to_string())
                .or_default()
                .push(quad);
        }
    }

    // If no blank nodes, just serialize and sort (empty label map).
    if blank_node_to_quads.is_empty() {
        return Ok((serialize_sorted(quads), BTreeMap::new()));
    }

    // Step 2: Compute first-degree hashes
    // Map: hash -> list of blank node IDs with that hash
    let mut hash_to_blank_nodes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (bn_id, bn_quads) in &blank_node_to_quads {
        let hash = hash_first_degree_quads_with(options.hash, bn_id, bn_quads);
        hash_to_blank_nodes
            .entry(hash)
            .or_default()
            .push(bn_id.clone());
    }

    // Build reverse map: blank_node_id -> first-degree hash (O(1) lookups)
    let blank_node_to_hash: HashMap<String, String> = hash_to_blank_nodes
        .iter()
        .flat_map(|(hash, bn_ids)| bn_ids.iter().map(move |id| (id.clone(), hash.clone())))
        .collect();

    // Step 3: Issue canonical IDs for unique first-degree hashes
    let mut canonical_issuer = IdentifierIssuer::new("c14n");
    // Process in sorted hash order (BTreeMap gives us this)
    for (hash, bn_ids) in &hash_to_blank_nodes {
        if bn_ids.len() == 1 {
            tracing::debug!(
                hash = %hash,
                blank_node = %bn_ids[0],
                "unique first-degree hash"
            );
            canonical_issuer.issue(&bn_ids[0]);
        }
    }

    // Step 4: Run N-degree algorithm for non-unique hashes
    let mut budget = hash_ndegree::WorkBudget::new(options.max_ndegree_work);
    for bn_ids in hash_to_blank_nodes.values() {
        if bn_ids.len() <= 1 {
            continue;
        }

        let mut hash_path_list: Vec<(String, IdentifierIssuer)> = Vec::new();

        for bn_id in bn_ids {
            if canonical_issuer.is_issued(bn_id) {
                continue;
            }

            let temp_issuer = IdentifierIssuer::new("b");
            let mut temp_issuer = temp_issuer;
            temp_issuer.issue(bn_id);

            let (hash, result_issuer) = hash_ndegree::hash_ndegree_quads_within(
                options.hash,
                bn_id,
                &blank_node_to_quads,
                &canonical_issuer,
                &temp_issuer,
                &blank_node_to_hash,
                &mut budget,
            )?;
            hash_path_list.push((hash, result_issuer));
        }

        // Sort by hash
        hash_path_list.sort_by(|a, b| a.0.cmp(&b.0));

        // Issue canonical identifiers in order
        for (_hash, result_issuer) in hash_path_list {
            for existing in result_issuer.issued_order() {
                canonical_issuer.issue(existing);
            }
        }
    }

    // Step 5: Relabel all blank nodes
    let relabeled: Vec<Quad> = quads
        .iter()
        .map(|q| relabel_quad(q, &canonical_issuer))
        .collect();

    // Step 6: Serialize and sort; return with the input→c14n label map.
    let label_map: BTreeMap<String, String> = canonical_issuer
        .issued_map()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Ok((serialize_sorted(&relabeled), label_map))
}

/// Canonicalize and return the SHA-256 hash of the canonical N-Quads.
pub fn canonicalize_and_hash(dataset: &Dataset) -> Result<[u8; 32]> {
    let canonical = canonicalize(dataset)?;
    let hash = Sha256::digest(canonical.as_bytes());
    Ok(hash.into())
}

/// Canonicalize with `hash` labelling blank nodes, and return the `hash`
/// digest of the canonical N-Quads: the RDFC half of a Data Integrity
/// cryptosuite whose hash is `hash`.
pub fn canonicalize_and_hash_with(dataset: &Dataset, hash: HashAlgorithm) -> Result<Vec<u8>> {
    let options = CanonicalizeOptions::default().with_hash(hash);
    let (canonical, _) = canonicalize_with_options(dataset, &options)?;
    Ok(hash.digest(canonical.as_bytes()))
}

/// Canonicalize and return the SHA-256 hash as a hex string.
pub fn canonicalize_and_hash_hex(dataset: &Dataset) -> Result<String> {
    let hash = canonicalize_and_hash(dataset)?;
    Ok(hex_encode(hash))
}

/// Serialize quads to N-Quads, sort lines, and join.
fn serialize_sorted(quads: &[Quad]) -> String {
    let mut lines: Vec<String> = quads
        .iter()
        .map(|q| {
            let mut line = nquads::serialize_quad(q);
            line.push('\n');
            line
        })
        .collect();
    lines.sort();
    lines.join("")
}

/// Collect all blank node IDs referenced by a quad (as references to avoid cloning).
fn quad_blank_node_ids(quad: &Quad) -> Vec<&str> {
    let mut ids = Vec::new();
    if let Subject::Blank(b) = &quad.subject {
        ids.push(b.id.as_str());
    }
    if let Object::Blank(b) = &quad.object {
        ids.push(b.id.as_str());
    }
    if let GraphLabel::Blank(b) = &quad.graph {
        ids.push(b.id.as_str());
    }
    ids
}

/// Relabel blank nodes in a quad using the canonical issuer.
fn relabel_quad(quad: &Quad, issuer: &IdentifierIssuer) -> Quad {
    let subject = match &quad.subject {
        Subject::Blank(b) => Subject::Blank(BlankNode::new(issuer.get(&b.id).unwrap_or(&b.id))),
        other => other.clone(),
    };

    let object = match &quad.object {
        Object::Blank(b) => Object::Blank(BlankNode::new(issuer.get(&b.id).unwrap_or(&b.id))),
        other => other.clone(),
    };

    let graph = match &quad.graph {
        GraphLabel::Blank(b) => {
            GraphLabel::Blank(BlankNode::new(issuer.get(&b.id).unwrap_or(&b.id)))
        }
        other => other.clone(),
    };

    Quad {
        subject,
        predicate: quad.predicate.clone(),
        object,
        graph,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;

    /// A tree of blank nodes that cannot be told apart: `fan_out` children
    /// per node, `depth` levels below the root.
    fn indistinguishable_tree(fan_out: usize, depth: usize) -> Dataset {
        fn grow(ds: &mut Dataset, parent: &str, fan_out: usize, depth: usize, next: &mut usize) {
            if depth == 0 {
                return;
            }
            for _ in 0..fan_out {
                let child = format!("n{next}");
                *next += 1;
                ds.add(Quad::new(
                    BlankNode::new(parent),
                    NamedNode::new("http://example.org/p"),
                    BlankNode::new(child.as_str()),
                    GraphLabel::Default,
                ));
                grow(ds, &child, fan_out, depth - 1, next);
            }
        }
        let mut ds = Dataset::new();
        let mut next = 1;
        grow(&mut ds, "n0", fan_out, depth, &mut next);
        ds
    }

    /// The limit is shared by every Hash N-Degree Quads call. Each call in
    /// this graph examines at most a few dozen permutations, yet together
    /// they exceed a limit of 1,000.
    #[test]
    fn work_limit_covers_the_whole_canonicalization() {
        let ds = indistinguishable_tree(5, 2);

        let limited = CanonicalizeOptions::default().with_max_ndegree_work(1_000);
        let err = canonicalize_with_options(&ds, &limited).unwrap_err();
        assert!(err.to_string().contains("work limit"), "{err}");

        let (canonical, labels) =
            canonicalize_with_options(&ds, &CanonicalizeOptions::default()).unwrap();
        assert_eq!(canonical.lines().count(), 30);
        assert_eq!(labels.len(), 31);
    }

    /// Seven children with seven children each needs several hundred
    /// thousand steps; the default limit stops it.
    #[test]
    fn default_work_limit_stops_a_deep_indistinguishable_graph() {
        let ds = indistinguishable_tree(7, 2);
        let err = canonicalize(&ds).unwrap_err();
        assert!(err.to_string().contains("work limit"), "{err}");
    }

    #[test]
    fn canonicalize_no_blank_nodes() {
        let mut ds = Dataset::new();
        ds.add(Quad::new(
            NamedNode::new("http://example.org/s2"),
            NamedNode::new("http://example.org/p"),
            NamedNode::new("http://example.org/o2"),
            GraphLabel::Default,
        ));
        ds.add(Quad::new(
            NamedNode::new("http://example.org/s1"),
            NamedNode::new("http://example.org/p"),
            NamedNode::new("http://example.org/o1"),
            GraphLabel::Default,
        ));

        let result = canonicalize(&ds).unwrap();
        // Lines should be sorted
        let lines: Vec<&str> = result.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0] < lines[1]);
    }

    #[test]
    fn canonicalize_single_blank_node() {
        let mut ds = Dataset::new();
        ds.add(Quad::new(
            BlankNode::new("b0"),
            NamedNode::new("http://example.org/p"),
            Literal::new("value"),
            GraphLabel::Default,
        ));

        let result = canonicalize(&ds).unwrap();
        assert!(result.contains("_:c14n0"));
        assert!(!result.contains("_:b0"));
    }

    #[test]
    fn canonicalize_deterministic() {
        // Same dataset with different blank node labels should produce same result
        let mut ds1 = Dataset::new();
        ds1.add(Quad::new(
            BlankNode::new("x"),
            NamedNode::new("http://example.org/p"),
            Literal::new("value"),
            GraphLabel::Default,
        ));

        let mut ds2 = Dataset::new();
        ds2.add(Quad::new(
            BlankNode::new("y"),
            NamedNode::new("http://example.org/p"),
            Literal::new("value"),
            GraphLabel::Default,
        ));

        let result1 = canonicalize(&ds1).unwrap();
        let result2 = canonicalize(&ds2).unwrap();
        assert_eq!(result1, result2);
    }

    #[test]
    fn canonicalize_multiple_blank_nodes() {
        let mut ds = Dataset::new();
        ds.add(Quad::new(
            BlankNode::new("b0"),
            NamedNode::new("http://example.org/name"),
            Literal::new("Alice"),
            GraphLabel::Default,
        ));
        ds.add(Quad::new(
            BlankNode::new("b1"),
            NamedNode::new("http://example.org/name"),
            Literal::new("Bob"),
            GraphLabel::Default,
        ));
        ds.add(Quad::new(
            BlankNode::new("b0"),
            NamedNode::new("http://example.org/knows"),
            BlankNode::new("b1"),
            GraphLabel::Default,
        ));

        let result = canonicalize(&ds).unwrap();
        // Should have c14n0 and c14n1
        assert!(result.contains("_:c14n0"));
        assert!(result.contains("_:c14n1"));
        assert!(!result.contains("_:b0"));
        assert!(!result.contains("_:b1"));
    }
}
