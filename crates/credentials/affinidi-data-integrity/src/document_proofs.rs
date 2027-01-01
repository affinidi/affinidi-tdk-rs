//! The `proof` member of a document someone else sent.

use serde_json::Value;

use crate::{DataIntegrityError, DataIntegrityProof};

/// The most proofs a document may carry ([`document_proofs`]).
pub const MAX_DOCUMENT_PROOFS: usize = 8;

/// The proofs in `proof`, the value of a document's `proof` member: one object,
/// or an array of them.
///
/// An array of more than [`MAX_DOCUMENT_PROOFS`] is refused before any of them
/// is looked at. [`verify_multi`](crate::verify_multi) has no limit of its own.
///
/// # Errors
/// [`DataIntegrityError::MalformedProof`] when there are too many, or one is not
/// a Data Integrity proof.
pub fn document_proofs(proof: &Value) -> Result<Vec<DataIntegrityProof>, DataIntegrityError> {
    let proofs = match proof {
        Value::Array(proofs) => proofs.as_slice(),
        one => std::slice::from_ref(one),
    };
    if proofs.len() > MAX_DOCUMENT_PROOFS {
        return Err(DataIntegrityError::MalformedProof(format!(
            "{} proofs, more than the limit of {MAX_DOCUMENT_PROOFS}",
            proofs.len()
        )));
    }
    proofs
        .iter()
        .map(|proof| {
            serde_json::from_value(proof.clone())
                .map_err(|e| DataIntegrityError::MalformedProof(e.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn as_many_proofs_as_the_limit_and_no_more() {
        let proof = json!({
            "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": "did:web:a.example#k", "proofPurpose": "assertionMethod",
            "proofValue": "z1"
        });
        assert_eq!(document_proofs(&proof).unwrap().len(), 1);
        let many = |n: usize| document_proofs(&json!(vec![proof.clone(); n]));
        assert_eq!(many(MAX_DOCUMENT_PROOFS).unwrap().len(), 8);
        let err = many(MAX_DOCUMENT_PROOFS + 1).unwrap_err().to_string();
        assert!(err.contains("limit of 8"), "{err}");
        assert!(document_proofs(&json!([])).unwrap().is_empty());
        assert!(document_proofs(&json!("z1")).is_err());
    }
}
