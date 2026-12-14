//! Wire size of classical vs hybrid post-quantum DIDComm envelopes.
//!
//! `cargo run -p affinidi-messaging-didcomm --example pq_sizes`
//!
//! Prints one JSON object per envelope kind: the serialized size in bytes for
//! the same ~1 KiB basicmessage, for 1 and 5 recipients.

use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
use affinidi_crypto::ml_kem::{MlKem768PrivateKey, MlKem1024PrivateKey};
use affinidi_messaging_didcomm::jwe::encrypt::{self, PqRecipient};
use affinidi_messaging_didcomm::jws::sign;
use affinidi_messaging_didcomm::message::Message;

fn main() {
    let msg = Message::new(
        "https://didcomm.org/basicmessage/2.0/message",
        serde_json::json!({ "content": "x".repeat(1024) }),
    )
    .from("did:example:alice")
    .to(vec!["did:example:r0".into()])
    .to_json()
    .unwrap();
    println!("{{\"plaintext\":{}}}", msg.len());

    let sender = PrivateKeyAgreement::generate(Curve::X25519);
    for n in [1usize, 5] {
        let ka: Vec<_> = (0..n)
            .map(|_| PrivateKeyAgreement::generate(Curve::X25519).public_key())
            .collect();
        let pq: Vec<_> = (0..n)
            .map(|_| MlKem768PrivateKey::generate().public_key())
            .collect();
        let pq1024: Vec<_> = (0..n)
            .map(|_| MlKem1024PrivateKey::generate().public_key())
            .collect();
        let kids: Vec<_> = (0..n).map(|i| format!("did:example:r{i}#x25519")).collect();
        let pq_kids: Vec<_> = (0..n)
            .map(|i| format!("did:example:r{i}#mlkem768"))
            .collect();
        let cl: Vec<_> = kids.iter().map(String::as_str).zip(ka.iter()).collect();
        let hy: Vec<_> = (0..n)
            .map(|i| PqRecipient {
                kid: &kids[i],
                public: &ka[i],
                pq_kid: &pq_kids[i],
                pq_public: &pq[i],
            })
            .collect();
        let hy1024: Vec<_> = (0..n)
            .map(|i| PqRecipient {
                kid: &kids[i],
                public: &ka[i],
                pq_kid: &pq_kids[i],
                pq_public: &pq1024[i],
            })
            .collect();

        let sizes = [
            (
                "anoncrypt",
                "classical",
                encrypt::anoncrypt(&msg, &cl).unwrap().len(),
            ),
            (
                "anoncrypt",
                "pq-hybrid",
                encrypt::anoncrypt_pq_for(&msg, &hy).unwrap().len(),
            ),
            (
                "anoncrypt",
                "pq-hybrid-1024",
                encrypt::anoncrypt_pq_for(&msg, &hy1024).unwrap().len(),
            ),
            (
                "authcrypt",
                "classical",
                encrypt::authcrypt(&msg, "did:example:alice#x25519", &sender, &cl)
                    .unwrap()
                    .len(),
            ),
            (
                "authcrypt",
                "pq-hybrid",
                encrypt::authcrypt_pq_for(&msg, "did:example:alice#x25519", &sender, &hy)
                    .unwrap()
                    .len(),
            ),
            (
                "authcrypt",
                "pq-hybrid-1024",
                encrypt::authcrypt_pq_for(&msg, "did:example:alice#x25519", &sender, &hy1024)
                    .unwrap()
                    .len(),
            ),
        ];
        for (mode, kind, bytes) in sizes {
            println!(
                "{{\"mode\":\"{mode}\",\"recipients\":{n},\"kind\":\"{kind}\",\"bytes\":{bytes}}}"
            );
        }
    }

    let ed = ed25519_dalek::SigningKey::generate(&mut rand_10::rng());
    let ml = affinidi_crypto::ml_dsa::generate_ml_dsa_65(None);
    let seed: [u8; 32] = ml.private_bytes.as_slice().try_into().unwrap();
    let ed_jws = sign::sign_ed25519(&msg, "did:example:alice#sig", &ed.to_bytes()).unwrap();
    let ml_jws = sign::sign_ml_dsa_65(&msg, "did:example:alice#sig", &seed).unwrap();
    println!(
        "{{\"mode\":\"signed\",\"kind\":\"EdDSA\",\"bytes\":{}}}",
        ed_jws.len()
    );
    println!(
        "{{\"mode\":\"signed\",\"kind\":\"ML-DSA-65\",\"bytes\":{}}}",
        ml_jws.len()
    );
}
