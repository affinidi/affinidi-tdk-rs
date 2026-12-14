//! Classical DIDComm v2.1 vs the opt-in hybrid post-quantum envelope.
//!
//! `cargo bench -p affinidi-messaging-didcomm --bench pq_vs_classical`
//!
//! Every pair measures the same message through the same code path, so the
//! difference is the post-quantum work alone:
//!
//! - anoncrypt: `ECDH-ES+A256KW` vs `ECDH-ES+MLKEM768+A256KW`
//! - authcrypt: `ECDH-1PU+A256KW` vs `ECDH-1PU+MLKEM768+A256KW`
//! - signing:   `EdDSA` vs `ML-DSA-65`
//!
//! All on X25519, with a ~1 KiB basicmessage, for 1 and 5 recipients.

use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
use affinidi_crypto::ml_kem::{MlKem768PrivateKey, MlKem768PublicKey};
use affinidi_messaging_didcomm::jwe::decrypt::{SenderKey, decrypt_bound, decrypt_bound_pq_for};
use affinidi_messaging_didcomm::jwe::encrypt::{self, PqRecipient};
use affinidi_messaging_didcomm::jws::sign;
use affinidi_messaging_didcomm::jws::verify::{
    SignerKey, VerifyKey, verify_bound, verify_ml_dsa_65_bound,
};
use affinidi_messaging_didcomm::message::Message;
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

const SENDER: &str = "did:example:alice#x25519";

struct Recipient {
    kid: String,
    pq_kid: String,
    ka: PrivateKeyAgreement,
    ka_pub: PublicKeyAgreement,
    pq: MlKem768PrivateKey,
    pq_pub: MlKem768PublicKey,
}

fn recipients(n: usize) -> Vec<Recipient> {
    (0..n)
        .map(|i| {
            let ka = PrivateKeyAgreement::generate(Curve::X25519);
            let pq = MlKem768PrivateKey::generate();
            Recipient {
                kid: format!("did:example:r{i}#x25519"),
                pq_kid: format!("did:example:r{i}#mlkem768"),
                ka_pub: ka.public_key(),
                pq_pub: pq.public_key(),
                ka,
                pq,
            }
        })
        .collect()
}

fn message() -> Vec<u8> {
    Message::new(
        "https://didcomm.org/basicmessage/2.0/message",
        serde_json::json!({ "content": "x".repeat(1024) }),
    )
    .from("did:example:alice")
    .to(vec!["did:example:r0".into()])
    .to_json()
    .unwrap()
}

fn classical(rs: &[Recipient]) -> Vec<(&str, &PublicKeyAgreement)> {
    rs.iter().map(|r| (r.kid.as_str(), &r.ka_pub)).collect()
}

fn hybrid<'a>(rs: &'a [Recipient]) -> Vec<PqRecipient<'a>> {
    rs.iter()
        .map(|r| PqRecipient {
            kid: &r.kid,
            public: &r.ka_pub,
            pq_kid: &r.pq_kid,
            pq_public: &r.pq_pub,
        })
        .collect()
}

fn bench_encryption(c: &mut Criterion) {
    let msg = message();
    let sender = PrivateKeyAgreement::generate(Curve::X25519);
    let sender_pub = sender.public_key();

    for n in [1usize, 5] {
        let rs = recipients(n);
        let (cl, pq) = (classical(&rs), hybrid(&rs));
        let r0 = &rs[0];

        let mut g = c.benchmark_group(format!("anoncrypt/{n}-recipient"));
        g.bench_function(BenchmarkId::new("pack", "classical"), |b| {
            b.iter(|| encrypt::anoncrypt(black_box(&msg), &cl).unwrap())
        });
        g.bench_function(BenchmarkId::new("pack", "pq-hybrid"), |b| {
            b.iter(|| encrypt::anoncrypt_pq_for(black_box(&msg), &pq).unwrap())
        });
        let cl_jwe = encrypt::anoncrypt(&msg, &cl).unwrap();
        let pq_jwe = encrypt::anoncrypt_pq_for(&msg, &pq).unwrap();
        g.bench_function(BenchmarkId::new("unpack", "classical"), |b| {
            b.iter(|| decrypt_bound(black_box(&cl_jwe), &r0.kid, &r0.ka, None).unwrap())
        });
        g.bench_function(BenchmarkId::new("unpack", "pq-hybrid"), |b| {
            b.iter(|| {
                decrypt_bound_pq_for(black_box(&pq_jwe), &r0.kid, &r0.ka, &r0.pq, None).unwrap()
            })
        });
        g.finish();

        let mut g = c.benchmark_group(format!("authcrypt/{n}-recipient"));
        g.bench_function(BenchmarkId::new("pack", "classical"), |b| {
            b.iter(|| encrypt::authcrypt(black_box(&msg), SENDER, &sender, &cl).unwrap())
        });
        g.bench_function(BenchmarkId::new("pack", "pq-hybrid"), |b| {
            b.iter(|| encrypt::authcrypt_pq_for(black_box(&msg), SENDER, &sender, &pq).unwrap())
        });
        let cl_jwe = encrypt::authcrypt(&msg, SENDER, &sender, &cl).unwrap();
        let pq_jwe = encrypt::authcrypt_pq_for(&msg, SENDER, &sender, &pq).unwrap();
        let sk = Some(SenderKey::new(SENDER, &sender_pub));
        g.bench_function(BenchmarkId::new("unpack", "classical"), |b| {
            b.iter(|| decrypt_bound(black_box(&cl_jwe), &r0.kid, &r0.ka, sk).unwrap())
        });
        g.bench_function(BenchmarkId::new("unpack", "pq-hybrid"), |b| {
            b.iter(|| {
                decrypt_bound_pq_for(black_box(&pq_jwe), &r0.kid, &r0.ka, &r0.pq, sk).unwrap()
            })
        });
        g.finish();
    }
}

fn bench_signing(c: &mut Criterion) {
    let msg = message();
    let ed = ed25519_dalek::SigningKey::generate(&mut rand_10::rng());
    let ed_key = VerifyKey::Ed25519(ed.verifying_key().to_bytes());
    let ml = affinidi_crypto::ml_dsa::generate_ml_dsa_65(None);
    let ml_seed: [u8; 32] = ml.private_bytes.as_slice().try_into().unwrap();
    const KID: &str = "did:example:alice#sig";

    let mut g = c.benchmark_group("signed");
    g.bench_function(BenchmarkId::new("sign", "EdDSA"), |b| {
        b.iter(|| sign::sign_ed25519(black_box(&msg), KID, &ed.to_bytes()).unwrap())
    });
    g.bench_function(BenchmarkId::new("sign", "ML-DSA-65"), |b| {
        b.iter(|| sign::sign_ml_dsa_65(black_box(&msg), KID, &ml_seed).unwrap())
    });
    let ed_jws = sign::sign_ed25519(&msg, KID, &ed.to_bytes()).unwrap();
    let ml_jws = sign::sign_ml_dsa_65(&msg, KID, &ml_seed).unwrap();
    g.bench_function(BenchmarkId::new("verify", "EdDSA"), |b| {
        b.iter(|| verify_bound(black_box(&ed_jws), SignerKey::new(KID, &ed_key)).unwrap())
    });
    g.bench_function(BenchmarkId::new("verify", "ML-DSA-65"), |b| {
        b.iter(|| verify_ml_dsa_65_bound(black_box(&ml_jws), KID, &ml.public_bytes).unwrap())
    });
    g.finish();
}

fn bench_keygen(c: &mut Criterion) {
    let mut g = c.benchmark_group("keygen");
    g.bench_function("X25519", |b| {
        b.iter(|| PrivateKeyAgreement::generate(Curve::X25519))
    });
    g.bench_function("ML-KEM-768", |b| b.iter(MlKem768PrivateKey::generate));
    g.finish();
}

criterion_group!(benches, bench_encryption, bench_signing, bench_keygen);
criterion_main!(benches);
