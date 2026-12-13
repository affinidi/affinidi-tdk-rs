use did_peer::DIDPeer;
const INPUTS: &[&str] = &[
    "did:peer:2", "did:peer:2é", "did:peer:2.", "did:peer:2..", "did:peer:2.é", "did:peer:2.Vé",
    "did:peer:2.V", "did:peer:2.E", "did:peer:2.S", "did:peer:2.Sé", "did:peer:2.S!!", "did:peer:2.Vz",
    "did:peer:2.V z", "did:peer:2.V%", "did:peer:2.V\u{0}", "did:peer:2.V#x", "did:peer:2.Vz6Mk[",
    "did:peer:0", "did:peer:0é", "did:peer:", "did:peer:é", "did:peer:2x", "did:peer:2 .Vz",
    "did:peer:2.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc.Vz6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V.SeyJ0IjoiZG0iLCJzIjoiaHR0cHM6Ly9leGFtcGxlLmNvbS9lbmRwb2ludCJ9",
];
/// A did:peer from an untrusted sender must resolve to an error, never a
/// panic (#1228).
#[tokio::test]
async fn hostile_dids_return_errors_not_panics() {
    let mut panicked = Vec::new();
    for did in INPUTS {
        let joined = tokio::spawn(async move {
            let _ = DIDPeer.resolve(did).await;
        })
        .await;
        if joined.is_err() {
            panicked.push(*did);
        }
    }
    assert!(panicked.is_empty(), "panicked on {panicked:?}");
}

/// The inputs from affinidi-tdk-rs#1228 are refused with an error.
#[tokio::test]
async fn did_peer_2_without_elements_is_an_error() {
    for did in ["did:peer:2", "did:peer:2é", "did:peer:2x.Vz"] {
        assert!(DIDPeer.resolve(did).await.is_err(), "{did}");
    }
}
