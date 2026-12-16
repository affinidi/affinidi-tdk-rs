//! JWS signing of the messages this crate sends, shared with the messaging
//! SDK so there is one key-type to `alg` mapping.

use affinidi_crypto::KeyType;
use affinidi_did_common::{Document, document::DocumentExt, scid};
use affinidi_messaging_didcomm::{error::DIDCommError, jws::sign};
use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
use tracing::debug;

use crate::errors::{DIDAuthError, Result};

/// A JWS over `payload` with `secret`, its `alg` fixed by the key type:
/// `EdDSA` (Ed25519), `ES256` (P-256), `ES256K` (secp256k1), and with the
/// `post-quantum` feature `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`.
///
/// Returns `None` when the key type cannot sign DIDComm messages (a
/// key-agreement key, say), so a caller can try the next key.
pub fn sign_jws(
    payload: &[u8],
    kid: &str,
    secret: &Secret,
) -> Option<std::result::Result<String, DIDCommError>> {
    // Borrowed, not copied, so no unzeroized copy of the key is left behind.
    let private: &[u8; 32] = secret.get_private_bytes().try_into().ok()?;
    let signer = match secret.get_key_type() {
        KeyType::Ed25519 => sign::JwsSigner::Ed25519 { kid, private },
        KeyType::P256 => sign::JwsSigner::P256 { kid, private },
        KeyType::Secp256k1 => sign::JwsSigner::Secp256k1 { kid, private },
        #[cfg(feature = "post-quantum")]
        KeyType::MlDsa44 => return Some(sign::sign_ml_dsa_44(payload, kid, private)),
        #[cfg(feature = "post-quantum")]
        KeyType::MlDsa65 => return Some(sign::sign_ml_dsa_65(payload, kid, private)),
        #[cfg(feature = "post-quantum")]
        KeyType::MlDsa87 => return Some(sign::sign_ml_dsa_87(payload, kid, private)),
        _ => return None,
    };
    Some(sign::sign_multi(payload, &[signer]))
}

/// Sign `payload` as `sender_did`, with the key `sign_by` names: a DID signs
/// with the first `authentication` key of `doc` this agent holds a secret for;
/// a DID URL signs with exactly that key. Only `authentication` keys sign: the
/// service verifies a login against that relationship alone.
///
/// The signer must be `sender_did`: the service accepts a signature only from
/// the message's sender. No usable signing secret is an error, never an
/// unsigned fallback.
///
/// Returns the JWS and the kid it names. The messaging SDK signs with this
/// too, so a login and a message follow one key-selection rule (DIDComm v2.1
/// "Message Signing": a verifier rejects a signature by a key that is not in
/// the `authentication` section of the sender's document).
pub async fn sign_as<S>(
    payload: &[u8],
    sign_by: &str,
    sender_did: &str,
    doc: &Document,
    secrets_resolver: &S,
) -> Result<(String, String)>
where
    S: SecretsResolver,
{
    let err = |reason: String| DIDAuthError::DIDComm(format!("signing the message: {reason}"));
    let (signer_did, fragment) = match sign_by.split_once('#') {
        Some((did, _)) => (did, Some(sign_by)),
        None => (sign_by, None),
    };
    let base = |did: &str| scid::strip_scid_src(did.split('#').next().unwrap_or(did)).into_owned();
    if base(signer_did) != base(sender_did) {
        return Err(err(format!("sign_by ({sign_by}) is not the sender")));
    }

    let mut kids = doc.find_authentication(None);
    // A reference may name another DID's key; only the sender's own sign.
    kids.retain(|kid| base(kid) == base(sender_did));
    if let Some(fragment) = fragment {
        kids.retain(|kid| scid::same_reference(kid, fragment));
    }
    for kid in kids {
        let Some(secret) = secrets_resolver.get_secret(kid).await else {
            continue;
        };
        // A did:scid signer's kid carries the `src` the service needs to
        // resolve it, as for the key-agreement `skid`.
        let jws_kid = match scid::scid_src(sender_did) {
            Some(src) => scid::with_scid_src(kid, src),
            None => kid.to_string(),
        };
        match sign_jws(payload, &jws_kid, &secret) {
            Some(jws) => {
                let jws = jws.map_err(|e| err(e.to_string()))?;
                return Ok((jws, jws_kid));
            }
            None => debug!("skipping signing key {kid}: unsupported key type"),
        }
    }
    Err(err(format!(
        "sign_by ({sign_by}) has no authentication key with a usable \
         signing secret"
    )))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    use affinidi_messaging_didcomm::{
        jwe::decrypt::{SenderKey, decrypt_bound},
        jws::verify::{SignerKey, VerifyKey, parse_jws_any_with_limits, verify_bound},
        message::Message,
    };
    use affinidi_secrets_resolver::SimpleSecretsResolver;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;
    use crate::DIDAuthentication;

    const ALICE: &str = "did:example:alice";
    const SERVICE: &str = "did:example:service";

    /// An in-process stand-in for the service: it answers the challenge and
    /// records the body of the response it is sent.
    async fn serve() -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let recorded = bodies.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut chunk = [0u8; 8192];
                let (head, body) = loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    request.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&request).into_owned();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(str::to_owned)
                            })
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if body.len() >= length || n == 0 {
                            break (head.to_owned(), body.to_owned());
                        }
                    } else if n == 0 {
                        break (String::new(), String::new());
                    }
                };
                let reply = if head.contains("/challenge") {
                    r#"{"sessionId":"s-1","data":{"challenge":"c-1"}}"#.to_string()
                } else {
                    recorded.lock().unwrap().push(body);
                    r#"{"sessionId":"s-1","data":{"access_token":"a","access_expires_at":4102444800,"refresh_token":"r","refresh_expires_at":4102444800}}"#.to_string()
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (url, bodies)
    }

    /// Where Alice's `#sign` key sits in her document.
    #[derive(Clone, Copy)]
    enum Place {
        Authentication,
        AssertionMethodOnly,
    }

    struct World {
        resolver: DIDCacheClient,
        service_ka: PrivateKeyAgreement,
        alice_ka_public: affinidi_crypto::jose::key_agreement::PublicKeyAgreement,
        bodies: Arc<Mutex<Vec<String>>>,
        alice_ka_secret: Secret,
    }

    /// Alice has a signing key `#sign` (`authentication`) and an X25519 key
    /// `#x` (`keyAgreement`); the service has a key `#x` and an `#auth`
    /// endpoint that is the in-process server.
    async fn world(signing: &Secret) -> World {
        world_with(signing, Place::Authentication).await
    }

    async fn world_with(signing: &Secret, place: Place) -> World {
        let (url, bodies) = serve().await;
        let alice_ka_secret = Secret::generate_x25519(Some(&format!("{ALICE}#x")), None).unwrap();
        let alice_ka =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, alice_ka_secret.get_private_bytes())
                .unwrap();
        let service_ka = PrivateKeyAgreement::generate(Curve::X25519);
        let ka_vm = |did: &str, ka: &PrivateKeyAgreement| {
            serde_json::json!({
                "id": format!("{did}#x"),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": ka.public_key().to_jwk(),
            })
        };
        let alice_doc: Document = serde_json::from_value(serde_json::json!({
            "id": ALICE,
            "verificationMethod": [
                ka_vm(ALICE, &alice_ka),
                {
                    "id": format!("{ALICE}#sign"),
                    "type": "Multikey",
                    "controller": ALICE,
                    "publicKeyMultibase": signing.get_public_multikey().unwrap(),
                },
            ],
            "authentication": match place {
                Place::Authentication => vec![format!("{ALICE}#sign")],
                Place::AssertionMethodOnly => vec![],
            },
            "assertionMethod": [format!("{ALICE}#sign")],
            "keyAgreement": [format!("{ALICE}#x")],
        }))
        .unwrap();
        let service_doc: Document = serde_json::from_value(serde_json::json!({
            "id": SERVICE,
            "verificationMethod": [ka_vm(SERVICE, &service_ka)],
            "keyAgreement": [format!("{SERVICE}#x")],
            "service": [{
                "id": format!("{SERVICE}#auth"),
                "type": "Authentication",
                "serviceEndpoint": url,
            }],
        }))
        .unwrap();
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        resolver.add_did_document(ALICE, alice_doc).await;
        resolver.add_did_document(SERVICE, service_doc).await;
        World {
            resolver,
            alice_ka_public: alice_ka.public_key(),
            service_ka,
            bodies,
            alice_ka_secret,
        }
    }

    /// Log in as Alice with `signer` set (or not), and open the envelope the
    /// service received.
    async fn login(world: &World, signing: &Secret, sign_by: Option<&str>) -> Result<Vec<u8>> {
        let mut signing = signing.clone();
        signing.id = format!("{ALICE}#sign");
        let secrets = SimpleSecretsResolver::new(&[signing, world.alice_ka_secret.clone()]).await;
        let mut auth = DIDAuthentication::new().with_sign_by(sign_by.map(str::to_owned));
        auth.authenticate(
            ALICE,
            SERVICE,
            &world.resolver,
            &secrets,
            &reqwest::Client::new(),
            1,
        )
        .await?;
        let jwe = world
            .bodies
            .lock()
            .unwrap()
            .pop()
            .expect("a login was sent");
        let sender_kid = format!("{ALICE}#x");
        let opened = decrypt_bound(
            &jwe,
            &format!("{SERVICE}#x"),
            &world.service_ka,
            Some(SenderKey::new(&sender_kid, &world.alice_ka_public)),
        )
        .unwrap();
        assert!(opened.authenticated);
        Ok(opened.plaintext)
    }

    fn challenge_of(message: &[u8]) -> String {
        let message = Message::from_json(message).unwrap();
        message.body["challenge"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn test_login_with_ed25519_signer_carries_eddsa_jws() {
        let signing = Secret::generate_ed25519(None, None);
        let world = world(&signing).await;
        let plaintext = login(&world, &signing, Some(ALICE)).await.unwrap();

        let jws = String::from_utf8(plaintext).unwrap();
        let parsed = parse_jws_any_with_limits(&jws, &Default::default()).unwrap();
        let [signature] = parsed.signatures.as_slice() else {
            panic!("expected one signature, got {}", parsed.signatures.len());
        };
        assert_eq!(signature.alg, "EdDSA");
        assert_eq!(
            signature.kid.as_deref(),
            Some(format!("{ALICE}#sign").as_str())
        );
        let public: [u8; 32] = signing.get_public_bytes().try_into().unwrap();
        let verified = verify_bound(
            &jws,
            SignerKey::new(&format!("{ALICE}#sign"), &VerifyKey::Ed25519(public)),
        )
        .unwrap();
        assert_eq!(challenge_of(&verified.payload), "c-1");
    }

    #[tokio::test]
    async fn test_login_with_did_url_signer_signs_with_that_key() {
        let signing = Secret::generate_ed25519(None, None);
        let world = world(&signing).await;
        let by_url = format!("{ALICE}#sign");
        let plaintext = login(&world, &signing, Some(&by_url)).await.unwrap();
        assert!(String::from_utf8(plaintext).unwrap().contains("signatures"));

        // A key the DID does not list as a signing key cannot sign.
        let wrong = format!("{ALICE}#x");
        let err = login(&world, &signing, Some(&wrong)).await.unwrap_err();
        assert!(matches!(err, DIDAuthError::DIDComm(_)), "{err:?}");
    }

    #[tokio::test]
    async fn test_login_without_signer_is_unsigned() {
        let signing = Secret::generate_ed25519(None, None);
        let world = world(&signing).await;
        let plaintext = login(&world, &signing, None).await.unwrap();

        // The envelope holds the message itself, no JWS around it.
        let value: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        assert!(value.get("signatures").is_none(), "{value}");
        assert_eq!(challenge_of(&plaintext), "c-1");
    }

    #[tokio::test]
    async fn test_login_signer_without_secret_errors_and_sends_nothing() {
        let signing = Secret::generate_ed25519(None, None);
        let world = world(&signing).await;
        // Only the key-agreement secret is held, not the signing one.
        let secrets =
            SimpleSecretsResolver::new(std::slice::from_ref(&world.alice_ka_secret)).await;
        let mut auth = DIDAuthentication::new().with_sign_by(Some(ALICE.to_owned()));
        let err = auth
            .authenticate(
                ALICE,
                SERVICE,
                &world.resolver,
                &secrets,
                &reqwest::Client::new(),
                1,
            )
            .await
            .unwrap_err();
        assert!(!err.is_retryable(), "{err:?}");
        match err {
            DIDAuthError::DIDComm(reason) => assert!(reason.contains("usable signing secret")),
            other => panic!("Expected DIDComm, got {other:?}"),
        }
        assert!(world.bodies.lock().unwrap().is_empty(), "nothing was sent");
    }

    #[tokio::test]
    async fn test_refresh_request_is_signed_only_when_asked() {
        let signing_secret = Secret::generate_ed25519(None, None);
        let world = world(&signing_secret).await;
        let mut signing = signing_secret.clone();
        signing.id = format!("{ALICE}#sign");
        let secrets = SimpleSecretsResolver::new(&[signing, world.alice_ka_secret.clone()]).await;
        let sender_kid = format!("{ALICE}#x");
        let signing_public: [u8; 32] = signing_secret.get_public_bytes().try_into().unwrap();

        for (sign_by, signed) in [(Some(ALICE.to_owned()), true), (None, false)] {
            let mut auth = DIDAuthentication::new().with_sign_by(sign_by);
            auth.tokens = Some(Default::default());
            let jwe = auth
                ._create_refresh_request(ALICE, SERVICE, &world.resolver, &secrets)
                .await
                .unwrap();
            let opened = decrypt_bound(
                &jwe,
                &format!("{SERVICE}#x"),
                &world.service_ka,
                Some(SenderKey::new(&sender_kid, &world.alice_ka_public)),
            )
            .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&opened.plaintext).unwrap();
            assert_eq!(value.get("signatures").is_some(), signed, "{value}");
            if signed {
                let jws = String::from_utf8(opened.plaintext).unwrap();
                let parsed = parse_jws_any_with_limits(&jws, &Default::default()).unwrap();
                assert_eq!(
                    parsed.signatures.first().map(|s| s.alg.as_str()),
                    Some("EdDSA")
                );
                let public: [u8; 32] = signing_public;
                let verified = verify_bound(
                    &jws,
                    SignerKey::new(&format!("{ALICE}#sign"), &VerifyKey::Ed25519(public)),
                )
                .unwrap();
                let message = Message::from_json(&verified.payload).unwrap();
                assert_eq!(
                    message.typ,
                    "https://affinidi.com/atm/1.0/authenticate/refresh"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_login_signer_in_assertion_method_only_is_refused() {
        let signing = Secret::generate_ed25519(None, None);
        let world = world_with(&signing, Place::AssertionMethodOnly).await;
        let err = login(&world, &signing, Some(ALICE)).await.unwrap_err();
        match err {
            DIDAuthError::DIDComm(reason) => assert!(reason.contains("authentication key")),
            other => panic!("Expected DIDComm, got {other:?}"),
        }
        assert!(world.bodies.lock().unwrap().is_empty(), "nothing was sent");
    }

    #[tokio::test]
    async fn test_login_signer_with_non_signing_key_errors() {
        // An X25519 key listed under `authentication` cannot sign.
        let not_signing = Secret::generate_x25519(None, None).unwrap();
        let world = world(&not_signing).await;
        let err = login(&world, &not_signing, Some(ALICE)).await.unwrap_err();
        match err {
            DIDAuthError::DIDComm(reason) => assert!(reason.contains("usable signing secret")),
            other => panic!("Expected DIDComm, got {other:?}"),
        }
        assert!(world.bodies.lock().unwrap().is_empty(), "nothing was sent");
    }

    #[tokio::test]
    async fn test_login_with_p256_and_secp256k1_signers_carry_their_alg() {
        for (signing, alg) in [
            (Secret::generate_p256(None, None).unwrap(), "ES256"),
            (Secret::generate_secp256k1(None, None).unwrap(), "ES256K"),
        ] {
            let world = world(&signing).await;
            let plaintext = login(&world, &signing, Some(ALICE)).await.unwrap();
            let jws = String::from_utf8(plaintext).unwrap();
            let parsed = parse_jws_any_with_limits(&jws, &Default::default()).unwrap();
            assert_eq!(parsed.signatures.first().map(|s| s.alg.as_str()), Some(alg));
            let public = signing.get_public_bytes().to_vec();
            let key = if alg == "ES256" {
                VerifyKey::P256(public)
            } else {
                VerifyKey::Secp256k1(public)
            };
            let verified = verify_bound(&jws, SignerKey::new(&format!("{ALICE}#sign"), &key))
                .unwrap_or_else(|e| panic!("{alg} did not verify: {e}"));
            assert_eq!(challenge_of(&verified.payload), "c-1");
        }
    }

    struct NoHandler;

    impl crate::CustomAuthHandler for NoHandler {
        fn authenticate<'a>(
            &'a self,
            _profile_did: &'a str,
            _endpoint_did: &'a str,
            _did_resolver: &'a DIDCacheClient,
            _client: &'a reqwest::Client,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<crate::AuthorizationTokens>> + Send + 'a>,
        > {
            Box::pin(async { panic!("the handler must not run when a signature is requested") })
        }
    }

    impl crate::CustomRefreshHandler for NoHandler {
        fn refresh<'a>(
            &'a self,
            _profile_did: &'a str,
            _endpoint_did: &'a str,
            _current_tokens: &'a crate::AuthorizationTokens,
            _did_resolver: &'a DIDCacheClient,
            _client: &'a reqwest::Client,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<crate::AuthorizationTokens>> + Send + 'a>,
        > {
            Box::pin(async { panic!("the handler must not run when a signature is requested") })
        }
    }

    #[tokio::test]
    async fn test_custom_handler_with_sign_by_errors_before_the_handler_runs() {
        let signing = Secret::generate_ed25519(None, None);
        let world = world(&signing).await;
        let secrets = SimpleSecretsResolver::new(&[]).await;
        let handlers = crate::CustomAuthHandlers::new()
            .with_auth_handler(Arc::new(NoHandler))
            .with_refresh_handler(Arc::new(NoHandler));
        let client = reqwest::Client::new();

        let mut auth = DIDAuthentication::new()
            .with_custom_handlers(Some(handlers.clone()))
            .with_sign_by(Some(ALICE.to_owned()));
        let err = auth
            .authenticate(ALICE, SERVICE, &world.resolver, &secrets, &client, 1)
            .await
            .unwrap_err();
        assert!(matches!(err, DIDAuthError::DIDComm(_)), "{err:?}");
        assert!(!err.is_retryable());
        assert!(!auth.authenticated && auth.tokens.is_none());

        // The refresh path: an access token due for refresh, a live refresh token.
        let mut auth = DIDAuthentication::new()
            .with_custom_handlers(Some(handlers))
            .with_sign_by(Some(ALICE.to_owned()));
        auth.tokens = Some(crate::AuthorizationTokens {
            access_token: "a".into(),
            access_expires_at: 1,
            refresh_token: "r".into(),
            refresh_expires_at: 4102444800,
        });
        let err = auth
            .refresh_tokens(ALICE, SERVICE, &world.resolver, &secrets, &client)
            .await
            .unwrap_err();
        assert!(matches!(err, DIDAuthError::DIDComm(_)), "{err:?}");
    }

    #[tokio::test]
    async fn test_login_signer_other_than_profile_errors() {
        let signing = Secret::generate_ed25519(None, None);
        let world = world(&signing).await;
        let err = login(&world, &signing, Some("did:example:mallory"))
            .await
            .unwrap_err();
        assert!(matches!(err, DIDAuthError::DIDComm(_)), "{err:?}");
        assert!(world.bodies.lock().unwrap().is_empty());
    }

    #[cfg(feature = "post-quantum")]
    #[tokio::test]
    async fn test_login_with_ml_dsa_87_signer_carries_ml_dsa_87_jws() {
        use affinidi_messaging_didcomm::jws::verify::{MlDsaParameterSet, verify_ml_dsa_bound};

        let signing = Secret::generate_ml_dsa_87(None, None);
        let world = world(&signing).await;
        let plaintext = login(&world, &signing, Some(ALICE)).await.unwrap();

        let jws = String::from_utf8(plaintext).unwrap();
        let parsed = parse_jws_any_with_limits(&jws, &Default::default()).unwrap();
        let [signature] = parsed.signatures.as_slice() else {
            panic!("expected one signature, got {}", parsed.signatures.len());
        };
        assert_eq!(signature.alg, "ML-DSA-87");
        let verified = verify_ml_dsa_bound(
            &jws,
            &format!("{ALICE}#sign"),
            MlDsaParameterSet::MlDsa87,
            signing.get_public_bytes(),
        )
        .unwrap();
        assert_eq!(challenge_of(&verified.payload), "c-1");
    }
}
