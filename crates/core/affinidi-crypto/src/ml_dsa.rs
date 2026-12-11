//! ML-DSA (FIPS 204) key operations.
//!
//! Private key material is stored as the 32-byte seed `xi`; the expanded
//! signing key is derived on demand via `SigningKey::<P>::from_seed`.
//! Public key material is the FIPS 204 encoded verifying key.

use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{B32, MlDsa44, MlDsa65, MlDsa87, Signature, SigningKey};
use rand_10::{RngExt, SeedableRng};

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};

use crate::{AkpParams, CryptoError, JWK, KeyType, Params, error::Result};

/// Generated ML-DSA key pair. `private_bytes` is always the 32-byte seed.
#[derive(Clone)]
pub struct KeyPair {
    pub key_type: KeyType,
    pub private_bytes: Vec<u8>,
    pub public_bytes: Vec<u8>,
}

key_pair_hygiene!();

fn random_seed() -> [u8; 32] {
    // Seed a CSPRNG directly from the OS (no thread-local RNG) — key seeds must
    // come from a cryptographically secure source.
    let mut rng = rand_10::rngs::StdRng::try_from_rng(&mut rand_10::rngs::SysRng)
        .expect("OS entropy unavailable while seeding key RNG");
    let mut s = [0u8; 32];
    rng.fill(&mut s);
    s
}

fn seed_from(seed: Option<&[u8; 32]>) -> B32 {
    match seed {
        Some(s) => B32::from(*s),
        None => B32::from(random_seed()),
    }
}

/// Generates an ML-DSA-44 key pair, optionally from a 32-byte seed.
pub fn generate_ml_dsa_44(seed: Option<&[u8; 32]>) -> KeyPair {
    let xi = seed_from(seed);
    let sk = SigningKey::<MlDsa44>::from_seed(&xi);
    let vk_bytes: &[u8] = &sk.verifying_key().encode();
    // The returned key pair wipes `private_bytes` on drop; `into_parts()`
    // moves it out without a copy. `xi` itself is zeroized on drop via the
    // ml-dsa `zeroize` feature.
    KeyPair {
        key_type: KeyType::MlDsa44,
        private_bytes: AsRef::<[u8]>::as_ref(&xi).to_vec(),
        public_bytes: vk_bytes.to_vec(),
    }
}

/// Generates an ML-DSA-65 key pair, optionally from a 32-byte seed.
pub fn generate_ml_dsa_65(seed: Option<&[u8; 32]>) -> KeyPair {
    let xi = seed_from(seed);
    let sk = SigningKey::<MlDsa65>::from_seed(&xi);
    let vk_bytes: &[u8] = &sk.verifying_key().encode();
    KeyPair {
        key_type: KeyType::MlDsa65,
        private_bytes: AsRef::<[u8]>::as_ref(&xi).to_vec(),
        public_bytes: vk_bytes.to_vec(),
    }
}

/// Generates an ML-DSA-87 key pair, optionally from a 32-byte seed.
pub fn generate_ml_dsa_87(seed: Option<&[u8; 32]>) -> KeyPair {
    let xi = seed_from(seed);
    let sk = SigningKey::<MlDsa87>::from_seed(&xi);
    let vk_bytes: &[u8] = &sk.verifying_key().encode();
    KeyPair {
        key_type: KeyType::MlDsa87,
        private_bytes: AsRef::<[u8]>::as_ref(&xi).to_vec(),
        public_bytes: vk_bytes.to_vec(),
    }
}

fn seed_to_b32(seed: &[u8]) -> Result<B32> {
    if seed.len() != 32 {
        return Err(CryptoError::Decoding(format!(
            "Invalid ML-DSA seed length: expected 32, got {}",
            seed.len()
        )));
    }
    // Stack-local copy is wiped on scope exit via Zeroizing; the final
    // `B32` returned from ml-dsa is also zeroized on drop thanks to the
    // `zeroize` feature we enable in affinidi-crypto's Cargo.toml.
    let mut arr: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(seed);
    Ok(B32::from(*arr))
}

/// Pre-expanded ML-DSA signing key.
///
/// Calling `sign_ml_dsa_44(seed, msg)` re-expands the matrix `A_hat` on
/// every call (≈ 80-100µs for ML-DSA-44, more for 65/87). An issuer
/// signing thousands of credentials can cache the expanded key once and
/// reuse it; this enum is the cache-friendly representation.
///
/// Each variant is `Box`ed because the ML-DSA-87 `SigningKey` is ~100
/// kB and inlining it would force every variant (including ML-DSA-44
/// at ~3 kB) to carry the same stack footprint. Boxing adds one
/// indirection per sign (negligible) and keeps stack use tight.
///
/// The ml-dsa crate's `zeroize` feature (enabled by this workspace)
/// wipes the expanded matrix on drop. The outer `Box`/enum adds no
/// extra copies of sensitive material.
pub enum MlDsaExpandedKey {
    MlDsa44(Box<ml_dsa::SigningKey<MlDsa44>>),
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<MlDsa87>>),
}

impl MlDsaExpandedKey {
    /// Expands a seed for the given ML-DSA variant. The returned key
    /// can be reused across many `sign` calls without re-expanding.
    pub fn from_seed(key_type: KeyType, seed: &[u8]) -> Result<Self> {
        let xi = seed_to_b32(seed)?;
        match key_type {
            KeyType::MlDsa44 => Ok(Self::MlDsa44(Box::new(SigningKey::<MlDsa44>::from_seed(
                &xi,
            )))),
            KeyType::MlDsa65 => Ok(Self::MlDsa65(Box::new(SigningKey::<MlDsa65>::from_seed(
                &xi,
            )))),
            KeyType::MlDsa87 => Ok(Self::MlDsa87(Box::new(SigningKey::<MlDsa87>::from_seed(
                &xi,
            )))),
            other => Err(CryptoError::UnsupportedKeyType(format!(
                "MlDsaExpandedKey::from_seed called with non-ML-DSA key type {other:?}"
            ))),
        }
    }

    /// Signs `data` with the already-expanded key.
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::MlDsa44(sk) => {
                let sig: Signature<MlDsa44> = sk.sign(data);
                let bytes: &[u8] = &sig.encode();
                bytes.to_vec()
            }
            Self::MlDsa65(sk) => {
                let sig: Signature<MlDsa65> = sk.sign(data);
                let bytes: &[u8] = &sig.encode();
                bytes.to_vec()
            }
            Self::MlDsa87(sk) => {
                let sig: Signature<MlDsa87> = sk.sign(data);
                let bytes: &[u8] = &sig.encode();
                bytes.to_vec()
            }
        }
    }

    /// The key type represented by this expanded key.
    pub fn key_type(&self) -> KeyType {
        match self {
            Self::MlDsa44(_) => KeyType::MlDsa44,
            Self::MlDsa65(_) => KeyType::MlDsa65,
            Self::MlDsa87(_) => KeyType::MlDsa87,
        }
    }
}

/// Signs `data` with ML-DSA-44, given a 32-byte seed.
pub fn sign_ml_dsa_44(seed: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let xi = seed_to_b32(seed)?;
    let sk = SigningKey::<MlDsa44>::from_seed(&xi);
    let sig: Signature<MlDsa44> = sk.sign(data);
    let bytes: &[u8] = &sig.encode();
    Ok(bytes.to_vec())
}

/// Signs `data` with ML-DSA-65, given a 32-byte seed.
pub fn sign_ml_dsa_65(seed: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let xi = seed_to_b32(seed)?;
    let sk = SigningKey::<MlDsa65>::from_seed(&xi);
    let sig: Signature<MlDsa65> = sk.sign(data);
    let bytes: &[u8] = &sig.encode();
    Ok(bytes.to_vec())
}

/// Signs `data` with ML-DSA-87, given a 32-byte seed.
pub fn sign_ml_dsa_87(seed: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let xi = seed_to_b32(seed)?;
    let sk = SigningKey::<MlDsa87>::from_seed(&xi);
    let sig: Signature<MlDsa87> = sk.sign(data);
    let bytes: &[u8] = &sig.encode();
    Ok(bytes.to_vec())
}

fn vk_bytes_to_array<const N: usize>(vk: &[u8]) -> Result<[u8; N]> {
    if vk.len() != N {
        return Err(CryptoError::Decoding(format!(
            "Invalid ML-DSA public key length: expected {}, got {}",
            N,
            vk.len()
        )));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(vk);
    Ok(arr)
}

/// Verifies an ML-DSA-44 signature.
pub fn verify_ml_dsa_44(public_key: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
    let vk_arr: [u8; 1312] = vk_bytes_to_array(public_key)?;
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa44>::from(vk_arr);
    let vk = ml_dsa::VerifyingKey::<MlDsa44>::decode(&enc);
    let sig_bytes: [u8; 2420] = signature.try_into().map_err(|_| {
        CryptoError::Decoding(format!(
            "Invalid ML-DSA-44 signature length: expected 2420, got {}",
            signature.len()
        ))
    })?;
    let sig_enc = ml_dsa::EncodedSignature::<MlDsa44>::from(sig_bytes);
    let sig = Signature::<MlDsa44>::decode(&sig_enc)
        .ok_or_else(|| CryptoError::Decoding("Invalid ML-DSA-44 signature encoding".into()))?;
    vk.verify(data, &sig)
        .map_err(|e| CryptoError::Verification(format!("ML-DSA-44 verification failed: {e}")))
}

/// Verifies an ML-DSA-65 signature.
pub fn verify_ml_dsa_65(public_key: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
    let vk_arr: [u8; 1952] = vk_bytes_to_array(public_key)?;
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::from(vk_arr);
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
    let sig_bytes: [u8; 3309] = signature.try_into().map_err(|_| {
        CryptoError::Decoding(format!(
            "Invalid ML-DSA-65 signature length: expected 3309, got {}",
            signature.len()
        ))
    })?;
    let sig_enc = ml_dsa::EncodedSignature::<MlDsa65>::from(sig_bytes);
    let sig = Signature::<MlDsa65>::decode(&sig_enc)
        .ok_or_else(|| CryptoError::Decoding("Invalid ML-DSA-65 signature encoding".into()))?;
    vk.verify(data, &sig)
        .map_err(|e| CryptoError::Verification(format!("ML-DSA-65 verification failed: {e}")))
}

/// Verifies an ML-DSA-87 signature.
pub fn verify_ml_dsa_87(public_key: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
    let vk_arr: [u8; 2592] = vk_bytes_to_array(public_key)?;
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::from(vk_arr);
    let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
    let sig_bytes: [u8; 4627] = signature.try_into().map_err(|_| {
        CryptoError::Decoding(format!(
            "Invalid ML-DSA-87 signature length: expected 4627, got {}",
            signature.len()
        ))
    })?;
    let sig_enc = ml_dsa::EncodedSignature::<MlDsa87>::from(sig_bytes);
    let sig = Signature::<MlDsa87>::decode(&sig_enc)
        .ok_or_else(|| CryptoError::Decoding("Invalid ML-DSA-87 signature encoding".into()))?;
    vk.verify(data, &sig)
        .map_err(|e| CryptoError::Verification(format!("ML-DSA-87 verification failed: {e}")))
}

/// An ML-DSA parameter set (FIPS 204 Table 1).
///
/// The one place a parameter set's names and sizes live, so a key, its JOSE
/// `alg` and its signature length cannot drift apart. A verifier takes the
/// parameter set from the **resolved key**, never from a message header, and
/// then refuses a header `alg` that names another set.
/// [`ParameterSet::from_alg`] is for reading an AKP JWK, whose `alg` is bound
/// to its `pub` by [`decode_akp`]'s length check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParameterSet {
    /// ML-DSA-44 (NIST security category 2).
    MlDsa44,
    /// ML-DSA-65 (NIST security category 3).
    MlDsa65,
    /// ML-DSA-87 (NIST security category 5).
    MlDsa87,
}

impl ParameterSet {
    /// Every parameter set, smallest first.
    pub const ALL: [ParameterSet; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// The JOSE `alg` (RFC 9964 §8.1.4), also the AKP JWK `alg`.
    pub fn alg(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The parameter set a JOSE `alg` names, or `None` for any other `alg`.
    pub fn from_alg(alg: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|set| set.alg() == alg)
    }

    /// The matching [`KeyType`].
    pub fn key_type(self) -> KeyType {
        match self {
            Self::MlDsa44 => KeyType::MlDsa44,
            Self::MlDsa65 => KeyType::MlDsa65,
            Self::MlDsa87 => KeyType::MlDsa87,
        }
    }

    /// The parameter set of an ML-DSA [`KeyType`], or `None` for any other.
    pub fn from_key_type(key_type: KeyType) -> Option<Self> {
        match key_type {
            KeyType::MlDsa44 => Some(Self::MlDsa44),
            KeyType::MlDsa65 => Some(Self::MlDsa65),
            KeyType::MlDsa87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// The parameter set whose `-pub` multicodec is `codec`, or `None`.
    pub fn from_public_codec(codec: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|set| set.public_codec() == codec)
    }

    /// Encoded verifying-key length in bytes (FIPS 204 Table 2).
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Encoded signature length in bytes (FIPS 204 Table 2).
    pub fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// The `-pub` multicodec of this parameter set.
    pub fn public_codec(self) -> u64 {
        match self {
            Self::MlDsa44 => affinidi_encoding::ML_DSA_44_PUB,
            Self::MlDsa65 => affinidi_encoding::ML_DSA_65_PUB,
            Self::MlDsa87 => affinidi_encoding::ML_DSA_87_PUB,
        }
    }

    /// The `-priv-seed` multicodec of this parameter set.
    pub fn private_seed_codec(self) -> u64 {
        match self {
            Self::MlDsa44 => affinidi_encoding::ML_DSA_44_PRIV_SEED,
            Self::MlDsa65 => affinidi_encoding::ML_DSA_65_PRIV_SEED,
            Self::MlDsa87 => affinidi_encoding::ML_DSA_87_PRIV_SEED,
        }
    }

    /// Generates a key pair, optionally from a 32-byte seed.
    pub fn generate(self, seed: Option<&[u8; 32]>) -> KeyPair {
        match self {
            Self::MlDsa44 => generate_ml_dsa_44(seed),
            Self::MlDsa65 => generate_ml_dsa_65(seed),
            Self::MlDsa87 => generate_ml_dsa_87(seed),
        }
    }

    /// Signs `data` (pure ML-DSA, empty context) with the 32-byte seed.
    pub fn sign(self, seed: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::MlDsa44 => sign_ml_dsa_44(seed, data),
            Self::MlDsa65 => sign_ml_dsa_65(seed, data),
            Self::MlDsa87 => sign_ml_dsa_87(seed, data),
        }
    }

    /// Verifies a signature under this parameter set's verifying key.
    pub fn verify(self, public_key: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
        match self {
            Self::MlDsa44 => verify_ml_dsa_44(public_key, data, signature),
            Self::MlDsa65 => verify_ml_dsa_65(public_key, data, signature),
            Self::MlDsa87 => verify_ml_dsa_87(public_key, data, signature),
        }
    }
}

impl std::fmt::Display for ParameterSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.alg())
    }
}

// ---------------------------------------------------------------------
// AKP JWK (RFC 9964)
// ---------------------------------------------------------------------

/// An ML-DSA key read from an AKP JWK and checked against RFC 9964.
///
/// `Debug` never prints the seed, and the seed is wiped on drop.
#[non_exhaustive]
pub struct AkpKey {
    /// The parameter set the JWK's `alg` names.
    pub parameter_set: ParameterSet,
    /// The encoded verifying key (`pub`), of the parameter set's length.
    pub public_key: Vec<u8>,
    /// The 32-byte seed `xi` (`priv`), when the JWK carries one.
    pub seed: Option<zeroize::Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for AkpKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AkpKey")
            .field("parameter_set", &self.parameter_set)
            .field("public_key_len", &self.public_key.len())
            .field("seed", &self.seed.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Builds the public AKP JWK (RFC 9964 §3) of an ML-DSA verifying key: `kty`,
/// `alg` and `pub` only. Refuses a key of the wrong length for the set.
pub fn public_jwk(parameter_set: ParameterSet, public_key: &[u8]) -> Result<JWK> {
    check_public_len(parameter_set, public_key)?;
    Ok(JWK::new(
        None,
        Params::AKP(AkpParams::new(
            parameter_set.alg().to_string(),
            BASE64_URL_SAFE_NO_PAD.encode(public_key),
            None,
        )),
    ))
}

/// Builds the private AKP JWK of an ML-DSA key from its 32-byte seed. The
/// public key is derived from the seed, so the two cannot disagree.
pub fn private_jwk(parameter_set: ParameterSet, seed: &[u8; 32]) -> JWK {
    let kp = parameter_set.generate(Some(seed));
    JWK::new(
        None,
        Params::AKP(AkpParams::new(
            parameter_set.alg().to_string(),
            BASE64_URL_SAFE_NO_PAD.encode(&kp.public_bytes),
            Some(BASE64_URL_SAFE_NO_PAD.encode(seed)),
        )),
    )
}

fn check_public_len(parameter_set: ParameterSet, public_key: &[u8]) -> Result<()> {
    if public_key.len() != parameter_set.public_key_len() {
        return Err(CryptoError::KeyError(format!(
            "{parameter_set} public key must be {} bytes, got {}",
            parameter_set.public_key_len(),
            public_key.len()
        )));
    }
    Ok(())
}

/// Reads an AKP JWK holding an ML-DSA key, private or public, and checks it
/// as RFC 9964 requires:
///
/// - `alg` names an ML-DSA parameter set (`ML-DSA-44`/`65`/`87`); any other
///   `alg` is refused, never guessed from the key length;
/// - `pub` decodes (base64url) to exactly that set's public-key length, so an
///   `alg` that does not match the key is refused (§7.4);
/// - `priv`, when present, decodes to exactly 32 bytes, the seed (§4: the
///   expanded private key is not accepted), and `pub` must be the public key
///   that seed derives.
pub fn decode_akp(params: &AkpParams) -> Result<AkpKey> {
    let parameter_set = ParameterSet::from_alg(&params.alg).ok_or_else(|| {
        CryptoError::UnsupportedKeyType(format!(
            "AKP JWK alg {:?} is not an ML-DSA parameter set",
            params.alg
        ))
    })?;
    let public_key = BASE64_URL_SAFE_NO_PAD
        .decode(&params.public)
        .map_err(|e| CryptoError::Decoding(format!("AKP JWK `pub` is not base64url: {e}")))?;
    check_public_len(parameter_set, &public_key)?;

    let seed = match &params.private {
        None => None,
        Some(private) => {
            // No decode error text: it can quote the offending input.
            let decoded =
                zeroize::Zeroizing::new(BASE64_URL_SAFE_NO_PAD.decode(private).map_err(|_| {
                    CryptoError::Decoding("AKP JWK `priv` is not base64url".to_string())
                })?);
            if decoded.len() != 32 {
                return Err(CryptoError::KeyError(format!(
                    "AKP JWK `priv` must be the 32-byte ML-DSA seed, got {} bytes",
                    decoded.len()
                )));
            }
            let mut seed = zeroize::Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&decoded);
            let derived = parameter_set.generate(Some(&seed));
            if derived.public_bytes != public_key {
                return Err(CryptoError::KeyError(format!(
                    "{parameter_set} AKP JWK `pub` is not the public key of its `priv` seed"
                )));
            }
            Some(seed)
        }
    };

    Ok(AkpKey {
        parameter_set,
        public_key,
        seed,
    })
}

/// [`decode_akp`] for a context that holds only public keys (a DID document's
/// `publicKeyJwk`, a multikey conversion): a JWK carrying `priv` is refused.
/// RFC 9964 §3: `priv` "MUST NOT be present in public keys", and accepting one
/// would mean someone published a private key.
pub fn decode_public_akp(params: &AkpParams) -> Result<AkpKey> {
    if params.private.is_some() {
        return Err(CryptoError::KeyError(
            "AKP public JWK carries `priv`; a public key must not hold the private seed"
                .to_string(),
        ));
    }
    decode_akp(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9964 round trip for every parameter set: private JWK → JSON → key,
    /// and the public JWK carries no `priv`.
    #[test]
    fn akp_jwk_round_trips_for_every_parameter_set() {
        for set in ParameterSet::ALL {
            let seed = [5u8; 32];
            let kp = set.generate(Some(&seed));
            let jwk = private_jwk(set, &seed);
            let json = serde_json::to_value(&jwk).unwrap();
            assert_eq!(json["kty"], "AKP", "{set}");
            assert_eq!(json["alg"], set.alg(), "{set}");
            let parsed: JWK = serde_json::from_value(json).unwrap();
            assert_eq!(parsed.key_type(), set.key_type());
            let Params::AKP(params) = &parsed.params else {
                panic!("{set}: not AKP");
            };
            let key = decode_akp(params).unwrap();
            assert_eq!(key.parameter_set, set);
            assert_eq!(key.public_key, kp.public_bytes);
            assert_eq!(key.seed.as_deref(), Some(&seed));

            let public = public_jwk(set, &kp.public_bytes).unwrap();
            let text = serde_json::to_string(&public).unwrap();
            assert!(!text.contains("\"priv\""), "{set}: {text}");
            let Params::AKP(params) = &public.params else {
                panic!("{set}: not AKP");
            };
            let key = decode_public_akp(params).unwrap();
            assert!(key.seed.is_none());
            assert_eq!(key.public_key, kp.public_bytes);
        }
    }

    fn akp(alg: &str, public: &[u8], private: Option<&[u8]>) -> AkpParams {
        AkpParams::new(
            alg.to_string(),
            BASE64_URL_SAFE_NO_PAD.encode(public),
            private.map(|p| BASE64_URL_SAFE_NO_PAD.encode(p)),
        )
    }

    #[test]
    fn akp_refuses_a_seed_that_is_not_32_bytes() {
        for set in ParameterSet::ALL {
            let kp = set.generate(Some(&[1u8; 32]));
            for len in [31, 33, 64] {
                let err = decode_akp(&akp(set.alg(), &kp.public_bytes, Some(&vec![1u8; len])))
                    .expect_err("wrong seed length");
                assert!(err.to_string().contains("32-byte"), "{set}/{len}: {err}");
            }
        }
    }

    /// An `alg` naming another parameter set than the key's length is
    /// refused: the key length is never used to guess the set.
    #[test]
    fn akp_refuses_an_alg_that_does_not_match_the_key() {
        for set in ParameterSet::ALL {
            let kp = set.generate(Some(&[1u8; 32]));
            for other in ParameterSet::ALL.into_iter().filter(|o| *o != set) {
                decode_akp(&akp(other.alg(), &kp.public_bytes, None))
                    .expect_err("alg/key length mismatch");
                decode_akp(&akp(other.alg(), &kp.public_bytes, Some(&[1u8; 32])))
                    .expect_err("alg/key length mismatch with a seed");
            }
        }
        let kp = ParameterSet::MlDsa44.generate(None);
        assert!(matches!(
            decode_akp(&akp("EdDSA", &kp.public_bytes, None)),
            Err(CryptoError::UnsupportedKeyType(_))
        ));
    }

    #[test]
    fn akp_refuses_a_pub_that_is_not_the_seeds_key() {
        let other = ParameterSet::MlDsa65.generate(Some(&[2u8; 32]));
        let err = decode_akp(&akp("ML-DSA-65", &other.public_bytes, Some(&[3u8; 32])))
            .expect_err("pub/priv mismatch");
        assert!(err.to_string().contains("not the public key"), "{err}");
    }

    #[test]
    fn a_public_akp_jwk_must_not_carry_priv() {
        for set in ParameterSet::ALL {
            let seed = [4u8; 32];
            let jwk = private_jwk(set, &seed);
            let Params::AKP(params) = &jwk.params else {
                panic!("not AKP");
            };
            let err = decode_public_akp(params).expect_err("priv in a public key");
            assert!(err.to_string().contains("priv"), "{err}");
        }
    }

    #[test]
    fn akp_requires_alg_and_pub() {
        let no_alg = r#"{"kty":"AKP","pub":"AAAA"}"#;
        assert!(serde_json::from_str::<JWK>(no_alg).is_err());
        let no_pub = r#"{"kty":"AKP","alg":"ML-DSA-44"}"#;
        assert!(serde_json::from_str::<JWK>(no_pub).is_err());
    }

    #[test]
    fn akp_key_debug_hides_the_seed() {
        let jwk = private_jwk(ParameterSet::MlDsa44, &[9u8; 32]);
        let Params::AKP(params) = &jwk.params else {
            panic!("not AKP");
        };
        let printed = format!("{:?} {:?}", decode_akp(params).unwrap(), jwk);
        let seed_b64 = BASE64_URL_SAFE_NO_PAD.encode([9u8; 32]);
        assert!(!printed.contains(&seed_b64), "{printed}");
        assert!(!printed.contains("[9, 9"), "{printed}");
    }

    #[test]
    fn parameter_set_names_and_codecs_agree() {
        for set in ParameterSet::ALL {
            assert_eq!(ParameterSet::from_alg(set.alg()), Some(set));
            assert_eq!(ParameterSet::from_key_type(set.key_type()), Some(set));
            assert_eq!(
                ParameterSet::from_public_codec(set.public_codec()),
                Some(set)
            );
            let kp = set.generate(Some(&[8u8; 32]));
            assert_eq!(kp.public_bytes.len(), set.public_key_len());
            let sig = set.sign(&kp.private_bytes, b"m").unwrap();
            assert_eq!(sig.len(), set.signature_len());
            set.verify(&kp.public_bytes, b"m", &sig).unwrap();
        }
        assert_eq!(ParameterSet::from_alg("ML-DSA-128"), None);
    }

    #[test]
    fn ml_dsa_44_key_pair_wipes_on_drop() {
        crate::key_pair_test_support::assert_zeroize_on_drop::<KeyPair>();
    }

    #[test]
    fn ml_dsa_44_into_parts_moves_the_key() {
        let keypair = generate_ml_dsa_44(None);
        let private = keypair.private_bytes.clone();
        let public = keypair.public_bytes.clone();
        let parts = keypair.into_parts();
        assert_eq!(parts.key_type, KeyType::MlDsa44);
        assert_eq!(parts.private_bytes.as_slice(), private.as_slice());
        assert_eq!(parts.public_bytes, public);
        crate::key_pair_test_support::assert_debug_hides_private(&format!("{parts:?}"), &private);
        let again = generate_ml_dsa_44(None);
        let private = again.private_bytes.clone();
        assert_eq!(again.into_private_bytes().as_slice(), private.as_slice());
    }

    #[test]
    fn ml_dsa_debug_hides_private_key() {
        let keypair = generate_ml_dsa_44(None);
        crate::key_pair_test_support::assert_debug_hides_private(
            &format!("{keypair:?}"),
            &keypair.private_bytes,
        );
    }

    #[test]
    fn ml_dsa_zeroize_wipes_private_key() {
        use zeroize::Zeroize;
        let mut keypair = generate_ml_dsa_44(None);
        keypair.zeroize();
        assert!(keypair.private_bytes.is_empty());
    }

    #[test]
    fn ml_dsa_44_roundtrip() {
        let kp = generate_ml_dsa_44(Some(&[7u8; 32]));
        assert_eq!(kp.private_bytes.len(), 32);
        assert_eq!(kp.public_bytes.len(), 1312);

        let msg = b"hello pqc";
        let sig = sign_ml_dsa_44(&kp.private_bytes, msg).unwrap();
        assert_eq!(sig.len(), 2420);
        verify_ml_dsa_44(&kp.public_bytes, msg, &sig).unwrap();
    }

    #[test]
    fn ml_dsa_65_roundtrip() {
        let kp = generate_ml_dsa_65(Some(&[9u8; 32]));
        assert_eq!(kp.public_bytes.len(), 1952);
        let sig = sign_ml_dsa_65(&kp.private_bytes, b"x").unwrap();
        assert_eq!(sig.len(), 3309);
        verify_ml_dsa_65(&kp.public_bytes, b"x", &sig).unwrap();
    }

    #[test]
    fn ml_dsa_87_roundtrip() {
        let kp = generate_ml_dsa_87(Some(&[3u8; 32]));
        assert_eq!(kp.public_bytes.len(), 2592);
        let sig = sign_ml_dsa_87(&kp.private_bytes, b"y").unwrap();
        assert_eq!(sig.len(), 4627);
        verify_ml_dsa_87(&kp.public_bytes, b"y", &sig).unwrap();
    }

    #[test]
    fn ml_dsa_44_tampered_sig_fails() {
        let kp = generate_ml_dsa_44(Some(&[1u8; 32]));
        let mut sig = sign_ml_dsa_44(&kp.private_bytes, b"m").unwrap();
        sig[0] ^= 0xff;
        let err = verify_ml_dsa_44(&kp.public_bytes, b"m", &sig).unwrap_err();
        assert!(matches!(err, CryptoError::Verification(_)), "got {err:?}");
    }

    /// A wrong-length signature is malformed input, reported as `Decoding`
    /// like P-256's (#1143), not as a key error.
    #[test]
    fn ml_dsa_44_wrong_length_sig_is_a_decoding_error() {
        let kp = generate_ml_dsa_44(Some(&[1u8; 32]));
        let err = verify_ml_dsa_44(&kp.public_bytes, b"m", &[0u8; 10]).unwrap_err();
        assert!(matches!(err, CryptoError::Decoding(_)), "got {err:?}");
    }

    #[test]
    fn ml_dsa_deterministic_from_seed() {
        let a = generate_ml_dsa_44(Some(&[42u8; 32]));
        let b = generate_ml_dsa_44(Some(&[42u8; 32]));
        assert_eq!(a.public_bytes, b.public_bytes);
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn seed_32(h: &str) -> [u8; 32] {
        let v = hex(h);
        assert_eq!(v.len(), 32);
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    /// NIST ACVP ML-DSA-keyGen-FIPS204 known-answer vectors. Each test pins
    /// SHA-256 of the full encoded public key derived from the NIST seed —
    /// every byte of the pk is committed, so param-set routing, encoding,
    /// or RNG regressions fail the test.
    ///
    /// Source: <https://github.com/usnistgov/ACVP-Server>
    /// `gen-val/json-files/ML-DSA-keyGen-FIPS204/{prompt,expectedResults}.json`
    /// — tcId=1 (ML-DSA-44), tcId=26 (ML-DSA-65), tcId=51 (ML-DSA-87).
    /// Hashes were computed from the NIST-published pk values.
    fn sha256(b: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(b).into()
    }

    #[test]
    fn ml_dsa_44_nist_kat_keygen() {
        let seed = seed_32("D71361C000F9A7BC99DFB425BCB6BB27C32C36AB444FF3708B2D93B4E66D5B5B");
        let expected_pk_prefix =
            hex("B845FA2881407A59183071629B08223128116014FB58FF6BB4C8C9FE19CF5B0B");
        let expected_pk_sha256 =
            hex("451A808C522218FADBDAB146FC12004B0741C7D069F238F43AD77216159F6A34");
        let kp = generate_ml_dsa_44(Some(&seed));
        assert_eq!(kp.public_bytes.len(), 1312);
        assert_eq!(&kp.public_bytes[..32], expected_pk_prefix.as_slice());
        assert_eq!(
            sha256(&kp.public_bytes).as_slice(),
            expected_pk_sha256.as_slice()
        );
    }

    #[test]
    fn ml_dsa_65_nist_kat_keygen() {
        let seed = seed_32("1BD67DC782B2958E189E315C040DD1F64C8AB232A6A170E1A7A52C33F10851B1");
        let expected_pk_prefix =
            hex("43AD6560D3BB684667A559EE6EC7C816020E5B65671F270F2353A8C912B6C26B");
        let expected_pk_sha256 =
            hex("6FB1146B85539FB5C53D35B66DAE94202FCD5575A537172CF1156220476F7920");
        let kp = generate_ml_dsa_65(Some(&seed));
        assert_eq!(kp.public_bytes.len(), 1952);
        assert_eq!(&kp.public_bytes[..32], expected_pk_prefix.as_slice());
        assert_eq!(
            sha256(&kp.public_bytes).as_slice(),
            expected_pk_sha256.as_slice()
        );
    }

    #[test]
    fn ml_dsa_87_nist_kat_keygen() {
        let seed = seed_32("F7052FBB921759CD8716773BA6355630121D6927899FDDA5768E2BC240FCCB7B");
        let expected_pk_prefix =
            hex("18DFF392DEF5756EA23519A240E6B5CDCF912D89CD94DEC9DC71E53F8CDF37D9");
        let expected_pk_sha256 =
            hex("40298270777D3306D2FCB6B4691D7A7AB799CD1069EEA88F843CF0EC26D4B01F");
        let kp = generate_ml_dsa_87(Some(&seed));
        assert_eq!(kp.public_bytes.len(), 2592);
        assert_eq!(&kp.public_bytes[..32], expected_pk_prefix.as_slice());
        assert_eq!(
            sha256(&kp.public_bytes).as_slice(),
            expected_pk_sha256.as_slice()
        );
    }

    #[test]
    fn sign_rejects_invalid_seed_length() {
        // sign_ml_dsa_* must surface a KeyError for wrong-length seeds,
        // not panic. Guards the `seed_to_b32` fail path.
        let short = [0u8; 31];
        let long = [0u8; 64];
        assert!(sign_ml_dsa_44(&short, b"x").is_err());
        assert!(sign_ml_dsa_44(&long, b"x").is_err());
        assert!(sign_ml_dsa_65(&short, b"x").is_err());
        assert!(sign_ml_dsa_87(&short, b"x").is_err());
    }

    /// Param-set routing guard: the same seed must produce *different* public
    /// keys across parameter sets. If dispatch ever routes MlDsa65 to MlDsa44
    /// internals (or similar), this fails.
    #[test]
    fn ml_dsa_param_sets_are_distinct() {
        let seed = [11u8; 32];
        let k44 = generate_ml_dsa_44(Some(&seed));
        let k65 = generate_ml_dsa_65(Some(&seed));
        let k87 = generate_ml_dsa_87(Some(&seed));
        assert_ne!(&k44.public_bytes[..32], &k65.public_bytes[..32]);
        assert_ne!(&k44.public_bytes[..32], &k87.public_bytes[..32]);
        assert_ne!(&k65.public_bytes[..32], &k87.public_bytes[..32]);
    }
}
