//! JOSE `HPKE-10-KE`: HPKE key encryption of a JWE content key.
//!
//! The `HPKE-10-KE` algorithm of `draft-ietf-jose-hpke-pq` (Table 3) uses the
//! KEM MLKEM1024-P384 (`0x0051`), the KDF SHAKE256 (`0x0011`, fixed by the
//! draft) and AES-256-GCM (`0x0002`). ML-KEM-1024 is the CNSA 2.0 parameter set; the P-384 half and the SHAKE256 KDF (fixed by the draft) are not, so the suite is not claimed CNSA 2.0 compliant.
//! Per `draft-ietf-jose-hpke-encrypt` §6 the HPKE plaintext is the CEK, the
//! HPKE `aad` is empty, the encapsulated key travels as the per-recipient `ek`
//! header and the HPKE ciphertext is the JWE Encrypted Key.
//!
//! Anonymous encryption only: sealing needs the recipient's public key and no
//! sender key. The private key is a 32-byte seed, the whole key.

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use hpke::aead::AesGcm256;
use hpke::kdf::KdfShake256;
use hpke::kem::MlKem1024P384;
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, single_shot_open,
    single_shot_seal_with_rng,
};
use rand_10::RngExt;
use zeroize::Zeroizing;

use crate::error::Result;
use crate::jwk::{AkpParams, JWK, Params};
use crate::{CryptoError, KeyType};

/// The JOSE `alg` value.
pub const ALG: &str = "HPKE-10-KE";

/// Public key length: the MLKEM1024-P384 encapsulation key.
pub const PUBLIC_KEY_LEN: usize = 1665;

/// Encapsulated key (`ek`) length.
pub const ENC_LEN: usize = 1665;

/// Private key length: a seed, and the whole key.
pub const SEED_LEN: usize = 32;

/// AES-256-GCM tag length.
const TAG_LEN: usize = 16;

/// Upper bound on a JWE Encrypted Key we will open (a CEK plus the tag).
const MAX_ENCRYPTED_KEY_LEN: usize = 1024;

type Kem = MlKem1024P384;

/// The CEK length a JWE content encryption `enc` needs (DIDComm v2 set); `None` for any other.
fn cek_len(enc: &str) -> Option<usize> {
    match enc {
        "A256CBC-HS512" => Some(64),
        "A256GCM" | "XC20P" => Some(32),
        _ => None,
    }
}

/// The key type this module's keys have.
pub const KEY_TYPE: KeyType = KeyType::Hpke10Ke;

/// An `HPKE-10-KE` public key, length-checked and parsed as a KEM key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Box<[u8; PUBLIC_KEY_LEN]>);

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hpke10KePublicKey(..)")
    }
}

impl PublicKey {
    /// Decode and validate a 1665-byte public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: Box<[u8; PUBLIC_KEY_LEN]> =
            bytes.to_vec().into_boxed_slice().try_into().map_err(|_| {
                CryptoError::KeyError(format!(
                    "an HPKE-10-KE public key is {PUBLIC_KEY_LEN} bytes, got {}",
                    bytes.len()
                ))
            })?;
        <Kem as KemTrait>::PublicKey::from_bytes(arr.as_slice())
            .map_err(|_| CryptoError::KeyError("invalid HPKE-10-KE public key".into()))?;
        Ok(Self(arr))
    }

    /// The 1665-byte public key.
    pub fn to_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }
}

/// An `HPKE-10-KE` private key: the 32-byte seed, wiped on drop.
#[derive(Clone)]
pub struct PrivateKey(Zeroizing<[u8; SEED_LEN]>);

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hpke10KePrivateKey([REDACTED])")
    }
}

impl PrivateKey {
    /// A fresh random key.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        rand_10::rng().fill(&mut seed[..]);
        Self(seed)
    }

    /// The key a 32-byte seed derives.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self(Zeroizing::new(*seed))
    }

    /// The key a seed of exactly 32 bytes derives.
    pub fn from_bytes(seed: &[u8]) -> Result<Self> {
        let seed: &[u8; SEED_LEN] = seed.try_into().map_err(|_| {
            CryptoError::KeyError(format!(
                "an HPKE-10-KE private key is a {SEED_LEN}-byte seed, got {} bytes",
                seed.len()
            ))
        })?;
        Ok(Self::from_seed(seed))
    }

    /// The 32-byte seed.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// The public key this seed derives.
    pub fn public_key(&self) -> PublicKey {
        let sk = self.kem_key();
        let pk = <Kem as KemTrait>::sk_to_pk(&sk).to_bytes();
        let arr: Box<[u8; PUBLIC_KEY_LEN]> = pk
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .expect("an MLKEM1024-P384 public key is 1665 bytes");
        PublicKey(arr)
    }

    fn kem_key(&self) -> <Kem as KemTrait>::PrivateKey {
        <Kem as KemTrait>::PrivateKey::from_bytes(self.0.as_slice())
            .expect("every 32-byte value is a valid MLKEM1024-P384 seed")
    }
}

/// HPKE `info` of `draft-ietf-jose-hpke-encrypt` §6.1:
/// `"JOSE-HPKE rcpt" || 0xFF || ASCII(enc) || 0xFF || recipient_extra_info`, the
/// last empty. `enc` is the JWE's content encryption algorithm.
fn recipient_info(enc: &str) -> Vec<u8> {
    let mut info = Vec::with_capacity(16 + enc.len() + 1);
    info.extend_from_slice(b"JOSE-HPKE rcpt");
    info.push(0xFF);
    info.extend_from_slice(enc.as_bytes());
    info.push(0xFF);
    info
}

/// A CEK sealed to one recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCek {
    /// The per-recipient `ek` header, raw: the HPKE encapsulated key.
    pub ek: Vec<u8>,
    /// The JWE Encrypted Key, raw: the HPKE ciphertext and tag.
    pub encrypted_key: Vec<u8>,
}

/// Seal `cek` to `recipient` for a JWE whose content encryption is `enc`.
/// `cek` must be the length `enc` needs, and `enc` one of `A256CBC-HS512`,
/// `A256GCM` or `XC20P`.
///
/// HPKE base mode: the sender is anonymous, so a recipient cannot tell who sealed it.
pub fn seal_cek(enc: &str, cek: &[u8], recipient: &PublicKey) -> Result<SealedCek> {
    if cek_len(enc) != Some(cek.len()) {
        return Err(CryptoError::KeyWrap("HPKE-10-KE seal failed".into()));
    }
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(recipient.0.as_slice())
        .map_err(|_| CryptoError::KeyError("invalid HPKE-10-KE public key".into()))?;
    let (encapped, encrypted_key) = single_shot_seal_with_rng::<AesGcm256, KdfShake256, Kem>(
        &OpModeS::Base,
        &pk,
        &recipient_info(enc),
        cek,
        &[],
        &mut rand_10::rng(),
    )
    .map_err(|_| CryptoError::KeyWrap("HPKE-10-KE seal failed".into()))?;
    Ok(SealedCek {
        ek: encapped.to_bytes().to_vec(),
        encrypted_key,
    })
}

/// Open the CEK of one recipient entry: `alg` and `enc` are the JWE header
/// values, `ek` and `encrypted_key` the decoded per-recipient `ek` and JWE
/// Encrypted Key.
///
/// Any failure (wrong `alg`, sizes, key, tampering, or an opened key whose
/// length does not match `enc`) is the same generic error, so a caller cannot
/// tell them apart.
///
/// HPKE base mode: success does not show who sealed the key.
pub fn unwrap_cek(
    alg: &str,
    enc: &str,
    ek: &[u8],
    encrypted_key: &[u8],
    key: &PrivateKey,
) -> Result<Zeroizing<Vec<u8>>> {
    let fail = || CryptoError::KeyWrap("HPKE-10-KE unwrap failed".into());
    if alg != ALG
        || cek_len(enc).is_none()
        || ek.len() != ENC_LEN
        || encrypted_key.len() < TAG_LEN
        || encrypted_key.len() > MAX_ENCRYPTED_KEY_LEN
    {
        return Err(fail());
    }
    let encapped = <Kem as KemTrait>::EncappedKey::from_bytes(ek).map_err(|_| fail())?;
    let cek = single_shot_open::<AesGcm256, KdfShake256, Kem>(
        &OpModeR::Base,
        &key.kem_key(),
        &encapped,
        &recipient_info(enc),
        encrypted_key,
        &[],
    )
    .map_err(|_| fail())?;
    let cek = Zeroizing::new(cek);
    if cek_len(enc) != Some(cek.len()) {
        return Err(fail());
    }
    Ok(cek)
}

/// A decoded `HPKE-10-KE` AKP JWK.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AkpKey {
    /// The public key.
    pub public_key: PublicKey,
    /// The private key, when the JWK carried `priv`.
    pub private_key: Option<PrivateKey>,
}

/// The public AKP JWK (`kty` `AKP`, `alg` `HPKE-10-KE`, `pub`).
pub fn public_jwk(key: &PublicKey) -> JWK {
    JWK::new(
        None,
        Params::AKP(AkpParams::new(
            ALG.to_string(),
            BASE64_URL_SAFE_NO_PAD.encode(key.0.as_slice()),
            None,
        )),
    )
}

/// The private AKP JWK: `pub` is derived from the seed, `priv` is the seed.
pub fn private_jwk(key: &PrivateKey) -> JWK {
    JWK::new(
        None,
        Params::AKP(AkpParams::new(
            ALG.to_string(),
            BASE64_URL_SAFE_NO_PAD.encode(key.public_key().0.as_slice()),
            Some(BASE64_URL_SAFE_NO_PAD.encode(key.seed())),
        )),
    )
}

/// Decode an AKP JWK: `alg` must be `HPKE-10-KE`, `pub` a valid public key,
/// and `priv`, when present, the 32-byte seed deriving `pub`.
pub fn decode_akp(params: &AkpParams) -> Result<AkpKey> {
    if params.alg != ALG {
        return Err(CryptoError::UnsupportedKeyType(format!(
            "AKP JWK alg {:?} is not {ALG}",
            params.alg
        )));
    }
    let public = BASE64_URL_SAFE_NO_PAD
        .decode(&params.public)
        .map_err(|_| CryptoError::Decoding("AKP JWK `pub` is not base64url".into()))?;
    let public_key = PublicKey::from_bytes(&public)?;
    let private_key = match &params.private {
        None => None,
        Some(private) => {
            // No decode error text: it can quote the offending input.
            let seed = Zeroizing::new(BASE64_URL_SAFE_NO_PAD.decode(private).map_err(|_| {
                CryptoError::Decoding("AKP JWK `priv` is not base64url".to_string())
            })?);
            let key = PrivateKey::from_bytes(&seed)?;
            if key.public_key() != public_key {
                return Err(CryptoError::KeyError(
                    "HPKE-10-KE AKP JWK `pub` is not the public key of its `priv` seed".into(),
                ));
            }
            Some(key)
        }
    };
    Ok(AkpKey {
        public_key,
        private_key,
    })
}

/// [`decode_akp`] for a context that holds only public keys (a DID document):
/// a JWK carrying `priv` is refused (RFC 9964 §3).
pub fn decode_public_akp(params: &AkpParams) -> Result<AkpKey> {
    if params.private.is_some() {
        return Err(CryptoError::KeyError(
            "AKP public JWK carries `priv`; a public key must not hold the private seed".into(),
        ));
    }
    decode_akp(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CEK_ENC: &str = "A256CBC-HS512";

    fn seal_for(key: &PrivateKey, cek: &[u8]) -> SealedCek {
        seal_cek(CEK_ENC, cek, &key.public_key()).expect("seal")
    }

    #[test]
    fn test_kem_ids_and_sizes_match_the_draft() {
        use hpke::aead::Aead;
        use hpke::kdf::Kdf;
        assert_eq!(<Kem as KemTrait>::KEM_ID, 0x0051);
        assert_eq!(<KdfShake256 as Kdf>::KDF_ID, 0x0011);
        assert_eq!(<AesGcm256 as Aead>::AEAD_ID, 0x0002);
        assert_eq!(<Kem as KemTrait>::PublicKey::size(), PUBLIC_KEY_LEN);
        assert_eq!(<Kem as KemTrait>::EncappedKey::size(), ENC_LEN);
        assert_eq!(<Kem as KemTrait>::PrivateKey::size(), SEED_LEN);
    }

    #[test]
    fn test_round_trip_returns_the_cek() {
        let key = PrivateKey::generate();
        let cek = [7u8; 64];
        let sealed = seal_for(&key, &cek);
        assert_eq!(sealed.ek.len(), ENC_LEN);
        assert_eq!(sealed.encrypted_key.len(), cek.len() + TAG_LEN);
        let opened = unwrap_cek(ALG, CEK_ENC, &sealed.ek, &sealed.encrypted_key, &key).unwrap();
        assert_eq!(opened.as_slice(), &cek);
    }

    #[test]
    fn test_tampering_is_refused() {
        let key = PrivateKey::generate();
        let sealed = seal_for(&key, &[1u8; 64]);
        let open = |alg: &str, enc: &str, ek: &[u8], ct: &[u8], k: &PrivateKey| {
            unwrap_cek(alg, enc, ek, ct, k).is_err()
        };
        assert!(!open(ALG, CEK_ENC, &sealed.ek, &sealed.encrypted_key, &key));

        let mut ek = sealed.ek.clone();
        ek[0] ^= 1;
        assert!(open(ALG, CEK_ENC, &ek, &sealed.encrypted_key, &key));

        let mut ct = sealed.encrypted_key.clone();
        ct[0] ^= 1;
        assert!(open(ALG, CEK_ENC, &sealed.ek, &ct, &key));

        // `enc` is in the HPKE info, so another content algorithm does not open.
        assert!(open(
            ALG,
            "A256GCM",
            &sealed.ek,
            &sealed.encrypted_key,
            &key
        ));
        assert!(open(
            "HPKE-10",
            CEK_ENC,
            &sealed.ek,
            &sealed.encrypted_key,
            &key
        ));
        assert!(open(
            ALG,
            CEK_ENC,
            &sealed.ek[1..],
            &sealed.encrypted_key,
            &key
        ));
        assert!(open(ALG, CEK_ENC, &sealed.ek, &ct[..TAG_LEN - 1], &key));
        assert!(open(ALG, CEK_ENC, &sealed.ek, &[0u8; 2048], &key));
        assert!(open(
            ALG,
            CEK_ENC,
            &sealed.ek,
            &sealed.encrypted_key,
            &PrivateKey::generate()
        ));
    }

    /// `ek` is `ct_pq (1568) || ct_t`, ct_t a 97-byte SEC1 P-384 point.
    const CT_PQ_LEN: usize = ENC_LEN - 97;

    /// Every malformed `ek` must give the one generic error, never a distinct one.
    fn assert_generic_refusal(ek: &[u8], sealed: &SealedCek, key: &PrivateKey) {
        match unwrap_cek(ALG, CEK_ENC, ek, &sealed.encrypted_key, key) {
            Err(CryptoError::KeyWrap(m)) => assert_eq!(m, "HPKE-10-KE unwrap failed"),
            other => panic!("expected the generic unwrap error, got {other:?}"),
        }
    }

    #[test]
    fn test_unwrap_refuses_malformed_p384_part_with_generic_error() {
        let key = PrivateKey::generate();
        let sealed = seal_for(&key, &[1u8; 64]);
        assert_eq!(sealed.ek[CT_PQ_LEN], 0x04, "uncompressed SEC1 point");

        let with_t = |t: &[u8]| {
            let mut ek = sealed.ek[..CT_PQ_LEN].to_vec();
            ek.extend_from_slice(t);
            assert_eq!(ek.len(), ENC_LEN);
            ek
        };
        let valid_t = &sealed.ek[CT_PQ_LEN..];

        // Off-curve: y flipped.
        let mut t = valid_t.to_vec();
        t[96] ^= 1;
        assert_generic_refusal(&with_t(&t), &sealed, &key);

        // Point at infinity (SEC1 0x00) padded to length.
        assert_generic_refusal(&with_t(&[0u8; 97]), &sealed, &key);

        // Compressed form (0x02 || x) padded to length.
        let mut t = vec![0x02];
        t.extend_from_slice(&valid_t[1..49]);
        t.resize(97, 0);
        assert_generic_refusal(&with_t(&t), &sealed, &key);

        // Hybrid / unknown prefixes.
        for tag in [0x05u8, 0x06, 0x07, 0xff] {
            let mut t = valid_t.to_vec();
            t[0] = tag;
            assert_generic_refusal(&with_t(&t), &sealed, &key);
        }

        // Coordinates >= the field prime p (all 0xff, and x = p exactly).
        assert_generic_refusal(
            &with_t(&[&[0x04u8][..], &[0xffu8; 96]].concat()),
            &sealed,
            &key,
        );
        let p384: [u8; 48] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut t = vec![0x04];
        t.extend_from_slice(&p384);
        t.extend_from_slice(&valid_t[49..]);
        assert_generic_refusal(&with_t(&t), &sealed, &key);

        // All-zero point body with the uncompressed tag: (0, 0) is off-curve.
        let mut t = vec![0u8; 97];
        t[0] = 0x04;
        assert_generic_refusal(&with_t(&t), &sealed, &key);
    }

    /// Pins that the library, not only the AEAD, refuses a bad P-384 part before any ECDH.
    #[test]
    fn test_library_refuses_bad_p384_part_before_decapsulation() {
        let key = PrivateKey::generate();
        let sealed = seal_for(&key, &[1u8; 64]);
        let valid_t = sealed.ek[CT_PQ_LEN..].to_vec();
        let with_t = |t: &[u8]| [&sealed.ek[..CT_PQ_LEN], t].concat();

        // Rejected when parsing: infinity (SEC1 0x00 identity), compressed, unknown tag.
        let mut compressed = vec![0x02];
        compressed.extend_from_slice(&valid_t[1..49]);
        let mut unknown = valid_t.clone();
        unknown[0] = 0x06;
        for t in [vec![0u8], compressed, unknown] {
            let mut ek = with_t(&[]);
            ek.extend_from_slice(&t);
            assert!(<Kem as KemTrait>::EncappedKey::from_bytes(&ek).is_err());
        }

        // Rejected by decap's on-curve check: off-curve y, and (0, 0).
        let mut off_curve = valid_t.clone();
        off_curve[96] ^= 1;
        let mut zero = vec![0u8; 97];
        zero[0] = 0x04;
        for t in [off_curve, zero] {
            let encapped = <Kem as KemTrait>::EncappedKey::from_bytes(&with_t(&t))
                .expect("well-formed uncompressed point parses");
            assert!(<Kem as KemTrait>::decap(&key.kem_key(), None, &encapped).is_err());
        }
    }

    #[test]
    fn test_cek_length_must_match_enc() {
        let key = PrivateKey::generate();
        let pk = key.public_key();
        // Sealing refuses a wrong length and an unknown `enc`.
        for (enc, len) in [
            ("A256CBC-HS512", 32),
            ("A256GCM", 64),
            ("A256GCM", 0),
            ("XC20P", 31),
        ] {
            assert!(seal_cek(enc, &vec![7u8; len], &pk).is_err(), "{enc} {len}");
        }
        assert!(seal_cek("A128GCM", &[7u8; 16], &pk).is_err());
        // The three accepted pairs round-trip.
        for (enc, len) in [("A256CBC-HS512", 64), ("A256GCM", 32), ("XC20P", 32)] {
            let cek = vec![7u8; len];
            let s = seal_cek(enc, &cek, &pk).expect("seal");
            let opened = unwrap_cek(ALG, enc, &s.ek, &s.encrypted_key, &key).expect("open");
            assert_eq!(opened.as_slice(), cek.as_slice());
        }
        // A sender who sealed a wrong-length CEK with the raw HPKE call is refused on open.
        let pk_h = <Kem as KemTrait>::PublicKey::from_bytes(pk.0.as_slice()).unwrap();
        let (encapped, ct) = single_shot_seal_with_rng::<AesGcm256, KdfShake256, Kem>(
            &OpModeS::Base,
            &pk_h,
            &recipient_info("A256CBC-HS512"),
            &[7u8; 32],
            &[],
            &mut rand_10::rng(),
        )
        .unwrap();
        match unwrap_cek(ALG, "A256CBC-HS512", &encapped.to_bytes(), &ct, &key) {
            Err(CryptoError::KeyWrap(m)) => assert_eq!(m, "HPKE-10-KE unwrap failed"),
            other => panic!("expected the generic error, got {other:?}"),
        }

        // An envelope for an `enc` outside the accepted set is refused, even when it opens.
        let (encapped, ct) = single_shot_seal_with_rng::<AesGcm256, KdfShake256, Kem>(
            &OpModeS::Base,
            &pk_h,
            &recipient_info("A128GCM"),
            &[7u8; 16],
            &[],
            &mut rand_10::rng(),
        )
        .unwrap();
        match unwrap_cek(ALG, "A128GCM", &encapped.to_bytes(), &ct, &key) {
            Err(CryptoError::KeyWrap(m)) => assert_eq!(m, "HPKE-10-KE unwrap failed"),
            other => panic!("expected the generic error, got {other:?}"),
        }
    }

    #[test]
    fn test_unwrap_refuses_tampered_mlkem_part_with_generic_error() {
        let key = PrivateKey::generate();
        let sealed = seal_for(&key, &[1u8; 64]);
        // ML-KEM implicit rejection yields a random secret, so AEAD open fails.
        for i in [0, 1, CT_PQ_LEN / 2, CT_PQ_LEN - 1] {
            let mut ek = sealed.ek.clone();
            ek[i] ^= 0x80;
            assert_generic_refusal(&ek, &sealed, &key);
        }
        assert_generic_refusal(&[0u8; ENC_LEN], &sealed, &key);
    }

    #[test]
    fn test_a_malformed_public_key_is_refused() {
        assert!(PublicKey::from_bytes(&[0u8; PUBLIC_KEY_LEN - 1]).is_err());
        assert!(PublicKey::from_bytes(&[0xffu8; PUBLIC_KEY_LEN]).is_err());
        assert!(PrivateKey::from_bytes(&[0u8; 31]).is_err());
    }

    #[test]
    fn test_debug_never_prints_the_seed() {
        let k = PrivateKey::from_seed(&[9u8; 32]);
        assert!(!format!("{k:?}").contains('9'));
    }

    #[test]
    fn test_akp_jwk_round_trips() {
        let key = PrivateKey::generate();
        let jwk = private_jwk(&key);
        let json = serde_json::to_value(&jwk).unwrap();
        assert_eq!(json["kty"], "AKP");
        assert_eq!(json["alg"], ALG);
        let parsed: JWK = serde_json::from_value(json).unwrap();
        assert_eq!(parsed.key_type(), KeyType::Hpke10Ke);
        let Params::AKP(p) = &parsed.params else {
            panic!("not AKP")
        };
        let decoded = decode_akp(p).unwrap();
        assert_eq!(decoded.private_key.unwrap().seed(), key.seed());
        assert_eq!(decoded.public_key, key.public_key());

        let public = public_jwk(&key.public_key());
        assert!(!serde_json::to_string(&public).unwrap().contains("\"priv\""));
        let Params::AKP(p) = &public.params else {
            panic!("not AKP")
        };
        assert!(decode_public_akp(p).unwrap().private_key.is_none());
        // A public context refuses a JWK that carries the seed.
        let Params::AKP(p) = &jwk.params else {
            panic!("not AKP")
        };
        assert!(decode_public_akp(p).is_err());
    }

    #[test]
    fn test_akp_jwk_negatives_are_refused() {
        let key = PrivateKey::generate();
        let jwk = private_jwk(&key);
        let Params::AKP(good) = &jwk.params else {
            panic!("not AKP")
        };
        let wrong_alg = AkpParams::new("HPKE-10".into(), good.public.clone(), good.private.clone());
        assert!(decode_akp(&wrong_alg).is_err());
        let other = PrivateKey::generate();
        let mismatched = AkpParams::new(
            ALG.into(),
            good.public.clone(),
            Some(BASE64_URL_SAFE_NO_PAD.encode(other.seed())),
        );
        assert!(decode_akp(&mismatched).is_err());
        let short = AkpParams::new(ALG.into(), good.public.clone(), Some("AAAA".into()));
        assert!(decode_akp(&short).is_err());
    }

    /// Appendix A.6 of `draft-ietf-jose-hpke-pq-pqt-02`: the private JWK and
    /// a flattened JWE with `enc` `A256GCM`.
    #[test]
    fn test_draft_02_appendix_a6_vector_opens() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/hpke-10-ke-draft-02.json")).unwrap();
        let jwk: JWK = serde_json::from_value(v["jwk"].clone()).unwrap();
        let Params::AKP(p) = &jwk.params else {
            panic!("not AKP")
        };
        // `pub` is exactly what the seed derives: the key derivation matches.
        let key = decode_akp(p).unwrap().private_key.unwrap();

        let b64 = |s: &str| BASE64_URL_SAFE_NO_PAD.decode(s).unwrap();
        let jwe = &v["jwe"];
        let protected_b64 = jwe["protected"].as_str().unwrap();
        let header: serde_json::Value = serde_json::from_slice(&b64(protected_b64)).unwrap();
        assert_eq!(header["alg"], ALG);
        let enc = header["enc"].as_str().unwrap();
        let cek = unwrap_cek(
            header["alg"].as_str().unwrap(),
            enc,
            &b64(header["ek"].as_str().unwrap()),
            &b64(jwe["encrypted_key"].as_str().unwrap()),
            &key,
        )
        .expect("the draft's HPKE-10-KE vector opens");
        assert_eq!(cek.len(), 32);

        // The CEK also opens the content, so the whole vector is consistent.
        #[cfg(feature = "jose")]
        {
            let aad = format!("{protected_b64}.{}", jwe["aad"].as_str().unwrap());
            let plaintext = crate::jose::gcm::decrypt_a256(
                &b64(jwe["ciphertext"].as_str().unwrap()),
                &cek,
                &b64(jwe["iv"].as_str().unwrap()),
                aad.as_bytes(),
                &b64(jwe["tag"].as_str().unwrap()),
            )
            .expect("content decrypts");
            assert!(!plaintext.is_empty());
        }
    }
}
