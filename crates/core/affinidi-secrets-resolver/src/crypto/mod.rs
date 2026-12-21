//! Crypto-related Secret generation methods
//!
//! These modules implement `Secret::generate_*` methods that use
//! `affinidi-crypto` for the underlying key operations.

#[cfg(feature = "ed25519")]
pub mod ed25519;

#[cfg(feature = "p256")]
pub mod p256;

#[cfg(feature = "k256")]
pub mod secp256k1;

#[cfg(feature = "p384")]
pub mod p384;

#[cfg(feature = "p521")]
pub mod p521;

#[cfg(feature = "ml-dsa")]
pub mod ml_dsa;

#[cfg(feature = "slh-dsa")]
pub mod slh_dsa;

#[cfg(feature = "ml-kem")]
pub mod ml_kem;

#[cfg(feature = "mlkem768-x25519")]
pub mod mlkem768_x25519;

#[cfg(feature = "hpke-10-ke")]
pub mod hpke_10_ke;
