//! Utility functions for cryptographic operations.

use crate::error::CryptoError;
use hkdf::Hkdf;
use p256::elliptic_curve::rand_core::{OsRng, RngCore};
use rand_core::CryptoRngCore;
use sha2::Sha256;
use std::ops::Deref;
use zeroize::ZeroizeOnDrop;

/// Size of private key material in bytes
pub const PRIVATE_KEY_SIZE: usize = 32;
/// Size of the root seed in bytes
pub const ROOT_SEED_SIZE: usize = 32;
/// Size of the public key in bytes
pub const UNCOMPRESSED_POINT_SIZE: usize = 65;

/// Derives a cryptographic key from a root seed using HKDF-SHA256.
pub fn derive_key(
    seed: &[u8; ROOT_SEED_SIZE],
    domain: &[u8],
) -> Result<[u8; PRIVATE_KEY_SIZE], CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(domain), seed);

    let mut buf = [0u8; PRIVATE_KEY_SIZE];
    hk.expand(&[], &mut buf)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(buf)
}

#[derive(Debug, Clone, Eq, PartialEq, ZeroizeOnDrop)]
pub struct SecureBuffer<const N: usize>(pub [u8; N]);

impl<const N: usize> Deref for SecureBuffer<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub fn crypto_rng() -> impl CryptoRngCore {
    OsRng
}

/// Generates cryptographically secure random bytes.

pub fn random_bytes<const N: usize>() -> SecureBuffer<N> {
    let mut buffer = SecureBuffer([0u8; N]);
    crypto_rng().fill_bytes(&mut buffer.0);
    buffer
}
