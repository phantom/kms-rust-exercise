//! Digital signature creation and verification using ECDSA.

use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey as P256VerifyingKey,
    signature::{Signer, Verifier},
};
use zeroize::ZeroizeOnDrop;

use crate::error::CryptoError;
use crate::utils::crypto_rng;

/// ECDSA signing key pair for creating digital signatures.
#[derive(ZeroizeOnDrop, Clone, PartialEq, Eq)]
pub struct SigningKeyPair(pub SigningKey);

impl SigningKeyPair {
    /// Generates a new signing key pair using OS randomness.
    pub fn generate() -> Self {
        Self(SigningKey::random(&mut crypto_rng()))
    }

    /// Creates a digital signature for the message using deterministic ECDSA.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let signature: Signature = self.0.sign(message);
        Ok(signature.to_vec())
    }

    /// Returns the corresponding public verification key.
    pub fn public_key(&self) -> VerifyingKey {
        VerifyingKey(P256VerifyingKey::from(&self.0))
    }

    /// Creates a signing key pair from private key bytes.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(
            SigningKey::from_slice(bytes).map_err(|_| CryptoError::InvalidPrivateKey)?,
        ))
    }

    /// Exports the private key as raw bytes.
    pub fn private_key_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Returns a reference to the inner ECDSA signing key.
    pub fn inner(&self) -> &SigningKey {
        &self.0
    }
}

/// ECDSA public key for signature verification.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifyingKey(pub P256VerifyingKey);

impl VerifyingKey {
    /// Verifies a digital signature against a message.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let signature = Signature::try_from(signature)
            .map_err(|_| CryptoError::SignatureDeserializationFailed)?;

        self.0
            .verify(message, &signature)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    /// Serializes to SEC1 uncompressed point format.
    pub fn to_bytes(&self) -> Box<[u8]> {
        self.0.to_encoded_point(false).to_bytes()
    }

    /// Deserializes from SEC1 compressed/uncompressed point format.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(
            P256VerifyingKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::InvalidSec1Point)?,
        ))
    }

    /// Returns a reference to the inner ECDSA verifying key.
    pub fn inner(&self) -> &P256VerifyingKey {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UNCOMPRESSED_POINT_SIZE;

    #[test]
    fn signatures_are_deterministic() {
        let message = b"test message for signing";

        let keypair = SigningKeyPair::generate();
        (0..100)
            .map(|_| keypair.sign(message).unwrap())
            .collect::<Vec<_>>()
            .windows(2)
            .for_each(|slice| assert_eq!(slice[0], slice[1]));
    }

    #[test]
    fn signature_verification_works() {
        let message = b"test message for signing";

        let keypair = SigningKeyPair::generate();
        let signature = keypair.sign(message).unwrap();

        assert!(keypair.public_key().verify(message, &signature).is_ok());
    }

    #[test]
    fn signature_verification_rejects_wrong_signature() {
        let message = b"test message for signing";

        let alice_keypair = SigningKeyPair::generate();
        let signature = alice_keypair.sign(message).unwrap();

        let bob_public_key = SigningKeyPair::generate().public_key();

        assert!(matches!(
            bob_public_key.verify(message, &signature).unwrap_err(),
            CryptoError::SignatureVerificationFailed
        ));
    }

    #[test]
    fn public_key_roundtrip_works() {
        let message = b"test message for signing";

        let keypair = SigningKeyPair::generate();
        let public_key_bytes = keypair.public_key().to_bytes();
        let signature = keypair.sign(message).unwrap();

        let public_key = VerifyingKey::from_bytes(&public_key_bytes).unwrap();

        assert!(public_key.verify(message, &signature).is_ok());
    }

    #[test]
    fn private_key_roundtrip_works() {
        let keypair = SigningKeyPair::generate();
        let private_bytes1 = keypair.private_key_bytes();

        let keypair2 = SigningKeyPair::from_private_bytes(&private_bytes1).unwrap();
        let private_bytes2 = keypair2.private_key_bytes();

        assert_eq!(private_bytes1, private_bytes2);
    }

    #[test]
    fn invalid_private_key_bytes_fail() {
        let too_short = vec![0u8; 16];
        let too_long = vec![0u8; 64];
        let all_zeros = vec![0u8; 32];
        let invalid_scalar = vec![0xFFu8; 32];

        assert!(matches!(
            SigningKeyPair::from_private_bytes(&too_short),
            Err(CryptoError::InvalidPrivateKey)
        ));
        assert!(matches!(
            SigningKeyPair::from_private_bytes(&too_long),
            Err(CryptoError::InvalidPrivateKey)
        ));
        assert!(matches!(
            SigningKeyPair::from_private_bytes(&all_zeros),
            Err(CryptoError::InvalidPrivateKey)
        ));
        assert!(matches!(
            SigningKeyPair::from_private_bytes(&invalid_scalar),
            Err(CryptoError::InvalidPrivateKey)
        ));
    }

    #[test]
    fn keypair_generates_different_keys() {
        let keypair1 = SigningKeyPair::generate();
        let keypair2 = SigningKeyPair::generate();

        assert_ne!(keypair1.private_key_bytes(), keypair2.private_key_bytes());
        assert_ne!(
            keypair1.public_key().to_bytes(),
            keypair2.public_key().to_bytes()
        );
    }

    #[test]
    fn signature_verification_fails_for_tampered_message() {
        let message = b"original message";
        let tampered_message = b"tampered message";

        let keypair = SigningKeyPair::generate();
        let signature = keypair.sign(message).unwrap();

        assert!(matches!(
            keypair
                .public_key()
                .verify(tampered_message, &signature)
                .unwrap_err(),
            CryptoError::SignatureVerificationFailed
        ));
    }

    #[test]
    fn signature_verification_fails_for_tampered_signature() {
        let message = b"test message";
        let keypair = SigningKeyPair::generate();
        let public_key = keypair.public_key();

        let mut signature = keypair.sign(message).unwrap();
        signature[0] ^= 0x01;

        let result = public_key.verify(message, &signature).unwrap_err();
        assert!(
            matches!(result, CryptoError::SignatureVerificationFailed)
                || matches!(result, CryptoError::SignatureDeserializationFailed)
        );
    }

    #[test]
    fn signature_verification_fails_for_invalid_signature_format() {
        let message = b"test message";
        let keypair = SigningKeyPair::generate();
        let public_key = keypair.public_key();

        let invalid_signature = vec![0u8; 32];
        let too_long_signature = vec![0u8; 128];

        assert!(matches!(
            public_key.verify(message, &invalid_signature).unwrap_err(),
            CryptoError::SignatureDeserializationFailed
        ));
        assert!(matches!(
            public_key.verify(message, &too_long_signature).unwrap_err(),
            CryptoError::SignatureDeserializationFailed
        ));
    }

    #[test]
    fn empty_message_signing_works() {
        let keypair = SigningKeyPair::generate();
        let public_key = keypair.public_key();
        let empty_message = b"";

        let signature = keypair.sign(empty_message).unwrap();
        assert!(public_key.verify(empty_message, &signature).is_ok());
    }

    #[test]
    fn large_message_signing_works() {
        let keypair = SigningKeyPair::generate();
        let public_key = keypair.public_key();
        let large_message = vec![0x42u8; 100_000];

        let signature = keypair.sign(&large_message).unwrap();
        assert!(public_key.verify(&large_message, &signature).is_ok());
    }

    #[test]
    fn signature_consistency_across_multiple_keypairs() {
        let message = b"consistency test message";
        let keypair1 = SigningKeyPair::generate();
        let keypair2 = SigningKeyPair::generate();

        let signature1 = keypair1.sign(message).unwrap();
        let signature2 = keypair2.sign(message).unwrap();

        assert_ne!(signature1, signature2);

        assert!(keypair1.public_key().verify(message, &signature1).is_ok());
        assert!(keypair2.public_key().verify(message, &signature2).is_ok());

        assert!(matches!(
            keypair1
                .public_key()
                .verify(message, &signature2)
                .unwrap_err(),
            CryptoError::SignatureVerificationFailed
        ));
        assert!(matches!(
            keypair2
                .public_key()
                .verify(message, &signature1)
                .unwrap_err(),
            CryptoError::SignatureVerificationFailed
        ));
    }

    #[test]
    fn verifying_key_from_invalid_sec1_fails() {
        let invalid_sec1_point = vec![0x02u8; UNCOMPRESSED_POINT_SIZE];
        let invalid_prefix = {
            let mut point = vec![0x04u8; UNCOMPRESSED_POINT_SIZE];
            point[0] = 0x05;
            point
        };
        let malformed_point = vec![0x04u8; 32];

        assert!(matches!(
            VerifyingKey::from_bytes(&invalid_sec1_point),
            Err(CryptoError::InvalidSec1Point)
        ));
        assert!(matches!(
            VerifyingKey::from_bytes(&invalid_prefix),
            Err(CryptoError::InvalidSec1Point)
        ));
        assert!(matches!(
            VerifyingKey::from_bytes(&malformed_point),
            Err(CryptoError::InvalidSec1Point)
        ));
    }

    #[test]
    fn signature_size_is_correct() {
        let keypair = SigningKeyPair::generate();
        let message = b"signature size test";

        let signature = keypair.sign(message).unwrap();

        assert_eq!(signature.len(), 64);
    }
}
