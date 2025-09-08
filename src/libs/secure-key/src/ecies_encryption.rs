//! Elliptic Curve Integrated Encryption Scheme (ECIES) integration

use ecies::consts::PUBLIC_KEY_SIZE;
use zeroize::ZeroizeOnDrop;

use crate::error::CryptoError;
use crate::utils::{PRIVATE_KEY_SIZE, crypto_rng};

/// ECIES key pair for elliptic curve encryption.
#[derive(ZeroizeOnDrop, Clone)]
pub struct EciesKeyPair(pub x25519_dalek::StaticSecret);

impl EciesKeyPair {
    /// Generates a new ECIES key pair using crypto rng randomness.
    pub fn generate() -> Self {
        Self(x25519_dalek::StaticSecret::random_from_rng(crypto_rng()))
    }

    /// Decrypts data encrypted to this key pair's public key.
    pub fn decrypt(&self, encrypted_envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        ecies::decrypt(self.0.as_bytes(), encrypted_envelope)
            .map_err(|_| CryptoError::AsymmetricOperationFailed)
    }

    /// Returns the corresponding public key.
    pub fn public_key(&self) -> EciesPublicKey {
        EciesPublicKey((&self.0).into())
    }

    /// Creates a key pair from raw private key bytes.
    pub fn from_private_bytes(bytes: [u8; PRIVATE_KEY_SIZE]) -> Self {
        Self(x25519_dalek::StaticSecret::from(bytes))
    }

    /// Exports the private key as raw bytes.
    pub fn private_key_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

/// ECIES public key for encryption.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EciesPublicKey(pub x25519_dalek::PublicKey);

impl EciesPublicKey {
    /// Encrypts a message to this public key.
    pub fn encrypt(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        ecies::encrypt(self.0.as_bytes(), message)
            .map_err(|_| CryptoError::AsymmetricOperationFailed)
    }

    /// Returns the public key as raw bytes.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0.to_bytes()
    }

    /// Creates a public key from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; PUBLIC_KEY_SIZE] = bytes
            .to_vec()
            .try_into()
            .map_err(|_| CryptoError::PublicKeyDeserializationFailed)?;

        Ok(Self(x25519_dalek::PublicKey::from(bytes)))
    }
}

#[cfg(test)]
mod tests_asymmetric {
    use super::*;

    #[test]
    fn basic_encrypt_decrypt_works() {
        let alice_keypair = EciesKeyPair::generate();
        let alice_public = alice_keypair.public_key();

        let plaintext = b"test message for encryption";

        let ciphertext = alice_public.encrypt(plaintext).unwrap();

        let decrypted = alice_keypair.decrypt(&ciphertext).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn wrong_recipient_cannot_decrypt() {
        let alice_keypair = EciesKeyPair::generate();
        let alice_public = alice_keypair.public_key();

        let plaintext = b"test message for encryption";

        let ciphertext = alice_public.encrypt(plaintext).unwrap();

        let bob_keypair = EciesKeyPair::generate();

        assert!(matches!(
            bob_keypair.decrypt(&ciphertext).unwrap_err(),
            CryptoError::AsymmetricOperationFailed
        ));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let alice_keypair = EciesKeyPair::generate();
        let alice_public = alice_keypair.public_key();

        let plaintext = b"test message for encryption";

        let mut ciphertext = alice_public.encrypt(plaintext).unwrap();

        ciphertext.push(0);

        assert!(matches!(
            alice_keypair.decrypt(&ciphertext).unwrap_err(),
            CryptoError::AsymmetricOperationFailed
        ));
    }

    #[test]
    fn private_key_roundtrip_works() {
        let keypair = EciesKeyPair::generate();
        let private_bytes1 = keypair.private_key_bytes();

        let keypair2 = EciesKeyPair::from_private_bytes(private_bytes1.clone().try_into().unwrap());
        let private_bytes2 = keypair2.private_key_bytes();

        assert_eq!(private_bytes1, private_bytes2);
    }

    #[test]
    fn keypair_generates_different_keys() {
        let keypair1 = EciesKeyPair::generate();
        let keypair2 = EciesKeyPair::generate();

        assert_ne!(keypair1.private_key_bytes(), keypair2.private_key_bytes());
        assert_ne!(
            keypair1.public_key().to_bytes(),
            keypair2.public_key().to_bytes()
        );
    }

    #[test]
    fn cross_keypair_encryption_fails() {
        let alice_keypair = EciesKeyPair::generate();
        let alice_public = alice_keypair.public_key();
        let bob_keypair = EciesKeyPair::generate();
        let plaintext = b"cross encryption test";

        let ciphertext = alice_public.encrypt(plaintext).unwrap();

        assert!(matches!(
            bob_keypair.decrypt(&ciphertext).unwrap_err(),
            CryptoError::AsymmetricOperationFailed
        ));
    }

    #[test]
    fn encryption_produces_different_envelopes_each_time() {
        let alice_keypair = EciesKeyPair::generate();
        let alice_public = alice_keypair.public_key();
        let plaintext = b"randomness test";

        let ciphertext1 = alice_public.encrypt(plaintext).unwrap();
        let ciphertext2 = alice_public.encrypt(plaintext).unwrap();

        assert_ne!(ciphertext1, ciphertext2);
    }

    #[test]
    fn large_message_asymmetric_encryption() {
        let alice_keypair = EciesKeyPair::generate();
        let alice_public = alice_keypair.public_key();
        let large_message = vec![0xAAu8; 50_000];

        let ciphertext = alice_public.encrypt(&large_message).unwrap();
        let decrypted = alice_keypair.decrypt(&ciphertext).unwrap();

        assert_eq!(decrypted, large_message);
    }

    #[test]
    fn empty_message_asymmetric_encryption() {
        let alice_keypair = EciesKeyPair::generate();
        let alice_public = alice_keypair.public_key();
        let empty_message = b"";

        let ciphertext = alice_public.encrypt(empty_message).unwrap();
        let decrypted = alice_keypair.decrypt(&ciphertext).unwrap();

        assert_eq!(decrypted, empty_message);
        assert!(!ciphertext.is_empty());
    }

    #[test]
    fn malformed_envelope_data_fails() {
        let alice_keypair = EciesKeyPair::generate();
        let malformed_data = vec![0xFFu8; 100];

        assert!(matches!(
            alice_keypair.decrypt(&malformed_data).unwrap_err(),
            CryptoError::AsymmetricOperationFailed
        ));
    }
}
