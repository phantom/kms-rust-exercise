//! Symmetric encryption implementation using AES-256-GCM.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use borsh::{BorshDeserialize, BorshSerialize};
use zeroize::ZeroizeOnDrop;

use crate::error::CryptoError;
use crate::utils::random_bytes;

const AES256_KEY_SIZE: usize = 32;
const NONCE_SIZE_BYTES: usize = 12;
const CIPHER_DOMAIN_TAG: &[u8] = b"aes_gcm";

/// AES-256-GCM symmetric cipher for fast encryption/decryption.
#[derive(ZeroizeOnDrop, Clone, PartialEq, Eq)]
pub struct SymmetricCipher {
    key: [u8; AES256_KEY_SIZE],
}

/// Container for symmetric encryption operations.
#[derive(Debug, BorshSerialize, BorshDeserialize)]
pub struct SymmetricEnvelope {
    /// Cipher nonce.
    pub nonce: [u8; NONCE_SIZE_BYTES],
    /// Encrypted payload.
    pub ciphertext: Vec<u8>,
}

impl SymmetricCipher {
    /// Generates a new symmetric cipher with random key.
    pub fn generate() -> Self {
        Self {
            key: *random_bytes::<AES256_KEY_SIZE>(),
        }
    }

    /// Returns the key material.
    pub fn key_bytes(&self) -> &[u8; AES256_KEY_SIZE] {
        &self.key
    }

    /// Creates cipher from key bytes.
    pub fn from_key_bytes(key: [u8; AES256_KEY_SIZE]) -> Result<Self, CryptoError> {
        Ok(Self { key })
    }

    /// Encrypts data and returns serialized envelope.
    ///
    /// # Panics
    /// Panics if the internal key is invalid for AES-256. This should never happen.
    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = {
            let random_bytes = random_bytes::<NONCE_SIZE_BYTES>();
            *Nonce::from_slice(random_bytes.as_slice())
        };
        let payload = Payload {
            aad: CIPHER_DOMAIN_TAG,
            msg: data,
        };

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|_| CryptoError::SymmetricOperationFailed)?;
        let ciphertext = cipher
            .encrypt(&nonce, payload)
            .map_err(|_| CryptoError::SymmetricOperationFailed)?;

        let nonce = nonce.into();
        let envelope = SymmetricEnvelope { nonce, ciphertext };
        Ok(borsh::to_vec(&envelope)?)
    }

    /// Decrypts a serialized envelope and returns plaintext.
    ///
    /// # Panics
    /// Panics if the internal key is invalid for AES-256. This should never happen.
    pub fn decrypt(&self, encrypted_envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let SymmetricEnvelope { nonce, ciphertext } =
            SymmetricEnvelope::try_from_slice(encrypted_envelope)?;

        let nonce = Nonce::from_slice(&nonce);
        let payload = Payload {
            aad: CIPHER_DOMAIN_TAG,
            msg: &ciphertext,
        };

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|_| CryptoError::SymmetricOperationFailed)?;
        cipher
            .decrypt(nonce, payload)
            .map_err(|_| CryptoError::SymmetricOperationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let plaintext = b"test message for symmetric encryption";

        let cipher = SymmetricCipher::generate();

        let ciphertext = cipher.encrypt(plaintext).unwrap();
        let decrypted = cipher.decrypt(&ciphertext).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn key_roundtrip_works() {
        let cipher_original = SymmetricCipher::generate();
        let key_bytes = *cipher_original.key_bytes();

        let cipher_reconstructed = SymmetricCipher::from_key_bytes(key_bytes).unwrap();
        let key_bytes_reconstructed = *cipher_reconstructed.key_bytes();

        assert!(cipher_original == cipher_reconstructed);
        assert_eq!(key_bytes, key_bytes_reconstructed);
    }

    #[test]
    fn tampered_nonce_fails() {
        let plaintext = b"test message for symmetric encryption";
        let cipher = SymmetricCipher::generate();

        let ciphertext = cipher.encrypt(plaintext).unwrap();

        let mut envelope = SymmetricEnvelope::try_from_slice(&ciphertext).unwrap();
        if envelope.nonce[0] == u8::MAX {
            envelope.nonce[0] -= 1;
        } else {
            envelope.nonce[0] += 1;
        }
        let tampered_envelope = borsh::to_vec(&envelope).unwrap();

        let err = cipher.decrypt(&tampered_envelope).unwrap_err();
        assert!(matches!(err, CryptoError::SymmetricOperationFailed));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let plaintext = b"test message for symmetric encryption";
        let cipher = SymmetricCipher::generate();

        let ciphertext = cipher.encrypt(plaintext).unwrap();

        let mut envelope = SymmetricEnvelope::try_from_slice(&ciphertext).unwrap();

        if envelope.ciphertext[0] == u8::MAX {
            envelope.ciphertext[0] -= 1;
        } else {
            envelope.ciphertext[0] += 1;
        }
        let tampered_envelope = borsh::to_vec(&envelope).unwrap();

        let err = cipher.decrypt(&tampered_envelope).unwrap_err();
        assert!(matches!(err, CryptoError::SymmetricOperationFailed));
    }

    #[test]
    fn different_cipher_cannot_decrypt() {
        let plaintext = b"test message for symmetric encryption";
        let cipher1 = SymmetricCipher::generate();
        let cipher2 = SymmetricCipher::generate();

        let ciphertext = cipher1.encrypt(plaintext).unwrap();

        let err = cipher2.decrypt(&ciphertext).unwrap_err();
        assert!(matches!(err, CryptoError::SymmetricOperationFailed));
    }

    #[test]
    fn empty_plaintext_works() {
        let cipher = SymmetricCipher::generate();
        let empty_message = b"";

        let ciphertext = cipher.encrypt(empty_message).unwrap();
        let decrypted = cipher.decrypt(&ciphertext).unwrap();

        assert_eq!(decrypted, empty_message);
        assert!(!ciphertext.is_empty());
    }

    #[test]
    fn large_plaintext_works() {
        let cipher = SymmetricCipher::generate();
        let large_message = vec![0x42u8; 100_000];

        let ciphertext = cipher.encrypt(&large_message).unwrap();
        let decrypted = cipher.decrypt(&ciphertext).unwrap();

        assert_eq!(decrypted, large_message);
    }

    #[test]
    fn same_plaintext_produces_different_ciphertexts() {
        let cipher = SymmetricCipher::generate();
        let plaintext = b"same message";

        let ciphertext1 = cipher.encrypt(plaintext).unwrap();
        let ciphertext2 = cipher.encrypt(plaintext).unwrap();

        assert_ne!(ciphertext1, ciphertext2);

        let decrypted1 = cipher.decrypt(&ciphertext1).unwrap();
        let decrypted2 = cipher.decrypt(&ciphertext2).unwrap();

        assert_eq!(decrypted1, plaintext);
        assert_eq!(decrypted2, plaintext);
    }

    #[test]
    fn envelope_deserialization_fails_on_invalid_data() {
        let cipher = SymmetricCipher::generate();
        let invalid_data = vec![0u8; 10];

        let err = cipher.decrypt(&invalid_data).unwrap_err();
        assert!(matches!(err, CryptoError::IoError(_)));
    }

    #[test]
    fn envelope_serialization_roundtrip() {
        let cipher = SymmetricCipher::generate();
        let plaintext = b"test envelope serialization";

        let ciphertext = cipher.encrypt(plaintext).unwrap();
        let envelope = SymmetricEnvelope::try_from_slice(&ciphertext).unwrap();
        let reserialized = borsh::to_vec(&envelope).unwrap();

        let decrypted = cipher.decrypt(&reserialized).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn cipher_with_known_key_produces_consistent_results() {
        let known_key = [0x01u8; AES256_KEY_SIZE];
        let cipher = SymmetricCipher::from_key_bytes(known_key).unwrap();
        let plaintext = b"deterministic test";

        assert_eq!(cipher.key_bytes(), &known_key);

        let ciphertext1 = cipher.encrypt(plaintext).unwrap();
        let ciphertext2 = cipher.encrypt(plaintext).unwrap();

        assert_ne!(ciphertext1, ciphertext2);

        let decrypted1 = cipher.decrypt(&ciphertext1).unwrap();
        let decrypted2 = cipher.decrypt(&ciphertext2).unwrap();

        assert_eq!(decrypted1, plaintext);
        assert_eq!(decrypted2, plaintext);
    }

    #[test]
    fn nonce_uniqueness_over_multiple_encryptions() {
        let cipher = SymmetricCipher::generate();
        let plaintext = b"nonce uniqueness test";
        let mut nonces = std::collections::HashSet::new();

        for _ in 0..1000 {
            let ciphertext = cipher.encrypt(plaintext).unwrap();
            let envelope = SymmetricEnvelope::try_from_slice(&ciphertext).unwrap();
            assert!(nonces.insert(envelope.nonce), "Duplicate nonce detected");
        }
    }
}
