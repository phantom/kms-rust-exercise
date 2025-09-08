use aes_gcm::SymmetricCipher;
use ecies::consts::PUBLIC_KEY_SIZE;
use zeroize::ZeroizeOnDrop;

use crate::{
    ecies_encryption::{EciesKeyPair, EciesPublicKey},
    signature::{SigningKeyPair, VerifyingKey},
    utils::{ROOT_SEED_SIZE, derive_key, random_bytes},
};

pub use crate::error::CryptoError;
use crate::utils::UNCOMPRESSED_POINT_SIZE;

/// Domain separation for encryption key derivation
pub const ASYM_ENCRYPT_DOMAIN: &[u8] = b"asym_encrypt";
/// Domain separation for signing key derivation
pub const SIGNING_DOMAIN: &[u8] = b"sign";
/// Domain separation for symmetric key derivation
pub const SYMM_ENCRYPT: &[u8] = b"sym_encrypt";

pub mod aes_gcm;
pub mod ecies_encryption;
pub mod error;
pub mod signature;
pub mod utils;

/// Complete cryptographic key manager supporting encryption, signing, and symmetric operations.
#[derive(ZeroizeOnDrop, Clone)]
pub struct RootKey {
    encryption_keypair: EciesKeyPair,
    signing_keypair: SigningKeyPair,
    root_seed: [u8; ROOT_SEED_SIZE],
    symmetric_cipher: SymmetricCipher,
}

impl RootKey {
    /// Creates a new key manager with randomly generated keys.
    pub fn new_random() -> Result<Self, CryptoError> {
        let root_seed = random_bytes::<ROOT_SEED_SIZE>();
        Self::from_seed(&root_seed)
    }

    /// Creates a digital signature for the given message.
    pub fn create_signature(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.signing_keypair.sign(message)
    }

    pub fn verify_signature(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        self.public_keys().verify_signature(message, signature)
    }

    /// Encrypts data using symmetric encryption.
    pub fn encrypt_symmetric(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.symmetric_cipher.encrypt(data)
    }

    /// Decrypts data using symmetric encryption.
    pub fn decrypt_symmetric(&self, encrypted_data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.symmetric_cipher.decrypt(encrypted_data)
    }

    /// Decrypts data encrypted to this manager's public key.
    pub fn decrypt_asymmetric(&self, encrypted_data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.encryption_keypair.decrypt(encrypted_data)
    }

    /// Returns the public key components.
    pub fn public_keys(&self) -> PublicKeySet {
        PublicKeySet {
            encryption_key: self.encryption_keypair.public_key(),
            verification_key: self.signing_keypair.public_key(),
        }
    }

    /// Creates a key manager from an existing root seed.
    pub fn from_seed(root_seed: &[u8; ROOT_SEED_SIZE]) -> Result<Self, CryptoError> {
        let encryption_secret = derive_key(root_seed, ASYM_ENCRYPT_DOMAIN)?;
        let signing_secret = derive_key(root_seed, SIGNING_DOMAIN)?;
        let symmetric_secret = derive_key(root_seed, SYMM_ENCRYPT)?;

        Ok(Self {
            encryption_keypair: EciesKeyPair::from_private_bytes(encryption_secret),
            signing_keypair: SigningKeyPair::from_private_bytes(&signing_secret)?,
            root_seed: *root_seed,
            symmetric_cipher: SymmetricCipher::from_key_bytes(symmetric_secret)?,
        })
    }

    /// Returns a reference to the underlying ECDSA signing key.
    pub fn ecdsa_signing_key(&self) -> &p256::ecdsa::SigningKey {
        self.signing_keypair.inner()
    }
}

/// Public key set for encryption and signature verification.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKeySet {
    encryption_key: EciesPublicKey,
    verification_key: VerifyingKey,
}

impl PublicKeySet {
    /// Encrypts a message to this public key set.
    pub fn encrypt(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.encryption_key.encrypt(message)
    }

    /// Verifies a digital signature against a message.
    pub fn verify_signature(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        self.verification_key.verify(message, signature)
    }

    /// Serializes both public keys as concatenated SEC1 uncompressed points.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encryption_key
            .to_bytes()
            .iter()
            .chain(self.verification_key.to_bytes().iter())
            .copied()
            .collect()
    }

    /// Deserializes public keys from concatenated `encryption_key` and `verification_key` bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != PUBLIC_KEY_SIZE + UNCOMPRESSED_POINT_SIZE {
            return Err(CryptoError::InvalidPublicKeyLength);
        }

        let (encrypt_bytes, verify_bytes) = bytes.split_at(PUBLIC_KEY_SIZE);

        Ok(Self {
            encryption_key: EciesPublicKey::from_bytes(encrypt_bytes)?,
            verification_key: VerifyingKey::from_bytes(verify_bytes)?,
        })
    }

    /// Returns the encryption public key bytes in SEC1 uncompressed format.
    pub fn encryption_public_key_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.encryption_key.to_bytes()
    }

    /// Returns the signing public key bytes in SEC1 uncompressed format.
    pub fn signing_public_key_bytes(&self) -> Box<[u8]> {
        self.verification_key.to_bytes()
    }

    /// Returns a reference to the ECDSA verifying key.
    pub fn ecdsa_verifying_key(&self) -> &p256::ecdsa::VerifyingKey {
        self.verification_key.inner()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::ROOT_SEED_SIZE;
    use ecies::consts::PUBLIC_KEY_SIZE;

    #[test]
    fn new_random_creates_valid_key_manager() {
        let key_manager = RootKey::new_random().unwrap();
        let public_keys = key_manager.public_keys();

        assert_eq!(
            public_keys.encryption_public_key_bytes().len(),
            PUBLIC_KEY_SIZE,
        );
        assert_eq!(
            public_keys.signing_public_key_bytes().len(),
            UNCOMPRESSED_POINT_SIZE
        );
    }

    #[test]
    fn from_seed_creates_deterministic_keys() {
        let seed = [42u8; ROOT_SEED_SIZE];

        let key_manager1 = RootKey::from_seed(&seed).unwrap();
        let key_manager2 = RootKey::from_seed(&seed).unwrap();

        assert_eq!(
            key_manager1.public_keys().to_bytes(),
            key_manager2.public_keys().to_bytes()
        );
    }

    #[test]
    fn symmetric_encryption_roundtrip() {
        let key_manager = RootKey::new_random().unwrap();
        let plaintext = b"test message for symmetric encryption";

        let ciphertext = key_manager.encrypt_symmetric(plaintext).unwrap();
        let decrypted = key_manager.decrypt_symmetric(&ciphertext).unwrap();

        assert_eq!(decrypted, plaintext);
        assert_ne!(ciphertext, plaintext);
    }

    #[test]
    fn asymmetric_encryption_roundtrip() {
        let key_manager = RootKey::new_random().unwrap();
        let public_keys = key_manager.public_keys();
        let plaintext = b"test message for asymmetric encryption";

        let ciphertext = public_keys.encrypt(plaintext).unwrap();
        let decrypted = key_manager.decrypt_asymmetric(&ciphertext).unwrap();

        assert_eq!(decrypted, plaintext);
        assert_ne!(ciphertext, plaintext);
    }

    #[test]
    fn signature_creation_and_verification() {
        let key_manager = RootKey::new_random().unwrap();
        let public_keys = key_manager.public_keys();
        let message = b"test message for signing";

        let signature = key_manager.create_signature(message).unwrap();

        assert!(public_keys.verify_signature(message, &signature).is_ok());
    }

    #[test]
    fn signature_verification_fails_for_wrong_message() {
        let key_manager = RootKey::new_random().unwrap();
        let public_keys = key_manager.public_keys();
        let message = b"test message for signing";
        let wrong_message = b"wrong message";

        let signature = key_manager.create_signature(message).unwrap();

        assert!(matches!(
            public_keys
                .verify_signature(wrong_message, &signature)
                .unwrap_err(),
            CryptoError::SignatureVerificationFailed
        ));
    }

    #[test]
    fn signature_verification_fails_for_wrong_public_key() {
        let key_manager1 = RootKey::new_random().unwrap();
        let key_manager2 = RootKey::new_random().unwrap();
        let public_keys2 = key_manager2.public_keys();
        let message = b"test message for signing";

        let signature = key_manager1.create_signature(message).unwrap();

        assert!(matches!(
            public_keys2
                .verify_signature(message, &signature)
                .unwrap_err(),
            CryptoError::SignatureVerificationFailed
        ));
    }

    #[test]
    fn different_key_managers_cannot_decrypt_each_others_data() {
        let key_manager1 = RootKey::new_random().unwrap();
        let key_manager2 = RootKey::new_random().unwrap();
        let plaintext = b"test message";

        let ciphertext = key_manager1.encrypt_symmetric(plaintext).unwrap();

        assert!(matches!(
            key_manager2.decrypt_symmetric(&ciphertext).unwrap_err(),
            CryptoError::SymmetricOperationFailed
        ));
    }

    #[test]
    fn public_key_set_serialization_roundtrip() {
        let key_manager = RootKey::new_random().unwrap();
        let public_keys = key_manager.public_keys();

        let serialized = public_keys.to_bytes();
        let deserialized = PublicKeySet::from_bytes(&serialized).unwrap();

        let message = b"test message";
        let signature = key_manager.create_signature(message).unwrap();

        assert!(deserialized.verify_signature(message, &signature).is_ok());
    }

    #[test]
    fn public_key_set_invalid_length_fails() {
        let too_short = vec![0u8; 64];
        let too_long = vec![0u8; 132];

        assert!(matches!(
            PublicKeySet::from_bytes(&too_short).unwrap_err(),
            CryptoError::InvalidPublicKeyLength
        ));
        assert!(matches!(
            PublicKeySet::from_bytes(&too_long).unwrap_err(),
            CryptoError::InvalidPublicKeyLength
        ));
    }

    #[test]
    fn encryption_with_deterministic_keys_produces_different_ciphertexts() {
        let seed = [1u8; ROOT_SEED_SIZE];
        let key_manager = RootKey::from_seed(&seed).unwrap();
        let public_keys = key_manager.public_keys();
        let plaintext = b"same message";

        let ciphertext1 = public_keys.encrypt(plaintext).unwrap();
        let ciphertext2 = public_keys.encrypt(plaintext).unwrap();

        assert_ne!(ciphertext1, ciphertext2);

        let decrypted1 = key_manager.decrypt_asymmetric(&ciphertext1).unwrap();
        let decrypted2 = key_manager.decrypt_asymmetric(&ciphertext2).unwrap();

        assert_eq!(decrypted1, plaintext);
        assert_eq!(decrypted2, plaintext);
    }

    #[test]
    fn symmetric_encryption_with_deterministic_keys_produces_different_ciphertexts() {
        let seed = [1u8; ROOT_SEED_SIZE];
        let key_manager = RootKey::from_seed(&seed).unwrap();
        let plaintext = b"same message";

        let ciphertext1 = key_manager.encrypt_symmetric(plaintext).unwrap();
        let ciphertext2 = key_manager.encrypt_symmetric(plaintext).unwrap();

        assert_ne!(ciphertext1, ciphertext2);

        let decrypted1 = key_manager.decrypt_symmetric(&ciphertext1).unwrap();
        let decrypted2 = key_manager.decrypt_symmetric(&ciphertext2).unwrap();

        assert_eq!(decrypted1, plaintext);
        assert_eq!(decrypted2, plaintext);
    }

    #[test]
    fn signatures_are_deterministic_for_same_key_manager() {
        let key_manager = RootKey::new_random().unwrap();
        let message = b"test message for deterministic signing";

        let signatures: Vec<Vec<u8>> = (0..10)
            .map(|_| key_manager.create_signature(message).unwrap())
            .collect();

        for window in signatures.windows(2) {
            assert_eq!(window[0], window[1]);
        }
    }

    #[test]
    fn empty_message_encryption_and_signing_works() {
        let key_manager = RootKey::new_random().unwrap();
        let public_keys = key_manager.public_keys();
        let empty_message = b"";

        let symmetric_ciphertext = key_manager.encrypt_symmetric(empty_message).unwrap();
        let symmetric_decrypted = key_manager
            .decrypt_symmetric(&symmetric_ciphertext)
            .unwrap();
        assert_eq!(symmetric_decrypted, empty_message);

        let asymmetric_ciphertext = public_keys.encrypt(empty_message).unwrap();
        let asymmetric_decrypted = key_manager
            .decrypt_asymmetric(&asymmetric_ciphertext)
            .unwrap();
        assert_eq!(asymmetric_decrypted, empty_message);

        let signature = key_manager.create_signature(empty_message).unwrap();
        assert!(
            public_keys
                .verify_signature(empty_message, &signature)
                .is_ok()
        );
    }

    #[test]
    fn large_message_encryption_and_signing_works() {
        let key_manager = RootKey::new_random().unwrap();
        let public_keys = key_manager.public_keys();
        let large_message = vec![42u8; 10000];

        let symmetric_ciphertext = key_manager.encrypt_symmetric(&large_message).unwrap();
        let symmetric_decrypted = key_manager
            .decrypt_symmetric(&symmetric_ciphertext)
            .unwrap();
        assert_eq!(symmetric_decrypted, large_message);

        let asymmetric_ciphertext = public_keys.encrypt(&large_message).unwrap();
        let asymmetric_decrypted = key_manager
            .decrypt_asymmetric(&asymmetric_ciphertext)
            .unwrap();
        assert_eq!(asymmetric_decrypted, large_message);

        let signature = key_manager.create_signature(&large_message).unwrap();
        assert!(
            public_keys
                .verify_signature(&large_message, &signature)
                .is_ok()
        );
    }

    #[test]
    fn key_derivation_domains_produce_different_keys() {
        let seed = [123u8; ROOT_SEED_SIZE];
        let key_manager1 = RootKey::from_seed(&seed).unwrap();
        let key_manager2 = RootKey::from_seed(&seed).unwrap();

        let public_keys1 = key_manager1.public_keys();
        let public_keys2 = key_manager2.public_keys();

        assert_eq!(public_keys1.to_bytes(), public_keys2.to_bytes());

        let message = b"test cross-verification";
        let signature1 = key_manager1.create_signature(message).unwrap();
        let signature2 = key_manager2.create_signature(message).unwrap();

        assert_eq!(signature1, signature2);
        assert!(public_keys2.verify_signature(message, &signature1).is_ok());
        assert!(public_keys1.verify_signature(message, &signature2).is_ok());
    }

    #[test]
    fn ecdsa_key_access_works() {
        use p256::ecdsa::signature::{Signer, Verifier};

        let key_manager = RootKey::new_random().unwrap();
        let public_keys = key_manager.public_keys();

        let signing_key = key_manager.ecdsa_signing_key();
        let verifying_key = public_keys.ecdsa_verifying_key();

        let message = b"direct ECDSA test";
        let signature: p256::ecdsa::Signature = signing_key.sign(message);

        assert!(verifying_key.verify(message, &signature).is_ok());
    }
}
