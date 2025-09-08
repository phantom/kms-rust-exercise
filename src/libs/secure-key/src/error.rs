//! Error types for the cryptographic library.

/// Cryptographic operation errors.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// I/O operation error.
    #[error("I/O Error: {0}")]
    IoError(#[from] std::io::Error),
    /// Symmetric encryption/decryption failure.
    #[error("Symmetric cryptographic operation failed")]
    SymmetricOperationFailed,
    /// Symmetric encryption/decryption failure.
    #[error("Asymmetric cryptographic operation failed")]
    AsymmetricOperationFailed,
    /// Public key deserialization error.
    #[error("Public key deserialization failed")]
    PublicKeyDeserializationFailed,
    /// Invalid public key byte length.
    #[error("Invalid public key length")]
    InvalidPublicKeyLength,
    /// Signature deserialization error.
    #[error("Signature deserialization failed")]
    SignatureDeserializationFailed,
    /// Digital signature verification failure.
    #[error("Signature verification failed")]
    SignatureVerificationFailed,
    /// Invalid private key format.
    #[error("Invalid private key")]
    InvalidPrivateKey,
    /// Invalid SEC1 point encoding.
    #[error("Invalid SEC1 encoded point")]
    InvalidSec1Point,
    /// Key derivation operation failure.
    #[error("Key derivation failed")]
    KeyDerivationFailed,
    /// Length conversion error.
    #[error("Length conversion error")]
    LengthConversionError,
}
