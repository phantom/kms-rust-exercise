# Secure Key Library

A comprehensive Rust cryptographic library providing key management, encryption, and digital signature functionality. This library combines symmetric encryption, asymmetric encryption (ECIES), and ECDSA digital signatures into a unified interface.

## Features

- **Unified Key Management**: Single root key derivation for multiple cryptographic operations
- **Symmetric Encryption**: AES-GCM encryption for fast data encryption
- **Asymmetric Encryption**: ECIES (Elliptic Curve Integrated Encryption Scheme) using X25519 and P-256 curves
- **Digital Signatures**: ECDSA signatures using P-256 curve
- **Deterministic Key Derivation**: HKDF-based key derivation from root seed
- **Memory Safety**: Automatic zeroization of sensitive key material
- **Comprehensive Testing**: Full test coverage including edge cases

## Core Components

### `RootKey`
The main cryptographic key manager that provides:
- Random key generation
- Deterministic key derivation from seed
- Symmetric encryption/decryption
- Asymmetric decryption
- Digital signature creation
- Public key extraction

### `PublicKeySet`
Public key container for encryption and signature verification:
- Asymmetric encryption to public keys
- Digital signature verification
- Key serialization/deserialization
- SEC1 uncompressed point format support

## Usage

### Creating Keys

```rust
use secure_key::RootKey;

// Generate new random keys
let key_manager = RootKey::new_random()?;

// Or create from existing seed (deterministic)
let seed = [42u8; 32]; // 32-byte seed
let key_manager = RootKey::from_seed(&seed)?;
```

### Symmetric Encryption

```rust
let plaintext = b"sensitive data";

let ciphertext = key_manager.encrypt_symmetric(plaintext)?;
let decrypted = key_manager.decrypt_symmetric(&ciphertext)?;

assert_eq!(decrypted, plaintext);
```

### Asymmetric Encryption

```rust
let public_keys = key_manager.public_keys();
let plaintext = b"message for recipient";

// Encrypt with public key
let ciphertext = public_keys.encrypt(plaintext)?;

// Decrypt with private key
let decrypted = key_manager.decrypt_asymmetric(&ciphertext)?;

assert_eq!(decrypted, plaintext);
```

### Digital Signatures

```rust
let message = b"document to sign";
let public_keys = key_manager.public_keys();

// Create signature
let signature = key_manager.create_signature(message)?;

// Verify signature
public_keys.verify_signature(message, &signature)?;
```

### Public Key Serialization

```rust
let public_keys = key_manager.public_keys();

// Serialize to bytes
let bytes = public_keys.to_bytes();

// Deserialize from bytes
let restored = PublicKeySet::from_bytes(&bytes)?;
```

## Security Features

- **Domain Separation**: Different cryptographic operations use separate key derivation domains
- **Memory Protection**: Sensitive key material is automatically zeroized on drop
- **Randomized Encryption**: Each encryption operation uses fresh randomness, preventing plaintext attacks
- **Deterministic Signatures**: Signatures are deterministic for the same key and message
- **Secure Curves**: Uses well-established P-256 and X25519 elliptic curves

## Dependencies

- **aes-gcm**: Symmetric encryption
- **ecies**: Elliptic curve integrated encryption scheme
- **p256**: P-256 curve operations and ECDSA
- **x25519-dalek**: X25519 key exchange
- **hkdf**: HMAC-based key derivation
- **sha2**: SHA-256 hashing
- **zeroize**: Memory zeroization

## Error Handling

The library uses the `CryptoError` enum for comprehensive error handling:

- `SymmetricOperationFailed`: Symmetric encryption/decryption errors
- `AsymmetricOperationFailed`: Asymmetric encryption/decryption errors
- `SignatureVerificationFailed`: Invalid signature verification
- `InvalidPublicKeyLength`: Malformed public key data
- `KeyDerivationFailed`: Key derivation errors

## Testing

Run the test suite:

```bash
cargo test
```

The library includes comprehensive tests covering:
- Key generation and derivation
- Encryption/decryption roundtrips
- Signature creation and verification
- Error conditions and edge cases
- Cross-compatibility between different key instances

## Thread Safety

The `RootKey` and `PublicKeySet` types implement `Clone` but are not `Send` or `Sync` by default. Create separate instances for each thread or use appropriate synchronization.

## Performance Considerations

- Symmetric encryption is fastest for large data
- Asymmetric encryption has size limitations and is slower
- Key derivation is computationally expensive - cache keys when possible
- Signature verification is faster than signature creation