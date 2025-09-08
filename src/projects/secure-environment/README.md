# Secure Environment Service

**Trusted Component** - Handles all cryptographic operations within the KMS system.

> **⚠️ CANDIDATE TASK**: This is a skeleton service with basic encrypt/decrypt endpoints. You need to implement the PKI
> import/export functionality as specified below.

## Overview

The Secure Environment Service is the **trusted component** of the KMS architecture. It runs in isolation on port 3000
and is responsible for all cryptographic operations, ensuring that sensitive operations never occur in untrusted
environments.

**Current State**: Basic symmetric encryption/decryption service
**Required**: Full PKI import/export functionality

## Security Model

- **Trusted Execution Environment (TEE)**: All cryptographic operations run within secure-environment service
- **Key Management**: Uses a single TEE-resident `RootKey` for all encryption operations
- **Isolation**: No direct client access - only accessible through the KMS API service
- **Cryptographic Security**:
    - **AES-256-GCM**: Authenticated symmetric encryption
    - **P-256 ECDSA**: Digital signatures for authenticity
    - **ECIES**: Hybrid encryption for asymmetric operations
    - **HKDF**: Secure key derivation with domain separation

## Responsibilities

- **Key generation and management** using `RootKey` from seed
- **Symmetric encryption/decryption** (AES-GCM) for wallet data
- **Public key exposure** for client verification
- **Secure cryptographic operations isolation**
- **All secure-environment service calls happen here**

## Configuration

- **Port**: 3000
- **Bind Address**: 0.0.0.0:3000
- **Root Key**: Generated from a fixed 32-byte seed `[7u8; 32]`

## Running the Service

The Secure Environment service **must be started first** before any other components:

```bash
cargo run --bin secure-environment
```

## Dependencies

- **axum**: Web framework for HTTP server
- **base64**: Base64 encoding/decoding
- **secure_key**: Custom secure key library with `RootKey` implementation
- **serde**: Serialization/deserialization
- **tokio**: Async runtime

## Security Notes

1. **Trust Boundary**: This service represents the trust boundary - all cryptographic operations must occur here
2. **No Direct Access**: Clients should never communicate directly with this service
3. **Master Key**: All wallet data is encrypted with a single TEE-resident key
4. **Authenticated Encryption**: Uses AES-GCM for authenticated encryption
5. **Secure Seed**: Uses a deterministic seed for reproducible key generation (development only)

## Implementation Requirements

All implementations must ensure:

- Cryptographic operations run within secure-environment service
- No sensitive data leaves the secure environment unencrypted
- All encryption uses authenticated encryption (AES-GCM)
- Proper error handling without information leakage