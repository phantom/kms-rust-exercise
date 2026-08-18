# Agent Instructions

## Repository purpose
This Rust workspace is a coding exercise for a private KMS import and export service with an explicit trusted secure-environment boundary.

## Layout
- `src/projects/secure-environment/`: trusted service for all cryptographic operations.
- `src/projects/kms-api/`: untrusted client-facing coordinator.
- `src/projects/client-example/`: import and export workflow demonstration.
- `src/libs/secure-key/`: shared key and cryptography implementation.

## Development commands
Rust 1.85.0 or later is required.

- `cargo test`: run the full workspace test suite.
- `cargo run --bin secure-environment`: start the trusted service on port 3000.
- `cargo run --bin kms-api`: start the API service on port 3002.
- `cargo run --bin client-example`: run the demonstration client after both services are available.

## Contribution constraints
- Keep key generation, encryption, decryption, signing, and randomness inside the secure-environment service.
- Never perform cryptographic operations directly in the untrusted KMS API.
- Encrypt wallet data at rest with the TEE-resident master key.
- Preserve the trusted and untrusted component separation described in `README.md`.
