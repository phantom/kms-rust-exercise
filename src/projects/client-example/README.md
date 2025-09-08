# Client Example

**Demonstration Client** - Shows complete import/export workflow with the KMS system.

## Overview

The Client Example demonstrates how external applications should interact with the KMS API service to perform encryption
and decryption operations. It showcases the complete workflow while maintaining proper security boundaries by never
communicating directly with the secure environment.

## Purpose

This client serves as:

- **Reference implementation** for KMS API integration
- **End-to-end workflow demonstration** of encryption/decryption
- **Testing tool** to verify the KMS system functionality
- **Integration example** for external applications

## Workflow Demonstration

The client example demonstrates a complete round-trip workflow:

1. **Public Key Retrieval**: Fetches the public key from the secure environment via KMS API
2. **Data Encryption**: Encrypts a secret message using the KMS API
3. **Data Decryption**: Decrypts the encrypted data back to original form
4. **Verification**: Confirms that the decrypted message matches the original

## Features

- **Base64 Encoding**: Handles proper encoding/decoding of binary data
- **HTTP Client**: Uses `reqwest` for reliable HTTP communication
- **Error Handling**: Basic error handling for network and API calls
- **Verification Logic**: Ensures data integrity throughout the process

## Configuration

- **KMS API URL**: http://localhost:3002
- **Test Message**: "Hello, this is a secret message!"

## Running the Client

The client should be run **after** both the secure environment and KMS API services are running:

```bash
# 1. Start secure environment (Terminal 1)
cargo run --bin secure-environment

# 2. Start KMS API (Terminal 2)
cargo run --bin kms-api

# 3. Run client example (Terminal 3)
cargo run --bin client-example
```

## Dependencies

- **reqwest**: HTTP client for API communication
- **serde**: JSON serialization/deserialization
- **base64**: Base64 encoding/decoding for binary data
- **tokio**: Async runtime

## Security Notes

- **No Direct Secure Environment Access**: Client communicates only with KMS API
- **Proper Encoding**: All binary data is base64-encoded for JSON transport
- **Trust Boundary Respect**: Maintains separation between trusted and untrusted components
- **Data Verification**: Includes verification logic to ensure data integrity

## Extension Points

This example can be extended to demonstrate:

- **Import Session Workflow**: Starting and completing import sessions
- **Export Functionality**: Exporting wallets encrypted for specific public keys
- **Error Scenarios**: Handling various error conditions
- **Batch Operations**: Processing multiple encryption/decryption requests
- **Session Management**: Managing persistent sessions for complex operations

## Development Notes

- Uses hardcoded test data for simplicity
- Includes basic error handling (`.unwrap()` calls)
- Production clients should implement robust error handling
- Consider connection pooling and retry logic for production use