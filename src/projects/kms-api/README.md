# KMS API Service

**Untrusted Component** - API Coordinator for the KMS system.

> **⚠️ CANDIDATE TASK**: This is a skeleton service with basic proxy endpoints. You need to implement the PKI
> import/export API endpoints as specified below.

## Overview

The KMS API Service is the **untrusted component** of the KMS architecture. It runs on port 5002 and acts as a
coordinator between clients and the secure environment, providing a client-facing API while ensuring all cryptographic
operations are delegated to the trusted secure environment.

**Current State**: Basic proxy for encrypt/decrypt operations
**Required**: Full PKI import/export API endpoints

## Security Model

- **Untrusted Environment**: Cannot perform any cryptographic operations directly
- **Coordinator Role**: Acts as a proxy between clients and the secure environment
- **No Crypto Access**: All encryption/decryption requests are forwarded to the secure environment
- **Trust Boundary**: Clear separation between trusted and untrusted components

## Responsibilities

- **Client-facing API endpoints** for external access
- **Coordination of requests** to secure environment service
- **No direct cryptographic operations** - all crypto is delegated
- **Service health monitoring** and status reporting
- **Request/response proxy** between clients and secure environment

## Configuration

- **Port**: 5002
- **Bind Address**: 0.0.0.0:5002
- **Secure Environment URL**: http://localhost:5001

## Running the Service

The KMS API service should be started **after** the secure environment service:

```bash
# Ensure secure-environment is running first
cargo run --bin secure-environment

# Then start the KMS API in a new terminal
cargo run --bin kms-api
```

## Dependencies

- **axum**: Web framework for HTTP server
- **reqwest**: HTTP client for communicating with secure environment
- **serde**: Serialization/deserialization for JSON handling
- **tokio**: Async runtime

## Architecture Flow

```
Client → KMS API (port 5002) → Secure Environment (port 5001)
       ←                    ←
```

1. **Client Request**: Client sends request to KMS API
2. **Request Forwarding**: KMS API forwards request to secure environment
3. **Secure Processing**: Secure environment performs cryptographic operations
4. **Response Relay**: KMS API relays response back to client

## Security Constraints

- **No Cryptographic Operations**: This service CANNOT perform encryption, decryption, or key generation
- **Proxy Only**: Acts purely as a request/response proxy
- **Trust Boundary Enforcement**: Ensures separation between trusted and untrusted components
- **No Key Storage**: Does not store or cache any cryptographic keys or sensitive data

## Error Handling

The service includes basic error handling and will return appropriate HTTP status codes and error messages. All
cryptographic errors are handled by the secure environment and passed through to the client.

## Future Extensions

This service can be extended to include:

- Authentication and authorization
- Request logging and monitoring
- Rate limiting and throttling
- Load balancing across multiple secure environments
- Session management for import/export operations