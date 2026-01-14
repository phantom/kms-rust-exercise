# Start docker-compose services
compose:
    docker-compose up -d

# Start both services in parallel with cargo watch
dev:
    #!/usr/bin/env bash
    cargo watch -x 'run --bin secure-environment' & \
    cargo watch -x 'run --bin kms-api' & \
    wait

# Start secure-environment with cargo watch
dev-secure:
    cargo watch -x 'run --bin secure-environment'

# Start kms-api with cargo watch
dev-api:
    cargo watch -x 'run --bin kms-api'

# Run client-example
client:
    cargo run --bin client-example
