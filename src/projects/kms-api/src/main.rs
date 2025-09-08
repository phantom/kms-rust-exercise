use axum::{Router, response::Json, routing::{get, post}, Json as AxumJson};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const SECURE_ENV_SERVICE_URL: &str = "http://localhost:3000";
const KMS_API_PORT: u16 = 3002;

#[derive(Debug, Serialize, Deserialize)]
struct SecureEnvPublicKeyResponse {
    public_key: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptRequest {
    data: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptResponse {
    encrypted_data: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct DecryptRequest {
    encrypted_data: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct DecryptResponse {
    data: String,
}

async fn health_check() -> Json<Value> {
    Json(json!({
        "service": "kms-api",
        "status": "healthy",
        "version": "0.1.0"
    }))
}

async fn get_public_key() -> Json<SecureEnvPublicKeyResponse> {
    let client = reqwest::Client::new();

    let response = client
        .get(&format!("{}/public_key", SECURE_ENV_SERVICE_URL))
        .send()
        .await
        .unwrap();

    let key_response: SecureEnvPublicKeyResponse = response.json().await.unwrap();

    Json(key_response)
}

async fn encrypt(AxumJson(request): AxumJson<EncryptRequest>) -> Json<EncryptResponse> {
    let client = reqwest::Client::new();

    let response = client
        .post(&format!("{}/encrypt", SECURE_ENV_SERVICE_URL))
        .json(&request)
        .send()
        .await
        .unwrap();

    let encrypt_response: EncryptResponse = response.json().await.unwrap();

    Json(encrypt_response)
}

async fn decrypt(AxumJson(request): AxumJson<DecryptRequest>) -> Json<DecryptResponse> {
    let client = reqwest::Client::new();

    let response = client
        .post(&format!("{}/decrypt", SECURE_ENV_SERVICE_URL))
        .json(&request)
        .send()
        .await
        .unwrap();

    let decrypt_response: DecryptResponse = response.json().await.unwrap();

    Json(decrypt_response)
}

#[tokio::main]
async fn main() {
    println!("Starting KMS API service...");
    println!(
        "Connecting to secure environment at: {}",
        SECURE_ENV_SERVICE_URL
    );

    let app = Router::new()
        .route("/health", get(health_check))
        .route("/public_key", get(get_public_key))
        .route("/encrypt", post(encrypt))
        .route("/decrypt", post(decrypt));

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", KMS_API_PORT))
        .await
        .unwrap();

    println!("KMS API running on http://0.0.0.0:{}", KMS_API_PORT);
    println!("Available endpoints:");
    println!("  - GET /health - Service health check");
    println!("  - GET /public_key - Fetch public key from secure environment");
    println!("  - POST /encrypt - Encrypt data using secure environment");
    println!("  - POST /decrypt - Decrypt data using secure environment");

    axum::serve(listener, app).await.unwrap();
}
