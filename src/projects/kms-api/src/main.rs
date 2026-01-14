use axum::{
    Json as AxumJson, Router,
    extract::State,
    response::Json,
    routing::{get, post},
};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::sync::Arc;

mod models;
use models::Wallet;

const SECURE_ENV_SERVICE_URL: &str = "http://localhost:5001";
const KMS_API_PORT: u16 = 5002;

#[derive(Clone)]
struct AppState {
    db_pool: PgPool,
}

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

#[derive(Debug, Serialize, Deserialize)]
struct CreateMockRequest {
    user_id: String,
    #[serde(default = "default_mock_data")]
    data: String,
}

fn default_mock_data() -> String {
    "This is mock wallet data".to_string()
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateMockResponse {
    wallet_id: String,
    user_id: String,
    encrypted_data: String,
    created_at: String,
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

async fn create_mock(
    State(state): State<AppState>,
    AxumJson(request): AxumJson<CreateMockRequest>,
) -> Json<CreateMockResponse> {
    let client = reqwest::Client::new();

    // Encode data to base64 for encryption
    let data_base64 = BASE64_URL_SAFE_NO_PAD.encode(request.data.as_bytes());

    // Encrypt the data using secure environment
    let encrypt_request = EncryptRequest {
        data: data_base64,
    };

    let response = client
        .post(&format!("{}/encrypt", SECURE_ENV_SERVICE_URL))
        .json(&encrypt_request)
        .send()
        .await
        .unwrap();

    let encrypt_response: EncryptResponse = response.json().await.unwrap();

    // Decode encrypted data from base64 to store in database
    let encrypted_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(&encrypt_response.encrypted_data)
        .unwrap();

    // Store in database
    let wallet = Wallet::create(&state.db_pool, request.user_id.clone(), encrypted_bytes)
        .await
        .unwrap();

    Json(CreateMockResponse {
        wallet_id: wallet.id.to_string(),
        user_id: wallet.user_id,
        encrypted_data: encrypt_response.encrypted_data,
        created_at: wallet.created_at.to_rfc3339(),
    })
}

#[tokio::main]
async fn main() {
    println!("Starting KMS API service...");

    // Load environment variables
    dotenvy::dotenv().ok();

    // Get database URL from environment
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set in .env file");

    println!("Connecting to database...");

    // Create database connection pool
    let db_pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
        .expect("Failed to connect to database");

    println!("Running database migrations...");

    // Run migrations
    sqlx::migrate!("../../../migrations")
        .run(&db_pool)
        .await
        .expect("Failed to run migrations");

    println!("Database initialized successfully");
    println!(
        "Connecting to secure environment at: {}",
        SECURE_ENV_SERVICE_URL
    );

    let app_state = AppState {
        db_pool: db_pool.clone(),
    };

    let app = Router::new()
        .route("/health", get(health_check))
        .route("/public_key", get(get_public_key))
        .route("/encrypt", post(encrypt))
        .route("/decrypt", post(decrypt))
        .route("/create-mock", post(create_mock))
        .with_state(app_state);

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", KMS_API_PORT))
        .await
        .unwrap();

    println!("KMS API running on http://0.0.0.0:{}", KMS_API_PORT);
    println!("Available endpoints:");
    println!("  - GET /health - Service health check");
    println!("  - GET /public_key - Fetch public key from secure environment");
    println!("  - POST /encrypt - Encrypt data using secure environment");
    println!("  - POST /decrypt - Decrypt data using secure environment");
    println!("  - POST /create-mock - Create a mock wallet with encrypted data");

    axum::serve(listener, app).await.unwrap();
}
