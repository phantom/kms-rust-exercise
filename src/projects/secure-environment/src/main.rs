use axum::extract::State;
use axum::{
    Json as AxumJson, Router,
    response::Json,
    routing::{get, post},
};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use secure_key::RootKey;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct EncryptRequest {
    data: String,
}

#[derive(Deserialize)]
struct DecryptRequest {
    encrypted_data: String,
}

async fn ping() -> Json<Value> {
    Json(json!({"message": "pong"}))
}

async fn get_public_key_handler(secure_key: State<RootKey>) -> Json<Value> {
    let public_key = BASE64_URL_SAFE_NO_PAD.encode(secure_key.public_keys().to_bytes());
    Json(json!({ "public_key": public_key }))
}

async fn encrypt_handler(
    State(secure_key): State<RootKey>,
    AxumJson(request): AxumJson<EncryptRequest>,
) -> Json<Value> {
    let data = match BASE64_URL_SAFE_NO_PAD.decode(&request.data) {
        Ok(data) => data,
        Err(_) => return Json(json!({"error": "Invalid base64 data"})),
    };

    let encrypted_data = match secure_key.encrypt_symmetric(&data) {
        Ok(encrypted) => encrypted,
        Err(_) => return Json(json!({"error": "Encryption failed"})),
    };

    let encrypted_base64 = BASE64_URL_SAFE_NO_PAD.encode(encrypted_data);
    Json(json!({
        "encrypted_data": encrypted_base64
    }))
}

async fn decrypt_handler(
    State(secure_key): State<RootKey>,
    AxumJson(request): AxumJson<DecryptRequest>,
) -> Json<Value> {
    let encrypted_data = match BASE64_URL_SAFE_NO_PAD.decode(&request.encrypted_data) {
        Ok(data) => data,
        Err(_) => return Json(json!({"error": "Invalid base64 encrypted data"})),
    };

    let decrypted_data = match secure_key.decrypt_symmetric(&encrypted_data) {
        Ok(decrypted) => decrypted,
        Err(_) => return Json(json!({"error": "Decryption failed"})),
    };

    let decrypted_base64 = BASE64_URL_SAFE_NO_PAD.encode(decrypted_data);
    Json(json!({
        "data": decrypted_base64
    }))
}

#[tokio::main]
async fn main() {
    let secure_key = RootKey::from_seed(&[7u8; 32]).unwrap();

    let app = Router::new()
        .route("/ping", get(ping))
        .route("/public_key", get(get_public_key_handler))
        .route("/encrypt", post(encrypt_handler))
        .route("/decrypt", post(decrypt_handler))
        .with_state(secure_key);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:5001").await.unwrap();
    println!("Server running on http://0.0.0.0:5001");
    axum::serve(listener, app).await.unwrap();
}
