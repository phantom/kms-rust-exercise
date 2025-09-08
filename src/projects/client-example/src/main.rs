use reqwest;
use serde::{Deserialize, Serialize};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;

const KMS_API_URL: &str = "http://localhost:3002";

#[derive(Debug, Deserialize)]
struct PublicKeyResponse {
    public_key: String,
}

#[derive(Debug, Serialize)]
struct EncryptRequest {
    data: String,
}

#[derive(Debug, Deserialize)]
struct EncryptResponse {
    encrypted_data: String,
}

#[derive(Debug, Serialize)]
struct DecryptRequest {
    encrypted_data: String,
}

#[derive(Debug, Deserialize)]
struct DecryptResponse {
    data: String,
}

async fn fetch_public_key() -> PublicKeyResponse {
    let client = reqwest::Client::new();
    let response = client
        .get(&format!("{}/public_key", KMS_API_URL))
        .send()
        .await
        .unwrap();

    response.json().await.unwrap()
}

async fn encrypt_data(data: &[u8]) -> EncryptResponse {
    let client = reqwest::Client::new();
    let request = EncryptRequest {
        data: BASE64_URL_SAFE_NO_PAD.encode(data),
    };

    let response = client
        .post(&format!("{}/encrypt", KMS_API_URL))
        .json(&request)
        .send()
        .await
        .unwrap();

    response.json().await.unwrap()
}

async fn decrypt_data(encrypted_data: &str) -> DecryptResponse {
    let client = reqwest::Client::new();
    let request = DecryptRequest {
        encrypted_data: encrypted_data.to_string(),
    };

    let response = client
        .post(&format!("{}/decrypt", KMS_API_URL))
        .json(&request)
        .send()
        .await
        .unwrap();

    response.json().await.unwrap()
}

#[tokio::main]
async fn main() {
    println!("KMS API Client Example");
    println!("=====================");

    println!("\n1. Fetching public key...");
    let public_key = fetch_public_key().await;
    println!("Public key: {}", public_key.public_key);

    println!("\n2. Encrypting data...");
    let secret_message = b"Hello, this is a secret message!";
    println!("Original message: {}", String::from_utf8_lossy(secret_message));
    
    let encrypt_response = encrypt_data(secret_message).await;
    println!("Encrypted data: {}", encrypt_response.encrypted_data);

    println!("\n3. Decrypting data...");
    let decrypt_response = decrypt_data(&encrypt_response.encrypted_data).await;
    let decrypted_bytes = BASE64_URL_SAFE_NO_PAD.decode(&decrypt_response.data).unwrap();
    let decrypted_message = String::from_utf8_lossy(&decrypted_bytes);
    println!("Decrypted message: {}", decrypted_message);

    println!("\n4. Verification:");
    if secret_message == decrypted_bytes.as_slice() {
        println!("✅ Success! Original message matches decrypted message.");
    } else {
        println!("❌ Error! Messages do not match.");
    }
}
