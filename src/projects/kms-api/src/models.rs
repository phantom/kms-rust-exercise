use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Wallet {
    pub id: Uuid,
    pub user_id: String,
    pub encrypted_data: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Wallet {
    /// Create a new wallet in the database
    pub async fn create(
        pool: &sqlx::PgPool,
        user_id: String,
        encrypted_data: Vec<u8>,
    ) -> Result<Self, sqlx::Error> {
        sqlx::query_as::<_, Wallet>(
            r#"
            INSERT INTO wallets (user_id, encrypted_data)
            VALUES ($1, $2)
            RETURNING id, user_id, encrypted_data, created_at, updated_at
            "#,
        )
        .bind(user_id)
        .bind(encrypted_data)
        .fetch_one(pool)
        .await
    }

    /// Find a wallet by ID
    pub async fn find_by_id(pool: &sqlx::PgPool, id: Uuid) -> Result<Self, sqlx::Error> {
        sqlx::query_as::<_, Wallet>(
            r#"
            SELECT id, user_id, encrypted_data, created_at, updated_at
            FROM wallets
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_one(pool)
        .await
    }

    /// Find all wallets for a user
    pub async fn find_by_user_id(
        pool: &sqlx::PgPool,
        user_id: &str,
    ) -> Result<Vec<Self>, sqlx::Error> {
        sqlx::query_as::<_, Wallet>(
            r#"
            SELECT id, user_id, encrypted_data, created_at, updated_at
            FROM wallets
            WHERE user_id = $1
            ORDER BY created_at DESC
            "#,
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
    }

    /// Update wallet encrypted data
    pub async fn update_encrypted_data(
        pool: &sqlx::PgPool,
        id: Uuid,
        encrypted_data: Vec<u8>,
    ) -> Result<Self, sqlx::Error> {
        sqlx::query_as::<_, Wallet>(
            r#"
            UPDATE wallets
            SET encrypted_data = $1, updated_at = CURRENT_TIMESTAMP
            WHERE id = $2
            RETURNING id, user_id, encrypted_data, created_at, updated_at
            "#,
        )
        .bind(encrypted_data)
        .bind(id)
        .fetch_one(pool)
        .await
    }

    /// Delete a wallet by ID
    pub async fn delete(pool: &sqlx::PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            r#"
            DELETE FROM wallets
            WHERE id = $1
            "#,
        )
        .bind(id)
        .execute(pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// List all wallets (paginated)
    pub async fn list(
        pool: &sqlx::PgPool,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Self>, sqlx::Error> {
        sqlx::query_as::<_, Wallet>(
            r#"
            SELECT id, user_id, encrypted_data, created_at, updated_at
            FROM wallets
            ORDER BY created_at DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await
    }
}
