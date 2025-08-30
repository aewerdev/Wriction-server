use sqlx::{Pool, Postgres};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use crate::config::Config;

#[derive(Clone)]
pub struct Db(pub Pool<Postgres>);

impl Db {
    pub async fn connect(config: &Config) -> anyhow::Result<Self> {
        tracing::info!(
            "connecting to database: {} (max_connections={}, min_connections={}, acquire_timeout_ms={})",
            config.database_url.split('@').last().unwrap_or("unknown"),
            config.db_max_connections,
            config.db_min_connections,
            config.db_acquire_timeout_ms
        );

        let pool = PgPoolOptions::new()
            .max_connections(config.db_max_connections)
            .min_connections(config.db_min_connections)
            .acquire_timeout(Duration::from_millis(config.db_acquire_timeout_ms))
            .test_before_acquire(true)
            .connect(&config.database_url)
            .await
            .map_err(|e| {
                tracing::error!("failed to connect to database: {}", e);
                anyhow::anyhow!("database connection failed: {}", e)
            })?;

        // Verify connection works
        sqlx::query("SELECT 1")
            .execute(&pool)
            .await
            .map_err(|e| {
                tracing::error!("database health check failed: {}", e);
                anyhow::anyhow!("database health check failed: {}", e)
            })?;

        tracing::info!("database connection established successfully");
        Ok(Self(pool))
    }

    pub async fn migrate(&self) -> anyhow::Result<()> {
        tracing::info!("running database migrations");
        
        // users with authentication
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS users (
                id UUID PRIMARY KEY,
                user_id TEXT UNIQUE NOT NULL, -- Custom Wx... format ID
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL, -- Hashed password
                auth_token TEXT UNIQUE NOT NULL, -- Authentication token
                avatar_blob BYTEA,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );"#
        ).execute(&self.0).await?;

        // wall posts
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS wall_posts (
                id UUID PRIMARY KEY,
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                body TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );"#
        ).execute(&self.0).await?;

        // chats (1:1) and groups
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS chats (
                id UUID PRIMARY KEY,
                is_group BOOLEAN NOT NULL,
                title TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );"#
        ).execute(&self.0).await?;

        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS chat_members (
                chat_id UUID NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                is_admin BOOLEAN NOT NULL DEFAULT FALSE,
                PRIMARY KEY (chat_id, user_id)
            );"#
        ).execute(&self.0).await?;

        // files (up to 150MB) - create before messages table
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS files (
                id UUID PRIMARY KEY,
                filename TEXT NOT NULL,
                content BYTEA NOT NULL,
                content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
                size BIGINT NOT NULL,
                uploaded_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );"#
        ).execute(&self.0).await?;

        // First, create the table with the old schema if it doesn't exist
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS messages (
                id UUID PRIMARY KEY,
                chat_id UUID NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
                sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                content TEXT,
                content_type TEXT NOT NULL DEFAULT 'text',
                file_id UUID REFERENCES files(id) ON DELETE SET NULL,
                body BYTEA,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );"#
        ).execute(&self.0).await?;
        
        // Add new columns for E2E encryption if they don't exist
        let _ = sqlx::query("ALTER TABLE messages ADD COLUMN IF NOT EXISTS nonce BYTEA")
            .execute(&self.0).await;
            
        // Remove NOT NULL constraint from content field (for E2E encryption)
        let _ = sqlx::query("ALTER TABLE messages ALTER COLUMN content DROP NOT NULL")
            .execute(&self.0).await;
        
        // SECURITY UPGRADE: Clear existing plain text messages
        // This is necessary to enforce E2E encryption
        tracing::warn!("🔒 SECURITY UPGRADE: Clearing existing plain text messages to enforce E2E encryption");
        sqlx::query("DELETE FROM messages WHERE body IS NULL OR nonce IS NULL")
            .execute(&self.0).await?;
        tracing::info!("✅ All future messages will be end-to-end encrypted");

        // E2E keys: identity, signed prekey, one-time prekeys
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS e2e_identity_keys (
                user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                identity_pub BYTEA NOT NULL
            );"#
        ).execute(&self.0).await?;

        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS e2e_signed_prekeys (
                user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                prekey_pub BYTEA NOT NULL,
                signature BYTEA NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );"#
        ).execute(&self.0).await?;

        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS e2e_one_time_prekeys (
                id UUID PRIMARY KEY,
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                prekey_pub BYTEA NOT NULL,
                consumed BOOLEAN NOT NULL DEFAULT FALSE
            );"#
        ).execute(&self.0).await?;
        
        // User-specific bans table - each user can ban others for themselves only
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS user_bans (
                id UUID PRIMARY KEY,
                banner_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                banned_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                chat_id UUID REFERENCES chats(id) ON DELETE CASCADE,
                reason TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE(banner_user_id, banned_user_id, chat_id)
            );"#
        ).execute(&self.0).await?;
        
        // User usernames table - multiple usernames per user (up to 3 total)
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS user_usernames (
                id UUID PRIMARY KEY,
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                username TEXT UNIQUE NOT NULL,
                is_primary BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE(user_id, username)
            );"#
        ).execute(&self.0).await?;
        
        // Create index for fast username lookups
        sqlx::query(
            r#"CREATE INDEX IF NOT EXISTS idx_user_usernames_username ON user_usernames(username);"#
        ).execute(&self.0).await?;
        
        tracing::info!("database migrations completed successfully");
        Ok(())
    }
}

