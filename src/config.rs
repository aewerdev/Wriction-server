use std::env;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Config {
    // Database
    pub database_url: String,
    pub db_max_connections: u32,
    pub db_min_connections: u32,
    pub db_acquire_timeout_ms: u64,
    
    // Server
    pub http_host: String,
    pub http_port: u16,
    pub tcp_host: String,
    pub tcp_port: u16,
}

impl Config {
    pub fn from_env() -> Self {
        let database_url = env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://postgres:postgres@localhost:5432/wriction".to_string());
        
        let db_max_connections = env::var("DB_MAX_CONNECTIONS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10);
            
        let db_min_connections = env::var("DB_MIN_CONNECTIONS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
            
        let db_acquire_timeout_ms = env::var("DB_ACQUIRE_TIMEOUT_MS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10000);
        
        let http_host = env::var("HTTP_HOST")
            .unwrap_or_else(|_| "127.0.0.1".to_string());
            
        let http_port = env::var("HTTP_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8080);
            
        let tcp_host = env::var("TCP_HOST")
            .unwrap_or_else(|_| "127.0.0.1".to_string());
            
        let tcp_port = env::var("TCP_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(7070);

        Self {
            database_url,
            db_max_connections,
            db_min_connections,
            db_acquire_timeout_ms,
            http_host,
            http_port,
            tcp_host,
            tcp_port,
        }
    }
    
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.db_max_connections == 0 {
            anyhow::bail!("DB_MAX_CONNECTIONS must be > 0");
        }
        if self.db_min_connections > self.db_max_connections {
            anyhow::bail!("DB_MIN_CONNECTIONS cannot exceed DB_MAX_CONNECTIONS");
        }
        if self.http_port == 0 {
            anyhow::bail!("HTTP_PORT cannot be 0");
        }
        if self.tcp_port == 0 {
            anyhow::bail!("TCP_PORT cannot be 0");
        }
        Ok(())
    }
    
    pub fn http_addr(&self) -> String {
        format!("{}:{}", self.http_host, self.http_port)
    }
    
    pub fn tcp_addr(&self) -> String {
        format!("{}:{}", self.tcp_host, self.tcp_port)
    }
}
