use rand::{distributions::Alphanumeric, Rng};
use sha2::{Sha256, Digest};

/// Generate a custom user ID in Wx... format (similar to Ethereum 0x format)
pub fn generate_user_id() -> String {
    let random_bytes: [u8; 20] = rand::random();
    let hex_string = hex::encode(random_bytes);
    format!("Wx{}", hex_string)
}

/// Generate a secure authentication token
pub fn generate_auth_token() -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(64)
        .map(char::from)
        .collect()
}

/// Hash a password using SHA256 (for demo purposes - use bcrypt in production)
pub fn hash_password(password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verify a password against its hash
pub fn verify_password(password: &str, hash: &str) -> bool {
    hash_password(password) == hash
}