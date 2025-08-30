use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Nonce12(pub [u8; 12]);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClientHello {
    V1 {
        client_ephemeral_pubkey: [u8; 32],
        random: [u8; 32],
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerHello {
    V1 {
        server_static_pubkey: [u8; 32],
        server_ephemeral_pubkey: [u8; 32],
        salt: [u8; 32],
        cookie: [u8; 16],
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFrame {
    pub session_id: u64,
    pub counter: u64,
    pub aad: Vec<u8>,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PlainMessage {
    Ping { nonce: u64 },
    Pong { nonce: u64 },
    AuthBind { user_id: String },
    // Default E2E: server treats payload as opaque end-to-end ciphertext
    Opaque { from: String, to: String, payload: Vec<u8> },
}

