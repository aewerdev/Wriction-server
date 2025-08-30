use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::crypto::{derive_shared_secret, hkdf_2x, X25519KeyPair};

#[derive(Clone)]
pub struct SessionKeys {
    pub enc_key: [u8; 32],
    pub dec_key: [u8; 32],
}

#[derive(Clone)]
pub struct SessionInfo {
    pub session_id: u64,
    pub keys: SessionKeys,
}

#[derive(Clone)]
pub struct AuthService {
    server_static: X25519KeyPair,
    sessions: Arc<RwLock<HashMap<u64, SessionInfo>>>,
}

impl AuthService {
    pub fn new() -> Self {
        Self {
            server_static: X25519KeyPair::generate(),
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn server_public_key(&self) -> [u8; 32] {
        self.server_static.public.to_bytes()
    }

    pub fn create_session(&self, client_ephemeral_pubkey: [u8; 32], server_ephemeral: X25519KeyPair, salt: [u8; 32], cookie: [u8; 16]) -> SessionInfo {
        let client_pub = x25519_dalek::PublicKey::from(client_ephemeral_pubkey);
        let shared = derive_shared_secret(&server_ephemeral.secret, &client_pub);
        let keys = hkdf_2x(&shared, &salt, &cookie);
        let session_id = rand::random::<u64>();
        let info = SessionInfo {
            session_id,
            keys: SessionKeys { enc_key: keys.enc_key, dec_key: keys.dec_key },
        };
        self.sessions.write().unwrap().insert(session_id, info.clone());
        info
    }

    pub fn get_session(&self, session_id: u64) -> Option<SessionInfo> {
        self.sessions.read().unwrap().get(&session_id).cloned()
    }
}

