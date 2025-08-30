// Placeholder interfaces for Double Ratchet/Session

pub struct E2eIdentityKeyPair {
    pub public: [u8; 32],
    pub secret: [u8; 32],
}

pub struct E2ePreKeyBundle {
    pub identity_pub: [u8; 32],
    pub prekey_pub: [u8; 32],
}

pub struct E2eSessionState {
    pub root_key: [u8; 32],
}

impl E2eSessionState {
    pub fn new_placeholder() -> Self { Self { root_key: [0u8; 32] } }
}

