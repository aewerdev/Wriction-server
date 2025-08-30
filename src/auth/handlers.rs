use crate::auth::service::AuthService;
use crate::core::types::{ClientHello, ServerHello};
use crate::crypto::X25519KeyPair;

pub fn handle_client_hello(auth: &AuthService, hello: ClientHello) -> ServerHello {
    match hello {
        ClientHello::V1 { client_ephemeral_pubkey, random: _ } => {
            let server_static_pubkey = auth.server_public_key();
            let server_ephemeral = X25519KeyPair::generate();
            let server_ephemeral_pubkey = server_ephemeral.public.to_bytes();
            let salt = rand::random::<[u8; 32]>();
            let cookie = rand::random::<[u8; 16]>();
            let _session = auth.create_session(client_ephemeral_pubkey, server_ephemeral, salt, cookie);
            ServerHello::V1 { server_static_pubkey, server_ephemeral_pubkey, salt, cookie }
        }
    }
}

