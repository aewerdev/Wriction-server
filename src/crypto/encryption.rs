use chacha20poly1305::aead::{Aead, KeyInit, OsRng};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

pub struct AeadKeys {
    pub enc_key: [u8; 32],
    pub dec_key: [u8; 32],
}

pub fn hkdf_2x(shared_secret: &[u8; 32], salt: &[u8], info: &[u8]) -> AeadKeys {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut okm = [0u8; 64];
    hk.expand(info, &mut okm).expect("HKDF expand");
    let mut enc_key = [0u8; 32];
    let mut dec_key = [0u8; 32];
    enc_key.copy_from_slice(&okm[..32]);
    dec_key.copy_from_slice(&okm[32..]);
    AeadKeys { enc_key, dec_key }
}

pub fn encrypt_chacha20poly1305(key_bytes: &[u8; 32], nonce_bytes: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, chacha20poly1305::aead::Error> {
    let key = Key::from_slice(key_bytes);
    let aead = ChaCha20Poly1305::new(key);
    let nonce = Nonce::from_slice(nonce_bytes);
    aead.encrypt(nonce, chacha20poly1305::aead::Payload { msg: plaintext, aad })
}

pub fn decrypt_chacha20poly1305(key_bytes: &[u8; 32], nonce_bytes: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, chacha20poly1305::aead::Error> {
    let key = Key::from_slice(key_bytes);
    let aead = ChaCha20Poly1305::new(key);
    let nonce = Nonce::from_slice(nonce_bytes);
    aead.decrypt(nonce, chacha20poly1305::aead::Payload { msg: ciphertext, aad })
}

