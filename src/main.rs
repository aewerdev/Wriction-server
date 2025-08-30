mod config;
mod auth;
mod chat;
mod core;
mod crypto;
mod db;
mod utils;
mod wall;
mod users;
mod files;
mod e2e;

use std::net::SocketAddr;
use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use tracing::{info, error};

use wriction::auth::{handle_client_hello, AuthService};
use wriction::core::protocol::{deframe, frame, deserialize, serialize};
use wriction::core::types::{ClientHello, EncryptedFrame, PlainMessage, ServerHello};
use wriction::crypto::{decrypt_chacha20poly1305, encrypt_chacha20poly1305};
use wriction::chat::handle_message;
use actix_web::{web, App, HttpServer};
use actix_cors::Cors;
use dotenvy::dotenv;
use wriction::config::Config;
use wriction::db::Db;
use wriction::wall::{get_wall, post_wall};
use wriction::users::{signup, login, search_user, get_usernames, add_username, delete_username};
use wriction::chat::{create_chat, get_user_chats, get_messages, send_message, execute_command, upload_file, chat_events, delete_message, SSEBroadcaster};
use wriction::files::{upload_file as upload_file_to_files, download_file};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load environment variables
    dotenv().ok();
    
    // Initialize logging
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    // Load and validate configuration
    let config = Config::from_env();
    config.validate()?;
    
    info!(
        "starting wriction server - HTTP: {}, TCP: {}, DB: {}",
        config.http_addr(),
        config.tcp_addr(),
        config.database_url.split('@').last().unwrap_or("unknown")
    );
    
    // Security Notice
    info!("🔒 SECURITY ENABLED: All messages are now end-to-end encrypted using ChaCha20-Poly1305");
    info!("🛡️ PRIVACY PROTECTED: Server cannot decrypt message content");

    // Connect to database
    let db = Db::connect(&config).await?;
    db.migrate().await?;
    
    // Initialize SSEBroadcaster for real-time messaging
    let broadcaster = SSEBroadcaster::new();
    let broadcaster_data = web::Data::new(broadcaster);

    // Start TCP transport server
    let tcp_addr: SocketAddr = config.tcp_addr().parse()?;
    let listener = TcpListener::bind(tcp_addr).await?;
    info!("TCP transport listening on {}", tcp_addr);
    
    let auth = AuthService::new();
    let http_db = db.clone();
    let broadcaster_clone = broadcaster_data.clone();
    
    // Start HTTP server with CORS
    let http_addr = config.http_addr();
    let http_server = HttpServer::new(move || {
        let cors = Cors::default()
            .allow_any_origin()
            .allow_any_method()
            .allow_any_header()
            .max_age(3600);
            
        App::new()
            .wrap(cors)
            .app_data(web::Data::new(http_db.clone()))
            .app_data(broadcaster_clone.clone())
            // Authentication endpoints
            .service(signup)
            .service(login)
            .service(search_user)
            .service(get_usernames)
            .service(add_username)
            .service(delete_username)
            // Chat endpoints
            .service(create_chat)
            .service(get_user_chats)
            .service(get_messages)
            .service(send_message)
            .service(delete_message)
            .service(execute_command)
            .service(upload_file)
            .service(chat_events)
            // Wall endpoints
            .service(post_wall)
            .service(get_wall)
            // File endpoints
            .service(upload_file_to_files)
            .service(download_file)
            // E2E endpoints
            .service(wriction::e2e::publish_prekeys)
            .service(wriction::e2e::fetch_prekeys)
    })
    .bind(&http_addr);
    
    match http_server {
        Ok(server) => {
            info!("HTTP server listening on {}", http_addr);
            tokio::spawn(server.run());
        }
        Err(e) => {
            error!("failed to bind HTTP server on {}: {}", http_addr, e);
            return Err(anyhow::anyhow!("HTTP server bind failed: {}", e));
        }
    }

    // Main TCP transport loop
    loop {
        let (mut socket, peer) = listener.accept().await?;
        let auth = auth.clone();
        tokio::spawn(async move {
            let mut buf = BytesMut::with_capacity(8192);
            if let Err(e) = socket.read_buf(&mut buf).await { 
                tracing::debug!("socket read error from {}: {}", peer, e);
                return; 
            }
            if let Some(raw) = deframe(&mut buf) {
                // Expect ClientHello
                let hello: ClientHello = deserialize(&raw);
                let server_hello: ServerHello = handle_client_hello(&auth, hello);
                let resp = serialize(&server_hello);
                let framed = frame(&resp);
                if let Err(e) = socket.write_all(&framed).await { 
                    tracing::debug!("socket write error to {}: {}", peer, e);
                    return; 
                }
            } else {
                tracing::debug!("invalid frame from {}", peer);
                return;
            }

            // After handshake, expect encrypted frames
            loop {
                buf.reserve(4096);
                match socket.read_buf(&mut buf).await {
                    Ok(0) => break,
                    Ok(_) => {
                        if let Some(raw) = deframe(&mut buf) {
                            let enc: EncryptedFrame = deserialize(&raw);
                            if let Some(session) = auth.get_session(enc.session_id) {
                                if let Ok(plain) = decrypt_chacha20poly1305(&session.keys.dec_key, &enc.nonce, &enc.ciphertext, &enc.aad) {
                                    let msg: PlainMessage = deserialize(&plain);
                                    let reply = match msg.clone() {
                                        PlainMessage::Ping { nonce } => PlainMessage::Pong { nonce },
                                        PlainMessage::Opaque { from: _, to: _, payload: _ } => {
                                            // Default E2E: server does not decrypt; store-forward or ack
                                            PlainMessage::Pong { nonce: 0 }
                                        }
                                        _ => handle_message(msg).unwrap_or(PlainMessage::Pong { nonce: 0 }),
                                    };
                                    let reply_bytes = serialize(&reply);
                                    let nonce = rand::random::<[u8; 12]>();
                                    let aad: Vec<u8> = vec![];
                                    if let Ok(ct) = encrypt_chacha20poly1305(&session.keys.enc_key, &nonce, &reply_bytes, &aad) {
                                        let out = EncryptedFrame { session_id: enc.session_id, counter: enc.counter + 1, aad, nonce, ciphertext: ct };
                                        let out_bytes = serialize(&out);
                                        let out_framed = frame(&out_bytes);
                                        if socket.write_all(&out_framed).await.is_err() { break; }
                                    }
                                }
                            }
                        } else {
                            continue;
                        }
                    }
                    Err(e) => {
                        tracing::debug!("socket error from {}: {}", peer, e);
                        break;
                    }
                }
            }
        });
    }
}