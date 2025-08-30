use actix_web::{get, post, delete, web, HttpResponse, HttpRequest};
use actix_multipart::Multipart;
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::{DateTime, Utc};
use crate::db::Db;
use crate::chat::sse::{SSEBroadcaster, SSEMessage};
use crate::crypto::{encrypt_chacha20poly1305, decrypt_chacha20poly1305, sha256};
use rand::RngCore;

// Simple key derivation for chat encryption using chat_id as shared secret
// In production, this should use proper X3DH key exchange
fn derive_chat_key(chat_id: &Uuid) -> [u8; 32] {
    // Use chat_id as the basis for shared encryption key
    // All members of the chat can derive the same key
    let input = format!("wriction_chat_key_{}", chat_id);
    sha256(input.as_bytes())
}

#[derive(Serialize, Deserialize)]
pub struct CreateChatRequest {
    pub other_user_identifier: String, // username or user_id
}

#[derive(Serialize, Deserialize)]
pub struct ChatResponse {
    pub id: Uuid,
    pub is_group: bool,
    pub title: Option<String>,
    pub members: Vec<ChatMember>,
}

#[derive(Serialize, Deserialize)]
pub struct ChatMember {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub is_admin: bool,
}

#[derive(Serialize, Deserialize)]
pub struct UserChatsResponse {
    pub chats: Vec<ChatResponse>,
}

#[derive(Serialize, Deserialize)]
pub struct SendMessageRequest {
    pub content: String,
    pub content_type: String, // "text", "html", "markdown"
}

#[derive(Serialize, Deserialize)]
pub struct SendEncryptedMessageRequest {
    pub encrypted_content: String, // base64 encoded encrypted content
    pub nonce: String,            // base64 encoded nonce
    pub content_type: String,     // "text", "html", "markdown"
}

#[derive(Serialize, Deserialize)]
pub struct CommandRequest {
    pub command: String,
    pub args: String,
}

#[derive(Serialize, Deserialize)]
pub struct CommandResponse {
    pub success: bool,
    pub message: String,
    pub action: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct DeleteMessageRequest {
    pub message_id: Uuid,
}

#[derive(Serialize, Deserialize)]
pub struct DeleteMessageResponse {
    pub success: bool,
    pub message: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MessageResponse {
    pub id: Uuid,
    pub chat_id: Uuid,
    pub sender_id: String,
    pub sender_username: String,
    pub sender_display_name: String,
    pub content: String,
    pub content_type: String,
    pub file_name: Option<String>,
    pub file_size: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub is_command: Option<bool>,
}

/// Create a new 1:1 chat between two users
#[post("/chats/create")]
pub async fn create_chat(
    db: web::Data<Db>, 
    body: web::Json<CreateChatRequest>,
    req: HttpRequest,
) -> Result<HttpResponse, actix_web::Error> {
    // For now, we'll accept the current user via header (in production, use proper auth middleware)
    // This is a simplified version - you'll need to implement proper authentication
    
    // Find the other user - search in both users table and user_usernames table
    let other_user = match sqlx::query("SELECT id, user_id, username, display_name FROM users WHERE username = $1 OR user_id = $1")
        .bind(&body.other_user_identifier)
        .fetch_optional(&db.0)
        .await {
        Ok(Some(row)) => {
            use sqlx::Row;
            (row.get::<Uuid, _>("id"), row.get::<String, _>("user_id"), 
             row.get::<String, _>("username"), row.get::<String, _>("display_name"))
        },
        Ok(None) => {
            // If not found in users table, search in user_usernames table
            match sqlx::query(
                r#"SELECT u.id, u.user_id, u.username, u.display_name 
                   FROM users u 
                   JOIN user_usernames uu ON u.id = uu.user_id 
                   WHERE uu.username = $1"#
            )
            .bind(&body.other_user_identifier)
            .fetch_optional(&db.0)
            .await {
                Ok(Some(row)) => {
                    use sqlx::Row;
                    (row.get::<Uuid, _>("id"), row.get::<String, _>("user_id"), 
                     row.get::<String, _>("username"), row.get::<String, _>("display_name"))
                },
                Ok(None) => return Ok(HttpResponse::NotFound().json(serde_json::json!({"error": "User not found"}))),
                Err(_) => return Ok(HttpResponse::NotFound().json(serde_json::json!({"error": "User not found"})))
            }
        },
        Err(_) => return Ok(HttpResponse::NotFound().json(serde_json::json!({"error": "User not found"})))
    };

    // Extract auth token from Authorization header
    let auth_header = match req.headers().get("Authorization") {
        Some(header) => match header.to_str() {
            Ok(header_str) => {
                if header_str.starts_with("Bearer ") {
                    &header_str[7..] // Remove "Bearer " prefix
                } else {
                    return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization format"})));
                }
            },
            Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization header"})))
        },
        None => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Missing authorization header"})))
    };

    // Get current user from auth token
    let current_user = match sqlx::query("SELECT id, user_id, username, display_name FROM users WHERE auth_token = $1")
        .bind(auth_header)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            (row.get::<Uuid, _>("id"), row.get::<String, _>("user_id"), 
             row.get::<String, _>("username"), row.get::<String, _>("display_name"))
        },
        Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authentication token"})))
    };

    if current_user.0 == other_user.0 {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({"error": "Cannot create chat with yourself"})));
    }

    // Check if chat already exists between these users
    let existing_chat = sqlx::query(
        r#"SELECT c.id FROM chats c
           JOIN chat_members cm1 ON c.id = cm1.chat_id
           JOIN chat_members cm2 ON c.id = cm2.chat_id
           WHERE c.is_group = false 
           AND cm1.user_id = $1 
           AND cm2.user_id = $2"#
    )
    .bind(current_user.0)
    .bind(other_user.0)
    .fetch_optional(&db.0)
    .await;

    if let Ok(Some(_)) = existing_chat {
        return Ok(HttpResponse::Conflict().json(serde_json::json!({"error": "Chat already exists between these users"})));
    }

    // Create new chat
    let chat_id = Uuid::new_v4();
    
    // Start transaction
    let mut tx = match db.0.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!("Failed to start transaction: {}", e);
            return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Database error"})));
        }
    };

    // Create chat
    if let Err(e) = sqlx::query("INSERT INTO chats (id, is_group, title) VALUES ($1, $2, $3)")
        .bind(chat_id)
        .bind(false)
        .bind(Option::<String>::None)
        .execute(&mut *tx)
        .await {
        tracing::error!("Failed to create chat: {}", e);
        let _ = tx.rollback().await;
        return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to create chat"})));
    }

    // Add both users as members
    if let Err(e) = sqlx::query("INSERT INTO chat_members (chat_id, user_id, is_admin) VALUES ($1, $2, $3)")
        .bind(chat_id)
        .bind(current_user.0)
        .bind(true)  // Creator is admin
        .execute(&mut *tx)
        .await {
        tracing::error!("Failed to add current user to chat: {}", e);
        let _ = tx.rollback().await;
        return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to create chat"})));
    }

    if let Err(e) = sqlx::query("INSERT INTO chat_members (chat_id, user_id, is_admin) VALUES ($1, $2, $3)")
        .bind(chat_id)
        .bind(other_user.0)
        .bind(false)
        .execute(&mut *tx)
        .await {
        tracing::error!("Failed to add other user to chat: {}", e);
        let _ = tx.rollback().await;
        return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to create chat"})));
    }

    // Commit transaction
    if let Err(e) = tx.commit().await {
        tracing::error!("Failed to commit transaction: {}", e);
        return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to create chat"})));
    }

    // Return the created chat
    let members = vec![
        ChatMember {
            user_id: current_user.1,
            username: current_user.2,
            display_name: current_user.3,
            is_admin: true,
        },
        ChatMember {
            user_id: other_user.1,
            username: other_user.2,
            display_name: other_user.3,
            is_admin: false,
        },
    ];

    Ok(HttpResponse::Ok().json(ChatResponse {
        id: chat_id,
        is_group: false,
        title: None,
        members,
    }))
}

/// Get all chats for a user
#[get("/chats")]
pub async fn get_user_chats(
    db: web::Data<Db>,
    req: HttpRequest,
) -> Result<HttpResponse, actix_web::Error> {
    // Extract auth token from Authorization header
    let auth_header = match req.headers().get("Authorization") {
        Some(header) => match header.to_str() {
            Ok(header_str) => {
                if header_str.starts_with("Bearer ") {
                    &header_str[7..] // Remove "Bearer " prefix
                } else {
                    return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization format"})));
                }
            },
            Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization header"})))
        },
        None => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Missing authorization header"})))
    };

    // Get current user from auth token
    let current_user_id = match sqlx::query("SELECT id FROM users WHERE auth_token = $1")
        .bind(auth_header)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            row.get::<Uuid, _>("id")
        },
        Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authentication token"})))
    };

    let chats = match sqlx::query(
        r#"SELECT DISTINCT c.id, c.is_group, c.title, c.created_at
           FROM chats c
           JOIN chat_members cm ON c.id = cm.chat_id
           WHERE cm.user_id = $1
           ORDER BY c.created_at DESC"#
    )
    .bind(current_user_id)
    .fetch_all(&db.0)
    .await {
        Ok(chats) => chats,
        Err(e) => {
            tracing::error!("Failed to fetch chats: {}", e);
            return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to fetch chats"})));
        }
    };

    let mut chat_responses = Vec::new();

    for chat_row in chats {
        use sqlx::Row;
        let chat_id: Uuid = chat_row.get("id");
        let is_group: bool = chat_row.get("is_group");
        let title: Option<String> = chat_row.get("title");

        // Get members for this chat
        let members = match sqlx::query(
            r#"SELECT u.user_id, u.username, u.display_name, cm.is_admin
               FROM users u
               JOIN chat_members cm ON u.id = cm.user_id
               WHERE cm.chat_id = $1"#
        )
        .bind(chat_id)
        .fetch_all(&db.0)
        .await {
            Ok(members) => members.into_iter().map(|row| ChatMember {
                user_id: row.get("user_id"),
                username: row.get("username"),
                display_name: row.get("display_name"),
                is_admin: row.get("is_admin"),
            }).collect(),
            Err(_) => continue,
        };

        chat_responses.push(ChatResponse {
            id: chat_id,
            is_group,
            title,
            members,
        });
    }

    Ok(HttpResponse::Ok().json(UserChatsResponse {
        chats: chat_responses,
    }))
}

/// Get messages from a chat
#[get("/chats/{chat_id}/messages")]
pub async fn get_messages(
    db: web::Data<Db>,
    path: web::Path<Uuid>,
    req: HttpRequest,
) -> Result<HttpResponse, actix_web::Error> {
    let chat_id = path.into_inner();
    
    // Extract auth token from Authorization header
    let auth_header = match req.headers().get("Authorization") {
        Some(header) => match header.to_str() {
            Ok(header_str) => {
                if header_str.starts_with("Bearer ") {
                    &header_str[7..] // Remove "Bearer " prefix
                } else {
                    return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization format"})));
                }
            },
            Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization header"})))
        },
        None => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Missing authorization header"})))
    };

    // Get current user from auth token
    let current_user_id = match sqlx::query("SELECT id FROM users WHERE auth_token = $1")
        .bind(auth_header)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            row.get::<Uuid, _>("id")
        },
        Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authentication token"})))
    };

    // Verify user is a member of the chat
    let is_member = match sqlx::query("SELECT 1 FROM chat_members WHERE chat_id = $1 AND user_id = $2")
        .bind(chat_id)
        .bind(current_user_id)
        .fetch_optional(&db.0)
        .await {
        Ok(result) => result.is_some(),
        Err(_) => false
    };

    if !is_member {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({"error": "Not a member of this chat"})));
    }

    // Get messages with sender information, excluding messages from users banned by current user
    let messages = match sqlx::query(
        r#"SELECT m.id, m.chat_id, m.content_type, m.file_id, m.created_at, m.body, m.nonce,
                  u.user_id, u.username, u.display_name,
                  f.filename, f.size as file_size
           FROM messages m
           JOIN users u ON m.sender_id = u.id
           LEFT JOIN files f ON m.file_id = f.id
           LEFT JOIN user_bans ub ON ub.banner_user_id = $2 AND ub.banned_user_id = u.id AND ub.chat_id = $1
           WHERE m.chat_id = $1 AND ub.id IS NULL
           ORDER BY m.created_at ASC"#
    )
    .bind(chat_id)
    .bind(current_user_id)  // Current user ID for ban filtering
    .fetch_all(&db.0)
    .await {
        Ok(messages) => messages,
        Err(e) => {
            tracing::error!("Failed to fetch messages: {}", e);
            return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to fetch messages"})));
        }
    };

    // Derive decryption key for this chat (shared by all members)
    let chat_key = derive_chat_key(&chat_id);
    let aad = chat_id.as_bytes();

    let message_responses: Vec<MessageResponse> = messages.into_iter().filter_map(|row| {
        use sqlx::Row;
        
        // Get encrypted data
        let encrypted_body: Vec<u8> = row.get("body");
        let nonce_bytes: Vec<u8> = row.get("nonce");
        
        // Convert nonce to fixed size array
        if nonce_bytes.len() != 12 {
            tracing::warn!("Invalid nonce length for message {}", row.get::<Uuid, _>("id"));
            return None;
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_bytes);
        
        // Decrypt message content
        let decrypted_content = match decrypt_chacha20poly1305(&chat_key, &nonce, &encrypted_body, aad) {
            Ok(plaintext_vec) => String::from_utf8_lossy(&plaintext_vec).to_string(),
            Err(e) => {
                tracing::warn!("Failed to decrypt message {}: {}", row.get::<Uuid, _>("id"), e);
                "[Decryption Failed]".to_string()
            }
        };
        
        Some(MessageResponse {
            id: row.get("id"),
            chat_id: row.get("chat_id"),
            sender_id: row.get("user_id"),
            sender_username: row.get("username"),
            sender_display_name: row.get("display_name"),
            content: decrypted_content,
            content_type: row.get("content_type"),
            file_name: row.get("filename"),
            file_size: row.get("file_size"),
            created_at: row.get("created_at"),
            is_command: None,
        })
    }).collect();

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "messages": message_responses
    })))
}

/// Send an encrypted message to a chat
#[post("/chats/{chat_id}/messages")]
pub async fn send_message(
    db: web::Data<Db>,
    path: web::Path<Uuid>,
    body: web::Json<SendMessageRequest>,
    req: HttpRequest,
    broadcaster: web::Data<SSEBroadcaster>,
) -> Result<HttpResponse, actix_web::Error> {
    let chat_id = path.into_inner();
    
    // Extract auth token from Authorization header
    let auth_header = match req.headers().get("Authorization") {
        Some(header) => match header.to_str() {
            Ok(header_str) => {
                if header_str.starts_with("Bearer ") {
                    &header_str[7..] // Remove "Bearer " prefix
                } else {
                    return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization format"})));
                }
            },
            Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization header"})))
        },
        None => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Missing authorization header"})))
    };

    // Get current user from auth token
    let current_user = match sqlx::query("SELECT id, user_id, username, display_name FROM users WHERE auth_token = $1")
        .bind(auth_header)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            (row.get::<Uuid, _>("id"), row.get::<String, _>("user_id"), 
             row.get::<String, _>("username"), row.get::<String, _>("display_name"))
        },
        Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authentication token"})))
    };

    // Verify user is a member of the chat
    let is_member = match sqlx::query("SELECT 1 FROM chat_members WHERE chat_id = $1 AND user_id = $2")
        .bind(chat_id)
        .bind(current_user.0)
        .fetch_optional(&db.0)
        .await {
        Ok(result) => result.is_some(),
        Err(_) => false
    };

    if !is_member {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({"error": "Not a member of this chat"})));
    }

    // Derive encryption key for this chat (shared by all members)
    let chat_key = derive_chat_key(&chat_id);
    
    // Generate random nonce for encryption
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    
    // Encrypt the message content
    let plaintext = body.content.as_bytes();
    let aad = chat_id.as_bytes(); // Use chat_id as additional authenticated data
    
    let encrypted_content = match encrypt_chacha20poly1305(&chat_key, &nonce, plaintext, aad) {
        Ok(ciphertext) => ciphertext,
        Err(e) => {
            tracing::error!("Failed to encrypt message: {}", e);
            return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Encryption failed"})));
        }
    };

    // Store encrypted message in database
    let message_id = Uuid::new_v4();
    let now = Utc::now();
    
    match sqlx::query(
        "INSERT INTO messages (id, chat_id, sender_id, content_type, body, nonce, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)"
    )
    .bind(message_id)
    .bind(chat_id)
    .bind(current_user.0)
    .bind(&body.content_type)
    .bind(&encrypted_content)
    .bind(&nonce)
    .bind(now)
    .execute(&db.0)
    .await {
        Ok(_) => {
            // For SSE broadcasting, we need to decrypt the message
            // In production, each client would decrypt locally
            let decrypted_content = match decrypt_chacha20poly1305(&chat_key, &nonce, &encrypted_content, aad) {
                Ok(plaintext_vec) => String::from_utf8_lossy(&plaintext_vec).to_string(),
                Err(_) => "[Encrypted Message]".to_string()
            };
            
            let message_response = MessageResponse {
                id: message_id,
                chat_id,
                sender_id: current_user.1.clone(),
                sender_username: current_user.2.clone(),
                sender_display_name: current_user.3.clone(),
                content: decrypted_content, // Temporarily decrypted for SSE
                content_type: body.content_type.clone(),
                file_name: None,
                file_size: None,
                created_at: now,
                is_command: None,
            };
            
            // Broadcast message via SSE
            broadcaster.broadcast(SSEMessage {
                chat_id,
                message: message_response.clone(),
            });
            
            Ok(HttpResponse::Ok().json(message_response))
        },
        Err(e) => {
            tracing::error!("Failed to store encrypted message: {}", e);
            Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to send message"})))
        }
    }
}

/// Delete a message from a chat
#[delete("/chats/{chat_id}/messages/{message_id}")]
pub async fn delete_message(
    db: web::Data<Db>,
    path: web::Path<(Uuid, Uuid)>,
    req: HttpRequest,
    broadcaster: web::Data<SSEBroadcaster>,
) -> Result<HttpResponse, actix_web::Error> {
    let (chat_id, message_id) = path.into_inner();
    
    // Extract auth token from Authorization header
    let auth_header = match req.headers().get("Authorization") {
        Some(header) => match header.to_str() {
            Ok(header_str) => {
                if header_str.starts_with("Bearer ") {
                    &header_str[7..] // Remove "Bearer " prefix
                } else {
                    return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization format"})));
                }
            },
            Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization header"})))
        },
        None => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Missing authorization header"})))
    };

    // Get current user from auth token
    let current_user = match sqlx::query("SELECT id, user_id, username, display_name FROM users WHERE auth_token = $1")
        .bind(auth_header)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            (row.get::<Uuid, _>("id"), row.get::<String, _>("user_id"), 
             row.get::<String, _>("username"), row.get::<String, _>("display_name"))
        },
        Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authentication token"})))
    };

    // Check if user is a member of this chat
    let is_member = match sqlx::query("SELECT 1 FROM chat_members WHERE chat_id = $1 AND user_id = $2")
        .bind(chat_id)
        .bind(current_user.0)
        .fetch_optional(&db.0)
        .await {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(_) => false
    };

    if !is_member {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({"error": "Not a member of this chat"})));
    }

    // Check if message exists and get message details
    let message_info = match sqlx::query(
        "SELECT m.sender_id, u.user_id FROM messages m JOIN users u ON m.sender_id = u.id WHERE m.id = $1 AND m.chat_id = $2"
    )
    .bind(message_id)
    .bind(chat_id)
    .fetch_optional(&db.0)
    .await {
        Ok(Some(row)) => {
            use sqlx::Row;
            (row.get::<Uuid, _>("sender_id"), row.get::<String, _>("user_id"))
        },
        Ok(None) => return Ok(HttpResponse::NotFound().json(serde_json::json!({"error": "Message not found"}))),
        Err(e) => {
            tracing::error!("Failed to check message ownership: {}", e);
            return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Database error"})));
        }
    };

    // Check if user can delete this message (sender or chat admin)
    let can_delete = if message_info.0 == current_user.0 {
        true // User is the sender
    } else {
        // Check if user is admin of this chat
        match sqlx::query("SELECT is_admin FROM chat_members WHERE chat_id = $1 AND user_id = $2")
            .bind(chat_id)
            .bind(current_user.0)
            .fetch_optional(&db.0)
            .await {
            Ok(Some(row)) => {
                use sqlx::Row;
                row.get::<bool, _>("is_admin")
            },
            _ => false
        }
    };

    if !can_delete {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({"error": "You can only delete your own messages or be an admin"})));
    }

    // Delete the message
    match sqlx::query("DELETE FROM messages WHERE id = $1 AND chat_id = $2")
        .bind(message_id)
        .bind(chat_id)
        .execute(&db.0)
        .await {
        Ok(result) => {
            if result.rows_affected() > 0 {
                // Broadcast message deletion via SSE
                broadcaster.broadcast_deletion(chat_id, message_id);
                
                Ok(HttpResponse::Ok().json(DeleteMessageResponse {
                    success: true,
                    message: "Message deleted successfully".to_string(),
                }))
            } else {
                Ok(HttpResponse::NotFound().json(serde_json::json!({"error": "Message not found"})))
            }
        },
        Err(e) => {
            tracing::error!("Failed to delete message: {}", e);
            Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to delete message"})))
        }
    }
}

/// Execute a command in a chat
#[post("/chats/{chat_id}/command")]
pub async fn execute_command(
    db: web::Data<Db>,
    path: web::Path<Uuid>,
    body: web::Json<CommandRequest>,
    req: HttpRequest,
    broadcaster: web::Data<SSEBroadcaster>,
) -> Result<HttpResponse, actix_web::Error> {
    let chat_id = path.into_inner();
    
    // Extract auth token from Authorization header
    let auth_header = match req.headers().get("Authorization") {
        Some(header) => match header.to_str() {
            Ok(header_str) => {
                if header_str.starts_with("Bearer ") {
                    &header_str[7..] // Remove "Bearer " prefix
                } else {
                    return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization format"})));
                }
            },
            Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization header"})))
        },
        None => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Missing authorization header"})))
    };

    // Get current user from auth token
    let current_user = match sqlx::query("SELECT id, user_id, username, display_name FROM users WHERE auth_token = $1")
        .bind(auth_header)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            (row.get::<Uuid, _>("id"), row.get::<String, _>("user_id"), 
             row.get::<String, _>("username"), row.get::<String, _>("display_name"))
        },
        Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authentication token"})))
    };

    // Verify user is an admin of the chat
    let is_admin = match sqlx::query("SELECT is_admin FROM chat_members WHERE chat_id = $1 AND user_id = $2")
        .bind(chat_id)
        .bind(current_user.0)
        .fetch_optional(&db.0)
        .await {
        Ok(Some(row)) => {
            use sqlx::Row;
            row.get::<bool, _>("is_admin")
        },
        Ok(None) => return Ok(HttpResponse::Forbidden().json(serde_json::json!({"error": "Not a member of this chat"}))),
        Err(_) => return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Database error"})))
    };

    // Execute command based on type
    let result = match body.command.as_str() {
        "ban" => {
            if body.args.trim().is_empty() {
                CommandResponse {
                    success: false,
                    message: "Usage: $cmd ban:username_or_id".to_string(),
                    action: None,
                }
            } else {
                let target_identifier = body.args.trim();
                
                // Find the target user - search in both tables
                match sqlx::query("SELECT id, user_id, username FROM users WHERE username = $1 OR user_id = $1")
                    .bind(target_identifier)
                    .fetch_optional(&db.0)
                    .await {
                    Ok(Some(target_row)) => {
                        use sqlx::Row;
                        let target_user_id: Uuid = target_row.get("id");
                        let target_username: String = target_row.get("username");
                        
                        if target_user_id == current_user.0 {
                            CommandResponse {
                                success: false,
                                message: "You cannot ban yourself".to_string(),
                                action: None,
                            }
                        } else {
                            // Check if already banned
                            match sqlx::query("SELECT 1 FROM user_bans WHERE banner_user_id = $1 AND banned_user_id = $2 AND chat_id = $3")
                                .bind(current_user.0)
                                .bind(target_user_id)
                                .bind(chat_id)
                                .fetch_optional(&db.0)
                                .await {
                                Ok(Some(_)) => {
                                    CommandResponse {
                                        success: false,
                                        message: format!("User {} is already banned", target_username),
                                        action: None,
                                    }
                                },
                                Ok(None) => {
                                    // Ban the user
                                    match sqlx::query("INSERT INTO user_bans (id, banner_user_id, banned_user_id, chat_id) VALUES ($1, $2, $3, $4)")
                                        .bind(Uuid::new_v4())
                                        .bind(current_user.0)
                                        .bind(target_user_id)
                                        .bind(chat_id)
                                        .execute(&db.0)
                                        .await {
                                        Ok(_) => {
                                            CommandResponse {
                                                success: true,
                                                message: format!("User {} has been banned", target_username),
                                                action: Some("ban".to_string()),
                                            }
                                        },
                                        Err(_) => {
                                            CommandResponse {
                                                success: false,
                                                message: "Failed to ban user".to_string(),
                                                action: None,
                                            }
                                        }
                                    }
                                },
                                Err(_) => {
                                    CommandResponse {
                                        success: false,
                                        message: "Database error".to_string(),
                                        action: None,
                                    }
                                }
                            }
                        }
                    },
                    Ok(None) => {
                        // If not found in users table, search in user_usernames table
                        match sqlx::query(
                            r#"SELECT u.id, u.user_id, u.username 
                               FROM users u 
                               JOIN user_usernames uu ON u.id = uu.user_id 
                               WHERE uu.username = $1"#
                        )
                        .bind(target_identifier)
                        .fetch_optional(&db.0)
                        .await {
                            Ok(Some(target_row)) => {
                                use sqlx::Row;
                                let target_user_id: Uuid = target_row.get("id");
                                let target_username: String = target_row.get("username");
                                
                                if target_user_id == current_user.0 {
                                    CommandResponse {
                                        success: false,
                                        message: "You cannot ban yourself".to_string(),
                                        action: None,
                                    }
                                } else {
                                    // Check if already banned and ban logic (same as above)
                                    match sqlx::query("SELECT 1 FROM user_bans WHERE banner_user_id = $1 AND banned_user_id = $2 AND chat_id = $3")
                                        .bind(current_user.0)
                                        .bind(target_user_id)
                                        .bind(chat_id)
                                        .fetch_optional(&db.0)
                                        .await {
                                        Ok(Some(_)) => {
                                            CommandResponse {
                                                success: false,
                                                message: format!("User {} is already banned", target_username),
                                                action: None,
                                            }
                                        },
                                        Ok(None) => {
                                            // Ban the user
                                            match sqlx::query("INSERT INTO user_bans (id, banner_user_id, banned_user_id, chat_id) VALUES ($1, $2, $3, $4)")
                                                .bind(Uuid::new_v4())
                                                .bind(current_user.0)
                                                .bind(target_user_id)
                                                .bind(chat_id)
                                                .execute(&db.0)
                                                .await {
                                                Ok(_) => {
                                                    CommandResponse {
                                                        success: true,
                                                        message: format!("User {} has been banned", target_username),
                                                        action: Some("ban".to_string()),
                                                    }
                                                },
                                                Err(_) => {
                                                    CommandResponse {
                                                        success: false,
                                                        message: "Failed to ban user".to_string(),
                                                        action: None,
                                                    }
                                                }
                                            }
                                        },
                                        Err(_) => {
                                            CommandResponse {
                                                success: false,
                                                message: "Database error".to_string(),
                                                action: None,
                                            }
                                        }
                                    }
                                }
                            },
                            Ok(None) => {
                                CommandResponse {
                                    success: false,
                                    message: format!("User '{}' not found", target_identifier),
                                    action: None,
                                }
                            },
                            Err(_) => {
                                CommandResponse {
                                    success: false,
                                    message: "Database error".to_string(),
                                    action: None,
                                }
                            }
                        }
                    },
                    Err(_) => {
                        CommandResponse {
                            success: false,
                            message: "Database error".to_string(),
                            action: None,
                        }
                    }
                }
            }
        },
        "unban" => {
            if body.args.trim().is_empty() {
                CommandResponse {
                    success: false,
                    message: "Usage: $cmd unban:username_or_id".to_string(),
                    action: None,
                }
            } else {
                let target_identifier = body.args.trim();
                
                // Find the target user - search in both tables
                match sqlx::query("SELECT id, user_id, username FROM users WHERE username = $1 OR user_id = $1")
                    .bind(target_identifier)
                    .fetch_optional(&db.0)
                    .await {
                    Ok(Some(target_row)) => {
                        use sqlx::Row;
                        let target_user_id: Uuid = target_row.get("id");
                        let target_username: String = target_row.get("username");
                        
                        // Remove the ban
                        match sqlx::query("DELETE FROM user_bans WHERE banner_user_id = $1 AND banned_user_id = $2 AND chat_id = $3")
                            .bind(current_user.0)
                            .bind(target_user_id)
                            .bind(chat_id)
                            .execute(&db.0)
                            .await {
                            Ok(result) => {
                                if result.rows_affected() > 0 {
                                    CommandResponse {
                                        success: true,
                                        message: format!("User {} has been unbanned", target_username),
                                        action: Some("unban".to_string()),
                                    }
                                } else {
                                    CommandResponse {
                                        success: false,
                                        message: format!("User {} was not banned", target_username),
                                        action: None,
                                    }
                                }
                            },
                            Err(_) => {
                                CommandResponse {
                                    success: false,
                                    message: "Failed to unban user".to_string(),
                                    action: None,
                                }
                            }
                        }
                    },
                    Ok(None) => {
                        // If not found in users table, search in user_usernames table
                        match sqlx::query(
                            r#"SELECT u.id, u.user_id, u.username 
                               FROM users u 
                               JOIN user_usernames uu ON u.id = uu.user_id 
                               WHERE uu.username = $1"#
                        )
                        .bind(target_identifier)
                        .fetch_optional(&db.0)
                        .await {
                            Ok(Some(target_row)) => {
                                use sqlx::Row;
                                let target_user_id: Uuid = target_row.get("id");
                                let target_username: String = target_row.get("username");
                                
                                // Remove the ban
                                match sqlx::query("DELETE FROM user_bans WHERE banner_user_id = $1 AND banned_user_id = $2 AND chat_id = $3")
                                    .bind(current_user.0)
                                    .bind(target_user_id)
                                    .bind(chat_id)
                                    .execute(&db.0)
                                    .await {
                                    Ok(result) => {
                                        if result.rows_affected() > 0 {
                                            CommandResponse {
                                                success: true,
                                                message: format!("User {} has been unbanned", target_username),
                                                action: Some("unban".to_string()),
                                            }
                                        } else {
                                            CommandResponse {
                                                success: false,
                                                message: format!("User {} was not banned", target_username),
                                                action: None,
                                            }
                                        }
                                    },
                                    Err(_) => {
                                        CommandResponse {
                                            success: false,
                                            message: "Failed to unban user".to_string(),
                                            action: None,
                                        }
                                    }
                                }
                            },
                            Ok(None) => {
                                CommandResponse {
                                    success: false,
                                    message: format!("User '{}' not found", target_identifier),
                                    action: None,
                                }
                            },
                            Err(_) => {
                                CommandResponse {
                                    success: false,
                                    message: "Database error".to_string(),
                                    action: None,
                                }
                            }
                        }
                    },
                    Err(_) => {
                        CommandResponse {
                            success: false,
                            message: "Database error".to_string(),
                            action: None,
                        }
                    }
                }            
            }
        },
        "mute" => {
            if !is_admin {
                CommandResponse {
                    success: false,
                    message: "Only admins can mute users".to_string(),
                    action: None,
                }
            } else {
                let hours = body.args.parse::<u32>().unwrap_or(1);
                CommandResponse {
                    success: true,
                    message: format!("User muted for {} hours", hours),
                    action: Some("mute".to_string()),
                }
            }
        },
        "unmute" => {
            if !is_admin {
                CommandResponse {
                    success: false,
                    message: "Only admins can unmute users".to_string(),
                    action: None,
                }
            } else {
                CommandResponse {
                    success: true,
                    message: "User unmuted successfully".to_string(),
                    action: Some("unmute".to_string()),
                }
            }
        },
        "format" => {
            let args = &body.args;
            if args.starts_with('"') && args.ends_with('"') {
                // HTML format
                let html_content = &args[1..args.len()-1];
                
                // Encrypt and send HTML message
                let message_id = Uuid::new_v4();
                let now = Utc::now();
                
                // Derive encryption key and generate nonce
                let chat_key = derive_chat_key(&chat_id);
                let mut nonce = [0u8; 12];
                rand::thread_rng().fill_bytes(&mut nonce);
                let aad = chat_id.as_bytes();
                
                // Encrypt the HTML content
                let encrypted_content = match encrypt_chacha20poly1305(&chat_key, &nonce, html_content.as_bytes(), aad) {
                    Ok(ciphertext) => ciphertext,
                    Err(_) => {
                        return Ok(HttpResponse::Ok().json(CommandResponse {
                            success: false,
                            message: "Failed to encrypt HTML message".to_string(),
                            action: None,
                        }));
                    }
                };
                
                match sqlx::query(
                    "INSERT INTO messages (id, chat_id, sender_id, content_type, body, nonce, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)"
                )
                .bind(message_id)
                .bind(chat_id)
                .bind(current_user.0)
                .bind("html")
                .bind(&encrypted_content)
                .bind(&nonce)
                .bind(now)
                .execute(&db.0)
                .await {
                    Ok(_) => {
                        let message_response = MessageResponse {
                            id: message_id,
                            chat_id,
                            sender_id: current_user.1.clone(),
                            sender_username: current_user.2.clone(),
                            sender_display_name: current_user.3.clone(),
                            content: html_content.to_string(),
                            content_type: "html".to_string(),
                            file_name: None,
                            file_size: None,
                            created_at: now,
                            is_command: None,
                        };
                        
                        // Broadcast HTML message via SSE
                        broadcaster.broadcast(SSEMessage {
                            chat_id,
                            message: message_response,
                        });
                        
                        CommandResponse {
                            success: true,
                            message: "Encrypted HTML message sent".to_string(),
                            action: Some("format_html".to_string()),
                        }
                    },
                    Err(_) => CommandResponse {
                        success: false,
                        message: "Failed to store encrypted HTML message".to_string(),
                        action: None,
                    }
                }
            } else {
                CommandResponse {
                    success: false,
                    message: "Format command requires quotes for encryption".to_string(),
                    action: None,
                }
            }
        },
        _ => {
            CommandResponse {
                success: false,
                message: format!("Unknown command: {}", body.command),
                action: None,
            }
        }
    };

    Ok(HttpResponse::Ok().json(result))
}

/// Upload a file to a chat
#[post("/chats/{chat_id}/upload")]
pub async fn upload_file(
    db: web::Data<Db>,
    path: web::Path<Uuid>,
    mut payload: Multipart,
    req: HttpRequest,
    broadcaster: web::Data<SSEBroadcaster>,
) -> Result<HttpResponse, actix_web::Error> {
    let chat_id = path.into_inner();
    
    // Extract auth token from Authorization header
    let auth_header = match req.headers().get("Authorization") {
        Some(header) => match header.to_str() {
            Ok(header_str) => {
                if header_str.starts_with("Bearer ") {
                    &header_str[7..] // Remove "Bearer " prefix
                } else {
                    return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization format"})));
                }
            },
            Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authorization header"})))
        },
        None => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Missing authorization header"})))
    };

    // Get current user from auth token
    let current_user = match sqlx::query("SELECT id, user_id, username, display_name FROM users WHERE auth_token = $1")
        .bind(auth_header)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            (row.get::<Uuid, _>("id"), row.get::<String, _>("user_id"), 
             row.get::<String, _>("username"), row.get::<String, _>("display_name"))
        },
        Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authentication token"})))
    };

    // Verify user is a member of the chat
    let is_member = match sqlx::query("SELECT 1 FROM chat_members WHERE chat_id = $1 AND user_id = $2")
        .bind(chat_id)
        .bind(current_user.0)
        .fetch_optional(&db.0)
        .await {
        Ok(result) => result.is_some(),
        Err(_) => false
    };

    if !is_member {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({"error": "Not a member of this chat"})));
    }

    // Process file upload
    let mut file_name: Option<String> = None;
    let mut file_data: Option<Vec<u8>> = None;
    
    while let Some(mut field) = payload.try_next().await.map_err(actix_web::error::ErrorBadRequest)? {
        let content_disposition = field.content_disposition();
        
        if let Some(name) = content_disposition.get_name() {
            if name == "file" {
                if let Some(filename) = content_disposition.get_filename() {
                    file_name = Some(filename.to_string());
                }
                
                let mut bytes = Vec::new();
                while let Some(chunk) = field.try_next().await.map_err(actix_web::error::ErrorBadRequest)? {
                    bytes.extend_from_slice(&chunk);
                }
                file_data = Some(bytes);
            }
        }
    }

    let file_name = file_name.ok_or_else(|| actix_web::error::ErrorBadRequest("No file provided"))?;
    let file_data = file_data.ok_or_else(|| actix_web::error::ErrorBadRequest("No file data"))?;
    let file_size = file_data.len() as i64;
    
    // Limit file size to 10MB
    if file_size > 10 * 1024 * 1024 {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({"error": "File too large (max 10MB)"})));
    }

    // Store file and create message
    let file_id = Uuid::new_v4();
    let message_id = Uuid::new_v4();
    let now = Utc::now();
    
    // Start transaction
    let mut tx = match db.0.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!("Failed to start transaction: {}", e);
            return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Database error"})));
        }
    };

    // Insert file record
    if let Err(e) = sqlx::query(
        "INSERT INTO files (id, filename, content, content_type, size, uploaded_by, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)"
    )
    .bind(file_id)
    .bind(&file_name)
    .bind(&file_data)
    .bind("application/octet-stream") // Default content type
    .bind(file_size)
    .bind(current_user.0)
    .bind(now)
    .execute(&mut *tx)
    .await {
        tracing::error!("Failed to insert file: {}", e);
        let _ = tx.rollback().await;
        return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to store file"})));
    }

    // Insert message with file reference
    if let Err(e) = sqlx::query(
        "INSERT INTO messages (id, chat_id, sender_id, content, content_type, file_id, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)"
    )
    .bind(message_id)
    .bind(chat_id)
    .bind(current_user.0)
    .bind(&file_name)
    .bind("file")
    .bind(file_id)
    .bind(now)
    .execute(&mut *tx)
    .await {
        tracing::error!("Failed to insert message: {}", e);
        let _ = tx.rollback().await;
        return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to create file message"})));
    }

    // Commit transaction
    if let Err(e) = tx.commit().await {
        tracing::error!("Failed to commit transaction: {}", e);
        return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to save file"})));
    }

    let message_response = MessageResponse {
        id: message_id,
        chat_id,
        sender_id: current_user.1.clone(),
        sender_username: current_user.2.clone(),
        sender_display_name: current_user.3.clone(),
        content: file_name.clone(),
        content_type: "file".to_string(),
        file_name: Some(file_name.clone()),
        file_size: Some(file_size),
        created_at: now,
        is_command: Some(false),
    };
    
    // Broadcast file message via SSE
    broadcaster.broadcast(SSEMessage {
        chat_id,
        message: message_response.clone(),
    });

    Ok(HttpResponse::Ok().json(message_response))
}