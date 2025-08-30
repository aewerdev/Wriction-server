use actix_web::{get, post, delete, web, HttpResponse, HttpRequest};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use crate::db::Db;
use crate::utils::{generate_user_id, generate_auth_token, hash_password, verify_password};
use chrono::{DateTime, Utc};

#[derive(Serialize, Deserialize)]
pub struct SignUpRequest {
    pub username: String,
    pub display_name: String,
    pub password: String,
}

#[derive(Serialize, Deserialize)]
pub struct SignUpResponse {
    pub id: Uuid,
    pub user_id: String,  // Wx... format
    pub username: String,
    pub display_name: String,
    pub auth_token: String,
}

#[derive(Serialize, Deserialize)]
pub struct LoginRequest {
    pub identifier: String,  // username or user_id
    pub password: String,
}

#[derive(Serialize, Deserialize)]
pub struct LoginResponse {
    pub id: Uuid,
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub auth_token: String,
}

#[derive(Serialize, Deserialize)]
pub struct UserSearchRequest {
    pub identifier: String,  // username or user_id
}

#[derive(Serialize, Deserialize)]
pub struct CreateUserIn {
    pub username: String,
    pub display_name: String,
}

#[derive(Serialize, Deserialize)]
pub struct UserOut {
    pub id: Uuid,
    pub user_id: String,
    pub username: String,
    pub display_name: String,
}

#[derive(Serialize, Deserialize)]
pub struct UserUsername {
    pub id: String,
    pub username: String,
    #[serde(rename = "isPrimary")]
    pub is_primary: bool,
    #[serde(rename = "createdAt")]
    pub created_at: String,
}

#[derive(Serialize, Deserialize)]
pub struct AddUsernameRequest {
    pub username: String,
}

#[derive(Serialize, Deserialize)]
pub struct AddUsernameResponse {
    pub id: String,
    pub username: String,
    pub message: String,
}

#[derive(Serialize, Deserialize)]
pub struct GetUsernamesResponse {
    pub usernames: Vec<UserUsername>,
}

#[post("/auth/signup")]
pub async fn signup(db: web::Data<Db>, body: web::Json<SignUpRequest>) -> Result<HttpResponse, actix_web::Error> {
    let id = Uuid::new_v4();
    let user_id = generate_user_id();
    let auth_token = generate_auth_token();
    let password_hash = hash_password(&body.password);
    
    match sqlx::query("INSERT INTO users (id, user_id, username, display_name, password_hash, auth_token) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(id)
        .bind(&user_id)
        .bind(&body.username)
        .bind(&body.display_name)
        .bind(&password_hash)
        .bind(&auth_token)
        .execute(&db.0)
        .await {
        Ok(_) => Ok(HttpResponse::Ok().json(SignUpResponse {
            id,
            user_id,
            username: body.username.clone(),
            display_name: body.display_name.clone(),
            auth_token,
        })),
        Err(e) => {
            tracing::error!("Failed to create user: {}", e);
            if e.to_string().contains("duplicate key") {
                Ok(HttpResponse::Conflict().json(serde_json::json!({"error": "Username already exists"})))
            } else {
                Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to create user"})))
            }
        }
    }
}

#[post("/auth/login")]
pub async fn login(db: web::Data<Db>, body: web::Json<LoginRequest>) -> Result<HttpResponse, actix_web::Error> {
    match sqlx::query("SELECT id, user_id, username, display_name, password_hash, auth_token FROM users WHERE username = $1 OR user_id = $1")
        .bind(&body.identifier)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            let stored_password_hash: String = row.get("password_hash");
            
            if verify_password(&body.password, &stored_password_hash) {
                let id: Uuid = row.get("id");
                let user_id: String = row.get("user_id");
                let username: String = row.get("username");
                let display_name: String = row.get("display_name");
                let auth_token: String = row.get("auth_token");
                
                Ok(HttpResponse::Ok().json(LoginResponse {
                    id,
                    user_id,
                    username,
                    display_name,
                    auth_token,
                }))
            } else {
                Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid credentials"})))
            }
        },
        Err(_) => Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid credentials"})))
    }
}

#[get("/users/search/{identifier}")]
pub async fn search_user(db: web::Data<Db>, path: web::Path<String>) -> Result<HttpResponse, actix_web::Error> {
    let identifier = path.into_inner();
    
    // First, search in the main users table
    match sqlx::query("SELECT id, user_id, username, display_name FROM users WHERE username = $1 OR user_id = $1")
        .bind(&identifier)
        .fetch_optional(&db.0)
        .await {
        Ok(Some(row)) => {
            use sqlx::Row;
            let id: Uuid = row.get("id");
            let user_id: String = row.get("user_id");
            let username: String = row.get("username");
            let display_name: String = row.get("display_name");
            return Ok(HttpResponse::Ok().json(UserOut { id, user_id, username, display_name }));
        },
        Ok(None) => {
            // If not found in users table, search in user_usernames table
            match sqlx::query(
                r#"SELECT u.id, u.user_id, u.username, u.display_name 
                   FROM users u 
                   JOIN user_usernames uu ON u.id = uu.user_id 
                   WHERE uu.username = $1"#
            )
            .bind(&identifier)
            .fetch_optional(&db.0)
            .await {
                Ok(Some(row)) => {
                    use sqlx::Row;
                    let id: Uuid = row.get("id");
                    let user_id: String = row.get("user_id");
                    let username: String = row.get("username");
                    let display_name: String = row.get("display_name");
                    Ok(HttpResponse::Ok().json(UserOut { id, user_id, username, display_name }))
                },
                Ok(None) => Ok(HttpResponse::NotFound().json(serde_json::json!({"error": "User not found"}))),
                Err(_) => Ok(HttpResponse::NotFound().json(serde_json::json!({"error": "User not found"})))
            }
        },
        Err(_) => Ok(HttpResponse::NotFound().json(serde_json::json!({"error": "User not found"})))
    }
}

/// Get all usernames for the authenticated user
#[get("/users/usernames")]
pub async fn get_usernames(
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
    let current_user_id = match sqlx::query("SELECT id, username FROM users WHERE auth_token = $1")
        .bind(auth_header)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            (row.get::<Uuid, _>("id"), row.get::<String, _>("username"))
        },
        Err(_) => return Ok(HttpResponse::Unauthorized().json(serde_json::json!({"error": "Invalid authentication token"})))
    };

    // Get all usernames for this user
    let mut usernames = vec![];
    
    // Add primary username from users table
    usernames.push(UserUsername {
        id: "primary".to_string(),
        username: current_user_id.1.clone(),
        is_primary: true,
        created_at: chrono::Utc::now().to_rfc3339(),
    });
    
    // Add additional usernames from user_usernames table
    match sqlx::query("SELECT id, username, created_at FROM user_usernames WHERE user_id = $1 ORDER BY created_at")
        .bind(current_user_id.0)
        .fetch_all(&db.0)
        .await {
        Ok(rows) => {
            for row in rows {
                use sqlx::Row;
                let id: Uuid = row.get("id");
                let username: String = row.get("username");
                let created_at: DateTime<Utc> = row.get("created_at");
                
                usernames.push(UserUsername {
                    id: id.to_string(),
                    username,
                    is_primary: false,
                    created_at: created_at.to_rfc3339(),
                });
            }
        },
        Err(e) => {
            tracing::error!("Failed to fetch usernames: {}", e);
            return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to fetch usernames"})));
        }
    }
    
    Ok(HttpResponse::Ok().json(GetUsernamesResponse { usernames }))
}

/// Add a new username for the authenticated user
#[post("/users/usernames")]
pub async fn add_username(
    db: web::Data<Db>,
    body: web::Json<AddUsernameRequest>,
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

    // Check current username count (including primary)
    let username_count = match sqlx::query("SELECT COUNT(*) as count FROM user_usernames WHERE user_id = $1")
        .bind(current_user_id)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            let count: i64 = row.get("count");
            count + 1 // +1 for primary username
        },
        Err(_) => return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Database error"})))
    };
    
    if username_count >= 3 {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({"error": "Maximum 3 usernames allowed"})));
    }

    // Validate username
    let username = body.username.trim();
    if username.is_empty() {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({"error": "Username cannot be empty"})));
    }
    
    if username.len() > 50 {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({"error": "Username too long (max 50 characters)"})));
    }

    // Check if username already exists (in both tables)
    let existing_in_users = sqlx::query("SELECT 1 FROM users WHERE username = $1")
        .bind(username)
        .fetch_optional(&db.0)
        .await;
        
    let existing_in_usernames = sqlx::query("SELECT 1 FROM user_usernames WHERE username = $1")
        .bind(username)
        .fetch_optional(&db.0)
        .await;
        
    match (existing_in_users, existing_in_usernames) {
        (Ok(Some(_)), _) | (_, Ok(Some(_))) => {
            return Ok(HttpResponse::Conflict().json(serde_json::json!({"error": "Username already exists"})));
        },
        (Err(_), _) | (_, Err(_)) => {
            return Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Database error"})));
        },
        _ => {} // Username is available
    }

    // Add the username
    let username_id = Uuid::new_v4();
    match sqlx::query("INSERT INTO user_usernames (id, user_id, username) VALUES ($1, $2, $3)")
        .bind(username_id)
        .bind(current_user_id)
        .bind(username)
        .execute(&db.0)
        .await {
        Ok(_) => {
            Ok(HttpResponse::Ok().json(AddUsernameResponse {
                id: username_id.to_string(),
                username: username.to_string(),
                message: "Username added successfully".to_string(),
            }))
        },
        Err(e) => {
            tracing::error!("Failed to add username: {}", e);
            if e.to_string().contains("duplicate key") {
                Ok(HttpResponse::Conflict().json(serde_json::json!({"error": "Username already exists"})))
            } else {
                Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to add username"})))
            }
        }
    }
}

/// Delete a username for the authenticated user
#[delete("/users/usernames/{username_id}")]
pub async fn delete_username(
    db: web::Data<Db>,
    path: web::Path<String>,
    req: HttpRequest,
) -> Result<HttpResponse, actix_web::Error> {
    let username_id = path.into_inner();
    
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

    // Cannot delete primary username
    if username_id == "primary" {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({"error": "Cannot delete primary username"})));
    }

    // Parse UUID
    let parsed_id = match Uuid::parse_str(&username_id) {
        Ok(id) => id,
        Err(_) => return Ok(HttpResponse::BadRequest().json(serde_json::json!({"error": "Invalid username ID format"})))
    };

    // Delete the username (only if it belongs to the current user)
    match sqlx::query("DELETE FROM user_usernames WHERE id = $1 AND user_id = $2")
        .bind(parsed_id)
        .bind(current_user_id)
        .execute(&db.0)
        .await {
        Ok(result) => {
            if result.rows_affected() > 0 {
                Ok(HttpResponse::Ok().json(serde_json::json!({"message": "Username deleted successfully"})))
            } else {
                Ok(HttpResponse::NotFound().json(serde_json::json!({"error": "Username not found or does not belong to you"})))
            }
        },
        Err(e) => {
            tracing::error!("Failed to delete username: {}", e);
            Ok(HttpResponse::InternalServerError().json(serde_json::json!({"error": "Failed to delete username"})))
        }
    }
}

