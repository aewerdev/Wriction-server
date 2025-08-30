use actix_web::{get, post, web, HttpResponse};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use crate::db::Db;

#[derive(Serialize, Deserialize)]
pub struct PrekeyBundleIn {
    pub identity_pub: String,      // base64(32)
    pub signed_prekey_pub: String, // base64(32)
    pub signed_prekey_sig: String, // base64(64)
    pub one_time_prekeys: Vec<String>, // base64(32)
}

#[post("/e2e/prekeys")]
pub async fn publish_prekeys(db: web::Data<Db>, user_id: web::Query<Uuid>, body: web::Json<PrekeyBundleIn>) -> Result<HttpResponse, actix_web::Error> {
    let uid = user_id.into_inner();
    
    // Insert identity key
    let _ = sqlx::query("INSERT INTO e2e_identity_keys (user_id, identity_pub) VALUES ($1, $2) ON CONFLICT (user_id) DO UPDATE SET identity_pub = EXCLUDED.identity_pub")
        .bind(uid)
        .bind(base64::decode(&body.identity_pub).unwrap_or_default())
        .execute(&db.0).await;
        
    // Insert signed prekey
    let _ = sqlx::query("INSERT INTO e2e_signed_prekeys (user_id, prekey_pub, signature) VALUES ($1, $2, $3) ON CONFLICT (user_id) DO UPDATE SET prekey_pub = EXCLUDED.prekey_pub, signature = EXCLUDED.signature")
        .bind(uid)
        .bind(base64::decode(&body.signed_prekey_pub).unwrap_or_default())
        .bind(base64::decode(&body.signed_prekey_sig).unwrap_or_default())
        .execute(&db.0).await;
        
    // Insert one-time prekeys
    for pk in &body.one_time_prekeys {
        let _ = sqlx::query("INSERT INTO e2e_one_time_prekeys (id, user_id, prekey_pub, consumed) VALUES ($1, $2, $3, FALSE)")
            .bind(Uuid::new_v4())
            .bind(uid)
            .bind(base64::decode(pk).unwrap_or_default())
            .execute(&db.0).await;
    }
    
    Ok(HttpResponse::Ok().finish())
}

#[derive(Serialize, Deserialize)]
pub struct PrekeyBundleOut {
    pub identity_pub: String,
    pub signed_prekey_pub: String,
    pub signed_prekey_sig: String,
    pub one_time_prekey: Option<String>,
}

#[get("/e2e/prekeys/{user_id}")]
pub async fn fetch_prekeys(db: web::Data<Db>, path: web::Path<Uuid>) -> Result<HttpResponse, actix_web::Error> {
    let uid = path.into_inner();
    use sqlx::Row;
    
    let id_row = sqlx::query("SELECT identity_pub FROM e2e_identity_keys WHERE user_id = $1")
        .bind(uid).fetch_one(&db.0).await;
    let spk_row = sqlx::query("SELECT prekey_pub, signature FROM e2e_signed_prekeys WHERE user_id = $1")
        .bind(uid).fetch_one(&db.0).await;
        
    match (id_row, spk_row) {
        (Ok(idr), Ok(spkr)) => {
            let identity_pub: Vec<u8> = idr.get("identity_pub");
            let prekey_pub: Vec<u8> = spkr.get("prekey_pub");
            let signature: Vec<u8> = spkr.get("signature");
            
            // take one one-time prekey if available
            let otk = sqlx::query("SELECT id, prekey_pub FROM e2e_one_time_prekeys WHERE user_id = $1 AND consumed = FALSE LIMIT 1")
                .bind(uid).fetch_optional(&db.0).await.unwrap_or(None);
                
            if let Some(row) = otk {
                let otk_id: Uuid = row.get("id");
                let otk_pub: Vec<u8> = row.get("prekey_pub");
                let _ = sqlx::query("UPDATE e2e_one_time_prekeys SET consumed = TRUE WHERE id = $1")
                    .bind(otk_id).execute(&db.0).await;
                Ok(HttpResponse::Ok().json(PrekeyBundleOut {
                    identity_pub: base64::encode(identity_pub),
                    signed_prekey_pub: base64::encode(prekey_pub),
                    signed_prekey_sig: base64::encode(signature),
                    one_time_prekey: Some(base64::encode(otk_pub)),
                }))
            } else {
                Ok(HttpResponse::Ok().json(PrekeyBundleOut {
                    identity_pub: base64::encode(identity_pub),
                    signed_prekey_pub: base64::encode(prekey_pub),
                    signed_prekey_sig: base64::encode(signature),
                    one_time_prekey: None,
                }))
            }
        }
        _ => Ok(HttpResponse::NotFound().finish()),
    }
}
