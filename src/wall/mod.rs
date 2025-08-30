use actix_web::{get, post, web, HttpResponse};
use sqlx::Row;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::Db;

#[derive(Serialize, Deserialize)]
pub struct WallPostIn {
    pub user_id: Uuid,
    pub body: String,
}

#[derive(Serialize, Deserialize)]
pub struct WallPostOut {
    pub id: Uuid,
    pub user_id: Uuid,
    pub body: String,
}

#[post("/wall/post")]
pub async fn post_wall(db: web::Data<Db>, payload: web::Json<WallPostIn>) -> Result<HttpResponse, actix_web::Error> {
    let id = Uuid::new_v4();
    match sqlx::query("INSERT INTO wall_posts (id, user_id, body) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(payload.user_id)
        .bind(payload.body.as_str())
        .execute(&db.0)
        .await {
        Ok(_) => Ok(HttpResponse::Ok().json(WallPostOut { 
            id, 
            user_id: payload.user_id, 
            body: payload.body.clone() 
        })),
        Err(_) => Ok(HttpResponse::InternalServerError().finish())
    }
}

#[get("/wall/{user_id}")]
pub async fn get_wall(db: web::Data<Db>, path: web::Path<Uuid>) -> Result<HttpResponse, actix_web::Error> {
    let user_id = path.into_inner();
    match sqlx::query("SELECT id, user_id, body FROM wall_posts WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100")
        .bind(user_id)
        .fetch_all(&db.0)
        .await {
        Ok(rows) => {
            let out: Vec<WallPostOut> = rows.into_iter().map(|r| {
                let id: Uuid = r.get::<Uuid, _>("id");
                let user_id: Uuid = r.get::<Uuid, _>("user_id");
                let body: String = r.get::<String, _>("body");
                WallPostOut { id, user_id, body }
            }).collect();
            Ok(HttpResponse::Ok().json(out))
        },
        Err(_) => Ok(HttpResponse::InternalServerError().finish())
    }
}

