use actix_multipart::Multipart;
use actix_web::{get, post, web, HttpResponse};
use futures_util::TryStreamExt as _;
use uuid::Uuid;
use crate::db::Db;

#[post("/files/upload")]
pub async fn upload_file(db: web::Data<Db>, mut payload: Multipart) -> Result<HttpResponse, actix_web::Error> {
    let mut filename = String::from("file.bin");
    let mut mime = String::from("application/octet-stream");
    let mut bytes: Vec<u8> = Vec::new();
    
    while let Ok(Some(mut field)) = payload.try_next().await {
        let cd = field.content_disposition();
        if let Some(name) = cd.get_filename() {
            filename = name.to_string(); 
        }
        if let Some(ct) = field.content_type() {
            mime = ct.to_string();
        }
        while let Ok(Some(chunk)) = field.try_next().await {
            if bytes.len() + chunk.len() > 150 * 1024 * 1024 { // 150 MB
                return Ok(HttpResponse::BadRequest().body("file too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
    }
    
    let id = Uuid::new_v4();
    match sqlx::query("INSERT INTO files (id, uploader_id, filename, mime, size_bytes, content) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(id)
        .bind(Option::<Uuid>::None)
        .bind(&filename)
        .bind(&mime)
        .bind(bytes.len() as i64)
        .bind(&bytes)
        .execute(&db.0)
        .await {
        Ok(_) => Ok(HttpResponse::Ok().json(serde_json::json!({"id": id}))),
        Err(_) => Ok(HttpResponse::InternalServerError().finish())
    }
}

#[get("/files/{id}")]
pub async fn download_file(db: web::Data<Db>, path: web::Path<Uuid>) -> Result<HttpResponse, actix_web::Error> {
    let id = path.into_inner();
    match sqlx::query("SELECT filename, mime, content FROM files WHERE id = $1")
        .bind(id)
        .fetch_one(&db.0)
        .await {
        Ok(row) => {
            use sqlx::Row;
            let filename: String = row.get("filename");
            let mime: String = row.get("mime");
            let content: Vec<u8> = row.get("content");
            Ok(HttpResponse::Ok()
                .append_header(("Content-Type", mime))
                .append_header(("Content-Disposition", format!("attachment; filename=\"{}\"", filename)))
                .body(content))
        },
        Err(_) => Ok(HttpResponse::NotFound().finish())
    }
}

