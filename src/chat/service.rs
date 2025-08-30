use uuid::Uuid;
use crate::db::Db;

pub struct ChatService {
    db: Db,
}

impl ChatService {
    pub fn new(db: Db) -> Self { Self { db } }

    pub async fn ensure_direct_chat(&self, a: Uuid, b: Uuid) -> anyhow::Result<Uuid> {
        let chat_id = Uuid::new_v4();
        sqlx::query("INSERT INTO chats (id, is_group) VALUES ($1, FALSE)")
            .bind(chat_id)
            .execute(&self.db.0)
            .await?;
        sqlx::query("INSERT INTO chat_members (chat_id, user_id) VALUES ($1, $2), ($1, $3)")
            .bind(chat_id)
            .bind(a)
            .bind(b)
            .execute(&self.db.0)
            .await?;
        Ok(chat_id)
    }

    pub async fn send_message(&self, chat_id: Uuid, sender: Uuid, body: Vec<u8>) -> anyhow::Result<Uuid> {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO messages (id, chat_id, sender_id, body) VALUES ($1, $2, $3, $4)")
            .bind(id)
            .bind(chat_id)
            .bind(sender)
            .bind(body)
            .execute(&self.db.0)
            .await?;
        Ok(id)
    }
}

