use actix::{Actor, StreamHandler, Handler, Message, Recipient, ActorContext, AsyncContext};
use actix_web_actors::ws;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: Uuid,
    pub chat_id: Uuid,
    pub sender_id: String,
    pub sender_username: String,
    pub sender_display_name: String,
    pub content: String,
    pub content_type: String,
    pub file_name: Option<String>,
    pub file_size: Option<i64>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Message)]
#[rtype(result = "()")]
pub struct BroadcastMessage {
    pub chat_id: Uuid,
    pub message: ChatMessage,
}

#[derive(Message)]
#[rtype(result = "()")]
pub struct Connect {
    pub user_id: Uuid,
    pub chat_id: Uuid,
    pub addr: Recipient<WsMessage>,
}

#[derive(Message)]
#[rtype(result = "()")]
pub struct Disconnect {
    pub user_id: Uuid,
    pub chat_id: Uuid,
}

#[derive(Message)]
#[rtype(result = "()")]
pub struct WsMessage(pub String);

pub struct ChatServer {
    // chat_id -> user_id -> websocket address
    sessions: HashMap<Uuid, HashMap<Uuid, Recipient<WsMessage>>>,
}

impl ChatServer {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    fn send_message_to_chat(&self, chat_id: &Uuid, message: &str) {
        if let Some(chat_sessions) = self.sessions.get(chat_id) {
            for addr in chat_sessions.values() {
                let _ = addr.do_send(WsMessage(message.to_string()));
            }
        }
    }
}

impl Actor for ChatServer {
    type Context = actix::Context<Self>;
}

impl Handler<Connect> for ChatServer {
    type Result = ();

    fn handle(&mut self, msg: Connect, _: &mut Self::Context) -> Self::Result {
        self.sessions
            .entry(msg.chat_id)
            .or_insert_with(HashMap::new)
            .insert(msg.user_id, msg.addr);
        
        tracing::info!("User {} connected to chat {}", msg.user_id, msg.chat_id);
    }
}

impl Handler<Disconnect> for ChatServer {
    type Result = ();

    fn handle(&mut self, msg: Disconnect, _: &mut Self::Context) -> Self::Result {
        if let Some(chat_sessions) = self.sessions.get_mut(&msg.chat_id) {
            chat_sessions.remove(&msg.user_id);
            if chat_sessions.is_empty() {
                self.sessions.remove(&msg.chat_id);
            }
        }
        
        tracing::info!("User {} disconnected from chat {}", msg.user_id, msg.chat_id);
    }
}

impl Handler<BroadcastMessage> for ChatServer {
    type Result = ();

    fn handle(&mut self, msg: BroadcastMessage, _: &mut Self::Context) -> Self::Result {
        let message_json = serde_json::json!({
            "type": "new_message",
            "data": msg.message
        });
        
        self.send_message_to_chat(&msg.chat_id, &message_json.to_string());
    }
}

pub struct WsSession {
    pub user_id: Option<Uuid>,
    pub chat_id: Option<Uuid>,
    pub chat_server: actix::Addr<ChatServer>,
}

impl Actor for WsSession {
    type Context = ws::WebsocketContext<Self>;

    fn started(&mut self, ctx: &mut Self::Context) {
        tracing::info!("WebSocket session started");
    }

    fn stopped(&mut self, _ctx: &mut Self::Context) {
        if let (Some(user_id), Some(chat_id)) = (self.user_id, self.chat_id) {
            self.chat_server.do_send(Disconnect {
                user_id,
                chat_id,
            });
        }
    }
}

impl StreamHandler<Result<ws::Message, ws::ProtocolError>> for WsSession {
    fn handle(&mut self, msg: Result<ws::Message, ws::ProtocolError>, ctx: &mut Self::Context) {
        match msg {
            Ok(ws::Message::Ping(msg)) => ctx.pong(&msg),
            Ok(ws::Message::Text(text)) => {
                let text = text.trim();
                tracing::debug!("Received WebSocket message: {}", text);
                
                // Handle connection message
                if let Ok(connect_msg) = serde_json::from_str::<serde_json::Value>(&text) {
                    if connect_msg["type"] == "connect" {
                        if let (Some(user_id_str), Some(chat_id_str)) = (
                            connect_msg["user_id"].as_str(),
                            connect_msg["chat_id"].as_str()
                        ) {
                            if let (Ok(user_id), Ok(chat_id)) = (
                                Uuid::parse_str(user_id_str),
                                Uuid::parse_str(chat_id_str)
                            ) {
                                self.user_id = Some(user_id);
                                self.chat_id = Some(chat_id);
                                
                                self.chat_server.do_send(Connect {
                                    user_id,
                                    chat_id,
                                    addr: ctx.address().recipient(),
                                });
                                
                                let response = serde_json::json!({
                                    "type": "connected",
                                    "chat_id": chat_id
                                });
                                ctx.text(response.to_string());
                            }
                        }
                    }
                }
            },
            Ok(ws::Message::Binary(_)) => {},
            Ok(ws::Message::Close(reason)) => {
                ctx.close(reason);
                ctx.stop();
            },
            _ => ctx.stop(),
        }
    }
}

impl Handler<WsMessage> for WsSession {
    type Result = ();

    fn handle(&mut self, msg: WsMessage, ctx: &mut Self::Context) -> Self::Result {
        ctx.text(msg.0);
    }
}