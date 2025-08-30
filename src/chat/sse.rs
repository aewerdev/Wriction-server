use actix_web::{get, web, HttpResponse, HttpRequest, Result};
use actix_web::http::header;
use futures_util::StreamExt;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::chat::api::MessageResponse;

#[derive(Clone, Debug)]
pub struct SSEMessage {
    pub chat_id: Uuid,
    pub message: MessageResponse,
}

#[derive(Clone, Debug)]
pub struct SSEDeletionEvent {
    pub chat_id: Uuid,
    pub message_id: Uuid,
}

#[derive(Clone, Debug)]
pub enum SSEEvent {
    NewMessage(SSEMessage),
    MessageDeleted(SSEDeletionEvent),
}

#[derive(Clone)]
pub struct SSEBroadcaster {
    sender: broadcast::Sender<SSEEvent>,
}

impl SSEBroadcaster {
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(100);
        Self { sender }
    }
    
    pub fn broadcast(&self, message: SSEMessage) {
        let _ = self.sender.send(SSEEvent::NewMessage(message));
    }
    
    pub fn broadcast_deletion(&self, chat_id: Uuid, message_id: Uuid) {
        let _ = self.sender.send(SSEEvent::MessageDeleted(SSEDeletionEvent {
            chat_id,
            message_id,
        }));
    }
    
    pub fn subscribe(&self) -> broadcast::Receiver<SSEEvent> {
        self.sender.subscribe()
    }
}

/// Server-Sent Events endpoint for real-time chat updates
#[get("/chats/{chat_id}/events")]
pub async fn chat_events(
    path: web::Path<Uuid>,
    req: HttpRequest,
    broadcaster: web::Data<SSEBroadcaster>,
) -> Result<HttpResponse> {
    let chat_id = path.into_inner();
    
    // Verify authentication (simplified for now)
    let _auth_header = req.headers().get("Authorization");
    
    let mut receiver = broadcaster.subscribe();
    
    let stream = async_stream::stream! {
        // Send initial connection event
        yield Ok::<_, actix_web::Error>(
            web::Bytes::from(format!(
                "data: {}\n\n",
                json!({
                    "type": "connected",
                    "chat_id": chat_id
                })
            ))
        );
        
        // Listen for events
        while let Ok(sse_event) = receiver.recv().await {
            match sse_event {
                SSEEvent::NewMessage(sse_message) => {
                    // Only send messages for this specific chat
                    if sse_message.chat_id == chat_id {
                        let event_data = json!({
                            "type": "new_message",
                            "data": sse_message.message
                        });
                        
                        yield Ok(web::Bytes::from(format!(
                            "data: {}\n\n",
                            event_data
                        )));
                    }
                },
                SSEEvent::MessageDeleted(deletion_event) => {
                    // Only send deletion events for this specific chat
                    if deletion_event.chat_id == chat_id {
                        let event_data = json!({
                            "type": "message_deleted",
                            "data": {
                                "message_id": deletion_event.message_id
                            }
                        });
                        
                        yield Ok(web::Bytes::from(format!(
                            "data: {}\n\n",
                            event_data
                        )));
                    }
                }
            }
        }
    };
    
    Ok(HttpResponse::Ok()
        .append_header((header::CONTENT_TYPE, "text/event-stream"))
        .append_header((header::CACHE_CONTROL, "no-cache"))
        .append_header((header::CONNECTION, "keep-alive"))
        .streaming(stream))
}