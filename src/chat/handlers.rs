use crate::core::types::PlainMessage;

pub fn handle_message(msg: PlainMessage) -> Option<PlainMessage> {
    match msg {
        PlainMessage::Opaque { from: _, to: _, payload: _ } => Some(PlainMessage::Pong { nonce: 1 }),
        _ => None,
    }
}

