## Wriction API (v0)

This document describes the current server-side APIs:
- MTProto-like TCP transport for encrypted messaging
- Actix Web HTTP API for users, public wall (unencrypted), and files

Base URLs
- TCP transport: 127.0.0.1:7070 (length‑prefixed JSON frames)
- HTTP API: http://127.0.0.1:8080

Environment
- DATABASE_URL=postgres://USER:PASS@HOST/DB

---

## TCP Transport (encrypted)

Framing
- Each frame is big-endian u32 length prefix followed by JSON payload bytes.

Handshake
- Client sends:
```json
{
  "V1": {
    "client_ephemeral_pubkey": "base64(32 bytes)",
    "random": "base64(32 bytes)"
  }
}
```
  Type: `core.types.ClientHello` serialized as JSON. In-code it is an enum, JSON shown here is conceptual. For client libraries, serialize as our JSON struct equivalent.

- Server replies:
```json
{
  "V1": {
    "server_static_pubkey": "base64(32 bytes)",
    "server_ephemeral_pubkey": "base64(32 bytes)",
    "salt": "base64(32 bytes)",
    "cookie": "base64(16 bytes)"
  }
}
```
  Type: `core.types.ServerHello`.

Key derivation (client and server)
- X25519 shared_secret = DH(client_ephemeral, server_ephemeral)
- HKDF-SHA256(salt=salt, ikm=shared_secret, info=cookie) -> 64 bytes
  - enc_key = first 32 bytes, dec_key = next 32 bytes (client/server swap directions accordingly)

Encrypted frames
```json
{
  "session_id": 123456789,
  "counter": 1,
  "aad": "base64(optional)",
  "nonce": "base64(12 bytes)",
  "ciphertext": "base64"
}
```
Cipher: ChaCha20-Poly1305, AAD = aad, Nonce = 12 bytes per frame.

Plain messages (inside ciphertext as JSON):
- Ping: `{ "Ping": { "nonce": 123 } }` -> server replies `{ "Pong": { "nonce": 123 } }`
- Default E2E opaque envelope: `{ "Opaque": { "from": "user-id", "to": "user-or-chat-id", "payload": "base64(ciphertext)" } }`

---

## HTTP API (unencrypted, for public features and bootstrap)
### E2E Prekeys (X3DH)

POST /e2e/prekeys?user_id=UUID
- Publish identity, signed prekey, and a batch of one-time prekeys (base64-encoded Curve25519).
- Request
```json
{
  "identity_pub": "base64(32)",
  "signed_prekey_pub": "base64(32)",
  "signed_prekey_sig": "base64(64)",
  "one_time_prekeys": ["base64(32)"]
}
```
- Response 200: empty body

GET /e2e/prekeys/{user_id}
- Fetch a bundle for initiating X3DH. Will consume one one-time prekey if available.
- Response 200
```json
{
  "identity_pub": "base64(32)",
  "signed_prekey_pub": "base64(32)",
  "signed_prekey_sig": "base64(64)",
  "one_time_prekey": "base64(32) | null"
}
```

Conventions
- JSON request/response bodies use snake_case fields.
- Errors: standard HTTP codes with optional `{ "error": "message" }` body.

### Users

POST /users
- Create a user.
- Request
```json
{ "username": "alice", "display_name": "Alice" }
```
- Response 200
```json
{ "id": "UUID", "username": "alice", "display_name": "Alice" }
```

GET /users/{username}
- Fetch a user by username.
- Response 200
```json
{ "id": "UUID", "username": "alice", "display_name": "Alice" }
```
- 404 if not found

### Public Wall (per-user, unencrypted)

POST /wall/post
- Create a wall post for a user.
- Request
```json
{ "user_id": "UUID", "body": "Hello world" }
```
- Response 200
```json
{ "id": "UUID", "user_id": "UUID", "body": "Hello world" }
```

GET /wall/{user_id}
- List latest posts for a user (max 100).
- Response 200
```json
[
  { "id": "UUID", "user_id": "UUID", "body": "Hello world" }
]
```

### Files (≤ 150 MB)

POST /files/upload (multipart/form-data)
- Fields: a single file part; filename/content-type auto-detected.
- Response 200
```json
{ "id": "UUID" }
```
- 400 if file too large

GET /files/{id}
- Response 200: binary body with appropriate Content-Type and Content-Disposition.
- 404 if not found.

---

## Data Model (PostgreSQL)

- users(id UUID pk, username TEXT unique, display_name TEXT, avatar_blob BYTEA?, created_at TIMESTAMPTZ)
- wall_posts(id UUID pk, user_id UUID fk->users, body TEXT, created_at TIMESTAMPTZ)
- files(id UUID pk, uploader_id UUID fk->users null, filename TEXT, mime TEXT, size_bytes BIGINT, content BYTEA, created_at TIMESTAMPTZ)
- chats(id UUID pk, is_group BOOLEAN, title TEXT?, created_at TIMESTAMPTZ)
- chat_members(chat_id UUID fk->chats, user_id UUID fk->users, is_admin BOOLEAN, pk(chat_id,user_id))
- messages(id UUID pk, chat_id UUID fk->chats, sender_id UUID fk->users, body BYTEA, created_at TIMESTAMPTZ)

---

## Roadmap (next)
- Add chats/groups HTTP endpoints: create chat/group, add/remove members (≤128), send/list messages.
- Add auth endpoints and session tokens (bind to TCP transport identities).
- Add E2E (X3DH + Double Ratchet) key exchange over encrypted transport for real end-to-end chats.
- Expose OpenAPI docs with Swagger UI (`utoipa`) at /docs.


