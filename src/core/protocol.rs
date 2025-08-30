use bytes::{Buf, BufMut, BytesMut};
use serde::{de::DeserializeOwned, Serialize};

pub fn serialize<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("serialize")
}

pub fn deserialize<T: DeserializeOwned>(data: &[u8]) -> T {
    serde_json::from_slice(data).expect("deserialize")
}

pub fn frame(data: &[u8]) -> BytesMut {
    let mut buf = BytesMut::with_capacity(4 + data.len());
    buf.put_u32(data.len() as u32);
    buf.extend_from_slice(data);
    buf
}

pub fn deframe(src: &mut BytesMut) -> Option<Vec<u8>> {
    if src.len() < 4 { return None; }
    let len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
    if src.len() < 4 + len { return None; }
    src.advance(4);
    let data = src.split_to(len);
    Some(data.to_vec())
}

