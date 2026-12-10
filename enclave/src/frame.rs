//! The frame of `POST /v1/forward` (enclave.md 5.8), used for the request body and for the
//! response body:
//!
//! ```text
//! frame = meta_len (unsigned 32 bit, big-endian) || meta (UTF-8 JSON, meta_len bytes) || payload
//! ```

use credential_enclave_protocol::encoding::to_json;
use credential_enclave_protocol::ProtocolError;
use hyper::body::Bytes;
use serde::Serialize;

/// The content type of a frame.
pub const CONTENT_TYPE: &str = "application/vnd.pickle.frame";

/// Longest `meta` a node reads: 1 MiB. A request meta holds one record, one address and the
/// request headers.
pub const META_LIMIT_BYTES: usize = 1024 * 1024;

/// The length prefix and the meta of a frame. The payload follows these bytes.
///
/// A meta that cannot be serialized or exceeds the 4 GiB prefix range encodes as an empty
/// object head (`{}`), which `decode` accepts as a valid empty meta: fail-closed (no panic,
/// no truncated/wrong length prefix) for a by-construction unreachable case.
pub fn encode_head<T: Serialize>(meta: &T) -> Vec<u8> {
    let meta = to_json(meta);
    let head_meta = if u32::try_from(meta.len()).is_ok() {
        meta
    } else {
        b"{}".to_vec()
    };
    let length = u32::try_from(head_meta.len()).unwrap_or(2);
    let capacity = head_meta.len().saturating_add(4);
    let mut head = Vec::with_capacity(capacity);
    head.extend_from_slice(&length.to_be_bytes());
    head.extend_from_slice(&head_meta);
    head
}

/// Splits a frame into its meta (a JSON object) and its payload. A frame shorter than its
/// length prefix says, a meta above [`META_LIMIT_BYTES`] and a meta that is not a JSON object
/// are `invalid_request`.
pub fn decode(frame: &Bytes) -> Result<(serde_json::Value, Bytes), ProtocolError> {
    let prefix: [u8; 4] = frame
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ProtocolError::InvalidRequest)?;
    let meta_length = u32::from_be_bytes(prefix) as usize;
    if meta_length > META_LIMIT_BYTES || meta_length > frame.len() - 4 {
        return Err(ProtocolError::InvalidRequest);
    }
    let meta: serde_json::Value = serde_json::from_slice(&frame[4..4 + meta_length])
        .map_err(|_| ProtocolError::InvalidRequest)?;
    if !meta.is_object() {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok((meta, frame.slice(4 + meta_length..)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn frame(meta: &[u8], payload: &[u8]) -> Bytes {
        let mut bytes = (meta.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(meta);
        bytes.extend_from_slice(payload);
        Bytes::from(bytes)
    }

    #[test]
    fn a_frame_round_trips() {
        let mut bytes =
            encode_head(&json!({"status": 200, "headers": [["a", "b"]], "entry": null}));
        assert_eq!(bytes[..4], ((bytes.len() - 4) as u32).to_be_bytes());
        assert_eq!(
            &bytes[4..],
            b"{\"status\":200,\"headers\":[[\"a\",\"b\"]],\"entry\":null}"
        );
        bytes.extend_from_slice(b"\x00\x01payload");
        let (meta, payload) = decode(&Bytes::from(bytes)).unwrap();
        assert_eq!(meta["status"], 200);
        assert_eq!(payload.as_ref(), b"\x00\x01payload");
    }

    #[test]
    fn an_empty_payload_is_a_valid_frame() {
        let (meta, payload) = decode(&frame(b"{}", b"")).unwrap();
        assert!(meta.as_object().unwrap().is_empty());
        assert!(payload.is_empty());
    }

    #[test]
    fn malformed_frames_are_rejected() {
        let invalid = Err(ProtocolError::InvalidRequest);
        assert_eq!(decode(&Bytes::from_static(b"")).map(|_| ()), invalid);
        assert_eq!(
            decode(&Bytes::from_static(b"\x00\x00\x00")).map(|_| ()),
            invalid
        );
        // The length prefix points past the end.
        assert_eq!(
            decode(&Bytes::from_static(b"\x00\x00\x00\x05{}")).map(|_| ()),
            invalid
        );
        // The meta is not JSON, or not an object.
        assert_eq!(decode(&frame(b"nope", b"")).map(|_| ()), invalid);
        assert_eq!(decode(&frame(b"[1]", b"")).map(|_| ()), invalid);
        // A meta above the limit.
        let mut large = ((META_LIMIT_BYTES + 1) as u32).to_be_bytes().to_vec();
        large.resize(4 + META_LIMIT_BYTES + 1, b' ');
        assert_eq!(decode(&Bytes::from(large)).map(|_| ()), invalid);
    }

    #[test]
    fn an_unserializable_meta_encodes_as_an_empty_object() {
        struct BadKey;
        impl Serialize for BadKey {
            fn serialize<S: serde::Serializer>(&self, _s: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("synthetic failure"))
            }
        }
        let head = encode_head(&BadKey);
        let (meta, payload) = decode(&Bytes::from(head)).unwrap();
        assert!(meta.as_object().is_some_and(|object| object.is_empty()));
        assert!(payload.is_empty());
    }
}
