//! What a call leaves in the memory of the process after it ended (docs/enclave.md section 3).

use std::fs::File;
use std::os::unix::fs::FileExt;

use credential_enclave_protocol::encoding::{b64u, to_json};
use serde_json::json;

use super::provider;
use crate::platform::local::kernel_random;
use crate::testing::{App, Harness, Reply};

/// A token of the test. The test keeps its middle bytes inverted, so that the search does not
/// find the value it searches for.
struct Marker {
    inverted: Vec<u8>,
}

impl Marker {
    fn new() -> (String, Marker) {
        let mut random = [0u8; 768];
        kernel_random(&mut random).unwrap();
        let token = b64u(&random);
        let inverted = token.as_bytes()[500..532]
            .iter()
            .map(|byte| !byte)
            .collect();
        (token, Marker { inverted })
    }

    fn is_at(&self, bytes: &[u8]) -> bool {
        bytes.len() >= self.inverted.len()
            && bytes
                .iter()
                .zip(&self.inverted)
                .all(|(byte, kept)| *byte == !kept)
    }

    /// How often the marker is in the writable memory of this process.
    fn copies(&self) -> usize {
        const STEP: usize = 1 << 20;
        let memory = File::open("/proc/self/mem").unwrap();
        let first = !self.inverted[0];
        let mut copies = 0;
        for line in std::fs::read_to_string("/proc/self/maps").unwrap().lines() {
            let mut fields = line.split_whitespace();
            let (Some(range), Some(rights)) = (fields.next(), fields.next()) else {
                continue;
            };
            if !rights.starts_with("rw") {
                continue;
            }
            let (start, end) = range.split_once('-').unwrap();
            let start = u64::from_str_radix(start, 16).unwrap();
            let end = u64::from_str_radix(end, 16).unwrap();
            let mut at = start;
            while at < end {
                let length = usize::try_from(end - at)
                    .unwrap()
                    .min(STEP + self.inverted.len());
                let mut bytes = vec![0u8; length];
                // A region that another test freed since the list was made cannot be read.
                if memory.read_exact_at(&mut bytes, at).is_ok() {
                    copies += memchr::memchr_iter(first, &bytes)
                        .filter(|index| *index < STEP && self.is_at(&bytes[*index..]))
                        .count();
                }
                at += STEP as u64;
            }
        }
        copies
    }
}

/// The tokens of an exchange pass the TLS and HTTP libraries, a buffer that grows with every
/// chunk, a JSON value and the plaintext of a record. When the call and its connections ended,
/// none of them is left in memory that was freed.
#[test]
fn an_exchange_leaves_no_token_in_freed_memory() {
    let (access_token, access) = Marker::new();
    let (refresh_token, refresh) = Marker::new();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async move {
        let body = to_json(&json!({
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_in": 3599,
            "scope": "openid",
        }));
        let provider = provider(move |_| {
            let mut response = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
            for chunk in body.chunks(600) {
                response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                response.extend_from_slice(chunk);
                response.extend_from_slice(b"\r\n");
            }
            response.extend_from_slice(b"0\r\n\r\n");
            Reply::Raw(response)
        })
        .await;
        let harness = Harness::configured(&provider).await;
        let app = App::new("alice", 1);
        app.grant(&harness).await;
        let (status, begun) = harness
            .post(
                "/v1/oauth/begin",
                json!({
                    "user_id": "alice", "provider": "google_workspace",
                    "operator_state": "s", "params": {"scope": "openid"},
                }),
            )
            .await;
        assert_eq!(status, 200, "{begun}");
        let (status, completed) = harness
            .post(
                "/v1/oauth/complete",
                json!({"user_id": "alice", "state": begun["state"], "code": "c"}),
            )
            .await;
        assert_eq!(status, 200, "{completed}");
        assert_eq!(completed["public"]["has_refresh_token"], true);
    });
    // The end of the runtime ends the connections and the provider stand-in.
    drop(runtime);
    assert_eq!((access.copies(), refresh.copies()), (0, 0));
}
