//! What a call leaves in the memory of the process after it ended (docs/enclave.md section 3).

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::{mpsc, Arc};

use credential_enclave_protocol::encoding::{b64u, to_json};
use credential_enclave_protocol::{app, limits};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{provider, quiet_provider};
use crate::platform::local::kernel_random;
use crate::testing::{App, Harness, Reply};

/// A secret of the test. The test keeps its bytes inverted, so that the search does not find
/// the value it searches for.
struct Marker {
    inverted: Vec<u8>,
}

impl Marker {
    fn of(secret: &[u8]) -> Marker {
        Marker {
            inverted: secret.iter().map(|byte| !byte).collect(),
        }
    }

    /// A random token and the marker of the middle of it.
    fn token() -> (String, Marker) {
        let mut random = [0u8; 768];
        kernel_random(&mut random).unwrap();
        let token = b64u(&random);
        let marker = Marker::of(&token.as_bytes()[500..532]);
        (token, marker)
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
    let (access_token, access) = Marker::token();
    let (refresh_token, refresh) = Marker::token();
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

/// The user key of a grant is in the memory of the node while the grant is in force, and
/// nowhere after the account revoked it (protocol.md 5.4): not in the state of the account, and
/// not in the frames and structures the key passed through on its way there.
#[tokio::test]
async fn a_revoke_leaves_no_copy_of_the_user_key() {
    let provider = quiet_provider().await;
    let harness = Arc::new(Harness::configured(&provider).await);
    let app = App::new("alice", 1);
    // The app side of the test never holds the bytes of the key outside this buffer.
    let mut key = Zeroizing::new(vec![0u8; 32]);
    kernel_random(&mut key).unwrap();
    let marker = Marker::of(&key);
    let key_text = b64u(&key);
    drop(key);

    let attested = app.attest(&harness).await;
    let payload = app::grant_payload(
        &app.keys,
        "alice",
        &attested.node,
        &attested.challenge,
        app.custody,
        harness.node.now_ms() + limits::GRANT_MAX_MS,
    );
    let mut payload: Value = serde_json::from_slice(&payload).unwrap();
    payload["user_key"] = json!(key_text);
    let envelope = app.envelope(&attested, &to_json(&payload));

    // The grant runs on a thread that does nothing after it, like a worker of the program that
    // gets no further call: nothing writes over what the call left on its stack.
    let (granted, wait_for_grant) = mpsc::channel();
    let (end, wait_for_end) = mpsc::channel::<()>();
    let worker = std::thread::spawn({
        let (harness, user_id) = (harness.clone(), app.user_id.clone());
        move || {
            let body = json!({"user_id": user_id, "envelope": envelope});
            let answer = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(harness.post("/v1/messages", body));
            granted.send(answer).unwrap();
            let _ = wait_for_end.recv();
        }
    });
    let (_, answer) = wait_for_grant.recv().unwrap();
    assert_eq!(answer["grant"]["state"], "active");
    assert!(marker.copies() > 0);

    assert_eq!(app.revoke(&harness).await["grant"]["state"], "revoked");
    assert_eq!(marker.copies(), 0);
    drop(end);
    worker.join().unwrap();
}
