//! Equivalence and validation tests for the pure core separated from
//! `enclave/src/api/health.rs` (`GET /v1/health`, `enclave.md` 5.1).
//!
//! Every expected JSON string below is written out literally, in the wire order the
//! original `Health` struct in `enclave/src/api/responses.rs` declares (field order is part
//! of the contract, pinned by `health_reports_the_node_in_the_key_order_of_5_1`). The
//! `node` value is the synthetic 43-character unpadded base64url id the original handler
//! would emit for a 32-byte signing key; times and counts are fixed constants, so every
//! assertion is byte-exact and deterministic. No network, no real clock, no node, no
//! secrets.

use health_pure::handler::{capture_snapshot, health_json_of, LogStoreIdView, NodeLike};
use health_pure::health::{
    build_health, credentials_valid_at, health_json, is_fresh, uptime_ms, HealthError,
    HealthSnapshot, LogStoreSnapshot, MAIL_PROVIDERS,
};
use std::cell::Cell;

/// A syntactically valid node id: 43 base64url chars (`b64u` of 32 bytes, no padding).
const NODE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// Fixed start instant (2023-11-14T22:13:20Z), the shape real captures carry.
const STARTED: u64 = 1_700_000_000_000;
/// Fixed capture instant, one second after start.
const NOW: u64 = 1_700_000_001_000;

/// The baseline snapshot: a local (operator) node, unconfigured, no log store — the exact
/// capture the original handler serializes in the surface test's first health call.
fn local_snapshot() -> HealthSnapshot {
    HealthSnapshot {
        node: NODE.to_string(),
        release: "v0.0.0-test".to_string(),
        platform: "local".to_string(),
        custody: "operator".to_string(),
        started_ms: STARTED,
        time_ms: NOW,
        configured: false,
        closing: false,
        accounts: 0,
        grants: 0,
        log_store: None,
    }
}

/// The baseline with a log store held: bucket/region echo, credentials held, one pending.
fn with_log_store() -> HealthSnapshot {
    let mut snapshot = local_snapshot();
    snapshot.configured = true;
    snapshot.accounts = 2;
    snapshot.grants = 1;
    snapshot.log_store = Some(LogStoreSnapshot {
        bucket: "log-bucket-1".to_string(),
        region: "eu-central-1".to_string(),
        credentials_expires_ms: 1_800_000_000_000,
        pending: 3,
    });
    snapshot
}

#[test]
fn local_node_without_log_store_serializes_byte_identical_to_original() {
    // The original handler's exact output shape for this capture (surface test, first
    // health call): field order, null log_store, the one-provider list.
    let json = health_json(&local_snapshot()).unwrap();
    assert_eq!(
        json,
        concat!(
            "{\"node\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",",
            "\"release\":\"v0.0.0-test\",\"platform\":\"local\",\"custody\":\"operator\",",
            "\"started_ms\":1700000000000,\"time_ms\":1700000001000,",
            "\"configured\":false,\"closing\":false,\"accounts\":0,\"grants\":0,",
            "\"mail_providers\":[\"naver_mail\"],\"log_store\":null}"
        )
    );
}

#[test]
fn configured_nitro_node_with_log_store_serializes_every_field() {
    let mut snapshot = with_log_store();
    snapshot.platform = "nitro".to_string();
    snapshot.custody = "enclave".to_string();
    snapshot.release = "v1.5.2".to_string();
    let json = health_json(&snapshot).unwrap();
    assert_eq!(
        json,
        concat!(
            "{\"node\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",",
            "\"release\":\"v1.5.2\",\"platform\":\"nitro\",\"custody\":\"enclave\",",
            "\"started_ms\":1700000000000,\"time_ms\":1700000001000,",
            "\"configured\":true,\"closing\":false,\"accounts\":2,\"grants\":1,",
            "\"mail_providers\":[\"naver_mail\"],",
            "\"log_store\":{\"bucket\":\"log-bucket-1\",\"region\":\"eu-central-1\",",
            "\"credentials_expires_ms\":1800000000000,\"pending\":3}}"
        )
    );
}

#[test]
fn log_store_without_credentials_reports_zero_expiry() {
    // `credentials_expires_ms` is 0 when the node holds no credentials; the body carries
    // the 0, it does not become null.
    let mut snapshot = with_log_store();
    snapshot.log_store.as_mut().unwrap().credentials_expires_ms = 0;
    let json = health_json(&snapshot).unwrap();
    assert!(
        json.contains("\"credentials_expires_ms\":0"),
        "zero expiry must be carried, got {json}"
    );
    let body = build_health(&snapshot).unwrap();
    assert!(!credentials_valid_at(&body, NOW), "0 expiry is never valid");
}

#[test]
fn closing_and_configured_flags_pass_through() {
    let mut snapshot = local_snapshot();
    snapshot.closing = true;
    snapshot.configured = true;
    let json = health_json(&snapshot).unwrap();
    assert!(json.contains("\"configured\":true,\"closing\":true"), "{json}");
}

#[test]
fn mail_providers_is_the_compiled_in_constant() {
    // The original handler inlines `&["naver_mail"]`; the pure core names it once.
    assert_eq!(MAIL_PROVIDERS, &["naver_mail"]);
    let snapshot = local_snapshot();
    let body = build_health(&snapshot).unwrap();
    assert_eq!(body.mail_providers, MAIL_PROVIDERS);
}

#[test]
fn counts_are_carried_unchanged() {
    let mut snapshot = local_snapshot();
    snapshot.accounts = 42;
    snapshot.grants = 7;
    let body = build_health(&snapshot).unwrap();
    assert_eq!((body.accounts, body.grants), (42, 7));
}

#[test]
fn build_is_deterministic_for_the_same_snapshot() {
    let snapshot = with_log_store();
    let first = health_json(&snapshot).unwrap();
    let second = health_json(&snapshot).unwrap();
    assert_eq!(first, second);
    assert_eq!(build_health(&snapshot).unwrap(), build_health(&snapshot).unwrap());
}

#[test]
fn field_accessors_carry_the_snapshot_values() {
    let snapshot = with_log_store();
    let body = build_health(&snapshot).unwrap();
    assert_eq!(body.node, NODE);
    assert_eq!(body.release, "v0.0.0-test");
    assert_eq!(body.platform, "local");
    assert_eq!(body.custody, "operator");
    assert_eq!(body.started_ms, STARTED);
    assert_eq!(body.time_ms, NOW);
    let store = body.log_store.as_ref().unwrap();
    assert_eq!(store.bucket, "log-bucket-1");
    assert_eq!(store.region, "eu-central-1");
    assert_eq!(store.credentials_expires_ms, 1_800_000_000_000);
    assert_eq!(store.pending, 3);
}

#[test]
fn uptime_is_time_minus_start() {
    let snapshot = local_snapshot();
    let body = build_health(&snapshot).unwrap();
    assert_eq!(uptime_ms(&body), 1_000);
}

#[test]
fn freshness_window_accepts_the_capture_instant_and_rejects_stale_and_future() {
    let snapshot = local_snapshot();
    let body = build_health(&snapshot).unwrap();
    // At the capture instant: fresh. Within the window after: fresh. Past it: stale.
    assert!(is_fresh(&body, NOW, 0));
    assert!(is_fresh(&body, NOW + 5_000, 5_000));
    assert!(!is_fresh(&body, NOW + 5_001, 5_000));
    // A body stamped ahead of the caller's clock beyond the window is not fresh.
    assert!(!is_fresh(&body, NOW - 10_000, 5_000));
}

#[test]
fn credentials_boundary_matches_the_writer_rule() {
    // The log-store writer accepts credentials only while `now < expires_ms`
    // (`log_store.rs` `writer`); the pure check is the same boundary.
    let mut snapshot = with_log_store();
    snapshot.log_store.as_mut().unwrap().credentials_expires_ms = NOW + 1;
    let body = build_health(&snapshot).unwrap();
    assert!(credentials_valid_at(&body, NOW));
    assert!(!credentials_valid_at(&body, NOW + 1), "expiry instant itself has passed");
    assert!(!credentials_valid_at(&body, NOW + 2));
}

#[test]
fn no_log_store_means_no_credentials_to_expire() {
    let snapshot = local_snapshot();
    let body = build_health(&snapshot).unwrap();
    assert!(body.log_store.is_none());
    assert!(credentials_valid_at(&body, u64::MAX));
}

#[test]
fn rejects_a_node_id_of_the_wrong_length() {
    for bad in ["", "short", &NODE[..42], &format!("{NODE}A")] {
        let mut snapshot = local_snapshot();
        snapshot.node = bad.to_string();
        assert_eq!(
            build_health(&snapshot),
            Err(HealthError::InvalidNodeId),
            "node id {bad:?} ({} chars)",
            bad.chars().count()
        );
    }
}

#[test]
fn rejects_a_node_id_outside_the_base64url_alphabet() {
    // Padding, standard-base64 '+'/'/', whitespace and non-ASCII never come from `b64u`.
    for bad in [
        format!("{}=", &NODE[..42]),
        format!("{}+", &NODE[..42]),
        format!("{}/{}", &NODE[..21], &NODE[..21]),
        format!("{} ", &NODE[..42]),
        "é".repeat(43),
    ] {
        let mut snapshot = local_snapshot();
        snapshot.node = bad.clone();
        assert_eq!(
            build_health(&snapshot),
            Err(HealthError::InvalidNodeId),
            "node id {bad:?}"
        );
    }
}

#[test]
fn accepts_node_ids_with_dashes_and_underscores() {
    // '-' and '_' are the two base64url-only characters; a real key id may carry either.
    let mut snapshot = local_snapshot();
    snapshot.node = format!("-_{}", "A".repeat(41));
    assert_eq!(snapshot.node.chars().count(), 43);
    assert!(build_health(&snapshot).is_ok());
}

#[test]
fn rejects_an_empty_release_tag() {
    let mut snapshot = local_snapshot();
    snapshot.release = String::new();
    assert_eq!(build_health(&snapshot), Err(HealthError::EmptyRelease));
}

#[test]
fn rejects_an_unknown_platform() {
    for bad in ["", "Nitro", "vsock", "local "] {
        let mut snapshot = local_snapshot();
        snapshot.platform = bad.to_string();
        assert_eq!(
            build_health(&snapshot),
            Err(HealthError::InvalidPlatform),
            "platform {bad:?}"
        );
    }
}

#[test]
fn rejects_an_unknown_custody() {
    for bad in ["", "Enclave", "both"] {
        let mut snapshot = local_snapshot();
        snapshot.custody = bad.to_string();
        assert_eq!(
            build_health(&snapshot),
            Err(HealthError::InvalidCustody),
            "custody {bad:?}"
        );
    }
}

#[test]
fn rejects_a_platform_custody_pair_no_platform_produces() {
    // `nitro` nodes hold enclave keys; `local` nodes hold operator keys. Either cross
    // pairing is a torn or forged snapshot, never a real capture.
    let mut snapshot = local_snapshot();
    snapshot.platform = "nitro".to_string(); // custody still "operator"
    assert_eq!(
        build_health(&snapshot),
        Err(HealthError::PlatformCustodyMismatch)
    );
    let mut snapshot = local_snapshot();
    snapshot.custody = "enclave".to_string(); // platform still "local"
    assert_eq!(
        build_health(&snapshot),
        Err(HealthError::PlatformCustodyMismatch)
    );
}

#[test]
fn rejects_a_capture_time_before_the_start_time() {
    // The node clock never decreases and `started_ms` comes from the same clock, so the
    // original could not emit this; the pure seam rejects the torn snapshot.
    let mut snapshot = local_snapshot();
    snapshot.time_ms = STARTED - 1;
    assert_eq!(build_health(&snapshot), Err(HealthError::TimeBeforeStart));
    // Equality is the boundary: a capture in the start millisecond is valid.
    snapshot.time_ms = STARTED;
    assert!(build_health(&snapshot).is_ok());
}

#[test]
fn rejects_log_store_names_outside_the_validated_forms() {
    // The bucket/region rule is `LogStoreId::parse`'s (`protocol/src/keys.rs`): the pure
    // seam applies the same forms the type enforces, so a malformed echo fails closed.
    for bucket in ["", "ab", "-abc", "abc-", "Abc-def", "a_b-cd"] {
        let mut snapshot = with_log_store();
        snapshot.log_store.as_mut().unwrap().bucket = bucket.to_string();
        assert_eq!(
            build_health(&snapshot),
            Err(HealthError::InvalidBucket),
            "bucket {bucket:?}"
        );
    }
    for region in ["", "us", "us-east", "u-east-1", "us-East-1", "us-east-", "us-east-123"] {
        let mut snapshot = with_log_store();
        snapshot.log_store.as_mut().unwrap().region = region.to_string();
        assert_eq!(
            build_health(&snapshot),
            Err(HealthError::InvalidRegion),
            "region {region:?}"
        );
    }
}

#[test]
fn accepts_the_valid_name_boundaries() {
    // Bucket length edges (3 and 63) and the shortest region form pass; 64 fails.
    let mut snapshot = with_log_store();
    let store = snapshot.log_store.as_mut().unwrap();
    store.bucket = "a1b".to_string();
    store.region = "ab-cd-9".to_string();
    assert!(build_health(&snapshot).is_ok(), "shortest valid names");

    let store = snapshot.log_store.as_mut().unwrap();
    store.bucket = "a".repeat(63);
    store.region = "us-gov-west-1".to_string();
    assert!(build_health(&snapshot).is_ok(), "longest bucket, longer region");

    let store = snapshot.log_store.as_mut().unwrap();
    store.bucket = "a".repeat(64);
    assert_eq!(build_health(&snapshot), Err(HealthError::InvalidBucket));
}

#[test]
fn the_first_fault_in_field_order_is_reported() {
    // Deterministic error precedence: node id, then release, then platform, custody,
    // pairing, time, then the log store names.
    let mut snapshot = local_snapshot();
    snapshot.node = "bad".to_string();
    snapshot.release = String::new();
    assert_eq!(build_health(&snapshot), Err(HealthError::InvalidNodeId));

    let mut snapshot = local_snapshot();
    snapshot.release = String::new();
    snapshot.platform = "bogus".to_string();
    assert_eq!(build_health(&snapshot), Err(HealthError::EmptyRelease));

    let mut snapshot = with_log_store();
    snapshot.platform = "nitro".to_string(); // custody still "operator": pairing fault
    snapshot.time_ms = STARTED - 1; // later fault
    assert_eq!(
        build_health(&snapshot),
        Err(HealthError::PlatformCustodyMismatch)
    );

    let mut snapshot = with_log_store();
    snapshot.time_ms = STARTED - 1;
    snapshot.log_store.as_mut().unwrap().bucket = "AB".to_string();
    assert_eq!(build_health(&snapshot), Err(HealthError::TimeBeforeStart));
}

#[test]
fn error_codes_are_stable_and_carry_no_snapshot_data() {
    // Codes are the log/test surface; they must stay fixed and must not echo field values.
    let cases = [
        (HealthError::InvalidNodeId, "invalid_node_id"),
        (HealthError::EmptyRelease, "empty_release"),
        (HealthError::InvalidPlatform, "invalid_platform"),
        (HealthError::InvalidCustody, "invalid_custody"),
        (HealthError::PlatformCustodyMismatch, "platform_custody_mismatch"),
        (HealthError::TimeBeforeStart, "time_before_start"),
        (HealthError::InvalidBucket, "invalid_bucket"),
        (HealthError::InvalidRegion, "invalid_region"),
    ];
    for (error, code) in cases {
        assert_eq!(error.code(), code);
        assert_eq!(error.to_string(), code);
    }
}

/// A synthetic node for the capture step: every accessor is pure arithmetic over stored
/// fields, and each successful read bumps a counter so the test can prove the capture
/// reads each accessor exactly once — the property the original handler violated for
/// `log_store` (two reads) and `now_ms` (clock re-read inside `grant_count`).
struct FakeNode {
    reads: Cell<usize>,
    log_store: Option<(String, String)>,
    expires_ms: u64,
    pending: usize,
}

impl FakeNode {
    fn local() -> Self {
        FakeNode { reads: Cell::new(0), log_store: None, expires_ms: 0, pending: 0 }
    }
    fn read(&self) -> &Cell<usize> {
        self.reads.set(self.reads.get() + 1);
        &self.reads
    }
}

impl NodeLike for FakeNode {
    fn node_id(&self) -> &str {
        self.read();
        NODE
    }
    fn release(&self) -> &str {
        self.read();
        "v0.0.0-test"
    }
    fn platform_name(&self) -> &'static str {
        self.read();
        "local"
    }
    fn custody_name(&self) -> &'static str {
        self.read();
        "operator"
    }
    fn started_ms(&self) -> u64 {
        self.read();
        STARTED
    }
    fn now_ms(&self) -> u64 {
        self.read();
        NOW
    }
    fn is_configured(&self) -> bool {
        self.read();
        true
    }
    fn closing(&self) -> bool {
        self.read();
        false
    }
    fn account_count(&self) -> usize {
        self.read();
        2
    }
    fn grant_count(&self) -> usize {
        self.read();
        1
    }
    fn log_store_id(&self) -> Option<LogStoreIdView<'_>> {
        self.read();
        self.log_store.as_ref().map(|(bucket, region)| LogStoreIdView {
            bucket,
            region,
        })
    }
    fn credentials_expires_ms(&self) -> u64 {
        self.read();
        self.expires_ms
    }
    fn pending_count(&self) -> usize {
        self.read();
        self.pending
    }
}

#[test]
fn capture_reads_the_node_once_and_delegates_to_the_pure_core() {
    // Without a log store: 11 accessor reads (the two log-store reads are skipped, as in
    // the original closure), and the scoped handler emits the original's exact body.
    let node = FakeNode::local();
    let snapshot = capture_snapshot(&node);
    assert_eq!(node.reads.get(), 11, "one read per accessor, none repeated");
    assert_eq!(snapshot, HealthSnapshot {
        node: NODE.to_string(),
        release: "v0.0.0-test".to_string(),
        platform: "local".to_string(),
        custody: "operator".to_string(),
        started_ms: STARTED,
        time_ms: NOW,
        configured: true,
        closing: false,
        accounts: 2,
        grants: 1,
        log_store: None,
    });

    let node = FakeNode::local();
    let json = health_json_of(&node).unwrap();
    assert_eq!(node.reads.get(), 11);
    assert_eq!(
        json,
        concat!(
            "{\"node\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",",
            "\"release\":\"v0.0.0-test\",\"platform\":\"local\",\"custody\":\"operator\",",
            "\"started_ms\":1700000000000,\"time_ms\":1700000001000,",
            "\"configured\":true,\"closing\":false,\"accounts\":2,\"grants\":1,",
            "\"mail_providers\":[\"naver_mail\"],\"log_store\":null}"
        )
    );
}

#[test]
fn capture_pairs_the_log_store_id_with_the_expiry_read_beside_it() {
    // With a log store: the capture reads id, expiry and pending exactly once each
    // (13 reads total) and pairs them in one snapshot — the rotation race the original
    // handler's double `log_store` read allowed is structurally gone.
    let node = FakeNode {
        reads: Cell::new(0),
        log_store: Some(("log-bucket-1".to_string(), "eu-central-1".to_string())),
        expires_ms: 1_800_000_000_000,
        pending: 3,
    };
    let snapshot = capture_snapshot(&node);
    assert_eq!(node.reads.get(), 13, "id + expiry + pending, each once");
    assert_eq!(
        snapshot.log_store,
        Some(LogStoreSnapshot {
            bucket: "log-bucket-1".to_string(),
            region: "eu-central-1".to_string(),
            credentials_expires_ms: 1_800_000_000_000,
            pending: 3,
        })
    );

    let node = FakeNode {
        reads: Cell::new(0),
        log_store: Some(("log-bucket-1".to_string(), "eu-central-1".to_string())),
        expires_ms: 1_800_000_000_000,
        pending: 3,
    };
    let json = health_json_of(&node).unwrap();
    assert_eq!(node.reads.get(), 13);
    assert!(json.contains(
        "\"log_store\":{\"bucket\":\"log-bucket-1\",\"region\":\"eu-central-1\",\
         \"credentials_expires_ms\":1800000000000,\"pending\":3}"
    ), "{json}");
}

#[test]
fn negation_matrix_of_the_pure_seams() {
    // The derived readings agree with their definitions on the boundary inputs: fresh at
    // both window edges, stale one millisecond past each; valid one millisecond before
    // expiry, invalid at it.
    let snapshot = with_log_store();
    let body = build_health(&snapshot).unwrap();
    assert!(is_fresh(&body, NOW, 0));
    assert!(!is_fresh(&body, NOW + 1, 0));
    assert!(!is_fresh(&body, NOW - 1, 0));
    assert_eq!(uptime_ms(&body), NOW - STARTED);
    assert!(credentials_valid_at(&body, 1_800_000_000_000 - 1));
    assert!(!credentials_valid_at(&body, 1_800_000_000_000));

    let bare_snapshot = local_snapshot();
    let bare = build_health(&bare_snapshot).unwrap();
    assert_eq!(uptime_ms(&bare), 1_000);
    assert!(credentials_valid_at(&bare, 0));
}
