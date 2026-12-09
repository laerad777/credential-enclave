//! The handler's remaining job: capture one snapshot from the live node, then delegate.
//!
//! In the target repository this is the whole of `enclave/src/api/health.rs` after the
//! refactor. The capture reads each `Node` accessor exactly once — the original read
//! `node.log_store` twice (for `id()` and again for `credentials_expires_ms()` inside the
//! `map` closure) — and pairs the log store id with the expiry read next to it in one
//! [`LogStoreSnapshot`]. Everything the capture cannot decide (validation, field assembly,
//! the `log_store` null rule) is [`crate::health::build_health`]'s.
//!
//! The `NodeLike` trait below is the synthetic stand-in for the parts of `crate::state::Node`,
//! `crate::platform::Platform` and `crate::log_store::LogStore` the original handler reads.
//! It exists so the capture step is exercisable in this offline crate; in the target repo
//! the same code calls the real accessors directly. Mapping to the real accessors:
//!
//! | capture field | original read |
//! | --- | --- |
//! | `node` | `node.node` |
//! | `release` | `node.release` |
//! | `platform` | `node.platform.name()` |
//! | `custody` | `node.custody.as_str()` |
//! | `started_ms` | `node.started_ms` |
//! | `time_ms` | `node.now_ms()` |
//! | `configured` | `node.is_configured()` |
//! | `closing` | `node.closing.load(Ordering::SeqCst)` |
//! | `accounts` | `node.account_count()` |
//! | `grants` | `node.grant_count()` |
//! | `log_store` | `node.log_store.id()` plus `credentials_expires_ms()` and `node.pending_count()` |
//!
//! Failure handling: capture itself cannot fail (every read is infallible in the original),
//! so the only error reaching the response is a rejected snapshot from the pure core —
//! unreachable for a well-formed `Node`, and mapped to the node's internal-failure body by
//! the caller. The original handler had no error path; none is added to the wire contract.

use crate::health::{HealthSnapshot, LogStoreSnapshot};

/// The node-id half of a log store as the handler reads it: the bucket and region of the
/// id the node holds. Stand-in for `&LogStoreId` (`protocol/src/keys.rs`); the real type
/// carries the same two strings behind `bucket()`/`region()` accessors.
pub struct LogStoreIdView<'a> {
    /// `LogStoreId::bucket`.
    pub bucket: &'a str,
    /// `LogStoreId::region`.
    pub region: &'a str,
}

/// The reads `GET /v1/health` makes of a node, one method per original accessor. The
/// capture calls each at most once per request. (`grant_count()` in the original re-read
/// the clock internally to expire grants; the snapshot's `time_ms` is the single capture
/// instant, and the original body is unaffected because `grants` is a count, not a
/// timestamp.)
pub trait NodeLike {
    /// `Node::node`.
    fn node_id(&self) -> &str;
    /// `Node::release`.
    fn release(&self) -> &str;
    /// `Platform::name` through `Node::platform`.
    fn platform_name(&self) -> &'static str;
    /// `Custody::as_str`.
    fn custody_name(&self) -> &'static str;
    /// `Node::started_ms`.
    fn started_ms(&self) -> u64;
    /// `Node::now_ms`.
    fn now_ms(&self) -> u64;
    /// `Node::is_configured`.
    fn is_configured(&self) -> bool;
    /// `Node::closing` load.
    fn closing(&self) -> bool;
    /// `Node::account_count`.
    fn account_count(&self) -> usize;
    /// `Node::grant_count`.
    fn grant_count(&self) -> usize;
    /// `LogStore::id`: the log store identity, or `None` when the node has none.
    fn log_store_id(&self) -> Option<LogStoreIdView<'_>>;
    /// `LogStore::credentials_expires_ms`: 0 when the node holds no credentials. Only
    /// meaningful with `log_store_id`; the capture reads it only in that case, mirroring
    /// the original closure.
    fn credentials_expires_ms(&self) -> u64;
    /// `Node::pending_count`. Only meaningful with `log_store_id`.
    fn pending_count(&self) -> usize;
}

/// Captures one [`HealthSnapshot`] from `node`, reading each accessor exactly once.
/// This is the only function in the crate that touches the node; it decides nothing about
/// the body.
pub fn capture_snapshot(node: &dyn NodeLike) -> HealthSnapshot {
    let log_store = node.log_store_id().map(|id| LogStoreSnapshot {
        bucket: id.bucket.to_string(),
        region: id.region.to_string(),
        credentials_expires_ms: node.credentials_expires_ms(),
        pending: node.pending_count(),
    });
    HealthSnapshot {
        node: node.node_id().to_string(),
        release: node.release().to_string(),
        platform: node.platform_name().to_string(),
        custody: node.custody_name().to_string(),
        started_ms: node.started_ms(),
        time_ms: node.now_ms(),
        configured: node.is_configured(),
        closing: node.closing(),
        accounts: node.account_count(),
        grants: node.grant_count(),
        log_store,
    }
}

/// The scoped shape the target handler takes: capture, build and serialize in one function
/// so the borrowed body never outlives the snapshot. The target-repo handler is
/// `let snapshot = capture_snapshot(&*node); json_ok(&build_health(&snapshot)?)`.
pub fn health_json_of(node: &dyn NodeLike) -> Result<String, crate::health::HealthError> {
    let snapshot = capture_snapshot(node);
    crate::health::health_json(&snapshot)
}
