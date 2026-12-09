//! Pure core of `GET /v1/health` (`enclave.md` 5.1).
//!
//! The original handler in `enclave/src/api/health.rs` interleaved three different kinds of
//! work in one expression:
//!
//! 1. snapshot capture from a live `Node` (atomic load, lock-protected counts, the node
//!    clock) — side-effecting I/O against shared state;
//! 2. the assembly rule that decides what the body holds (the `log_store` null rule, the
//!    compiled-in `mail_providers` list, which value goes to which field);
//! 3. value validation that today is implicit in the types (`Custody`, `LogStoreId`,
//!    `Platform::name`) and is lost the moment a value arrives as a plain string.
//!
//! This module separates (2) and (3) from (1): [`build_health`] is a total, deterministic
//! function of a plain [`HealthSnapshot`] value. It performs no I/O, takes no lock, reads no
//! clock and touches no `unsafe` code. The handler keeps only the capture step (see
//! `handler.rs` in this synthetic crate): read the node once into a snapshot, then call
//! [`build_health`]. Everything after that point is a pure function of the snapshot, so the
//! snapshot is the new test seam — the same tests run against the refactored code whether
//! or not a `Node` exists.
//!
//! ## Contract preserved from the original
//!
//! | field | source in the original handler |
//! | --- | --- |
//! | `node` | `node.node` (signing public key, `b64u`, 43 chars) |
//! | `release` | `node.release` (`&'static str`, compiled in) |
//! | `platform` | `node.platform.name()` — `"nitro"` or `"local"` |
//! | `custody` | `node.custody.as_str()` — `"enclave"` or `"operator"` |
//! | `started_ms` | `node.started_ms` |
//! | `time_ms` | `node.now_ms()` |
//! | `configured` | `node.is_configured()` |
//! | `closing` | `node.closing.load(SeqCst)` |
//! | `accounts` | `node.account_count()` |
//! | `grants` | `node.grant_count()` |
//! | `mail_providers` | the constant `&["naver_mail"]` |
//! | `log_store` | `None` (JSON `null`) when `node.log_store.id()` is `None`; otherwise the id's bucket/region, `credentials_expires_ms()` (0 when no credentials are held) and `pending_count()` |
//!
//! Field order is the declaration order of the original `Health` struct in
//! `enclave/src/api/responses.rs` and is part of the contract (`enclave.md` 5.1, pinned by
//! `health_reports_the_node_in_the_key_order_of_5_1` in `enclave/src/tests/surface.rs`).
//! [`HealthBody`] declares the fields in the same order and serializes identically.
//!
//! ## What the refactor changes (and what it does not)
//!
//! * Same body, byte for byte, for every snapshot the original handler could produce.
//! * The `log_store` presence decision moves from an `Option::map` closure that re-read
//!   `node.log_store` twice (once for `id()`, once for `credentials_expires_ms()`) into
//!   snapshot capture: one read of the id and one read of the expiry, paired in a single
//!   [`LogStoreSnapshot`].
//! * Strings the original carried in validated types (`Custody`, `LogStoreId`,
//!   `Platform::name` limited to `"nitro"`/`"local"`, `node` limited to the 43-character
//!   `b64u` form) are re-checked at the pure boundary. A snapshot that cannot come from a
//!   real `Node` is rejected with a typed [`HealthError`] instead of being serialized.
//!   In production the checks are unreachable for a well-formed `Node` (the types already
//!   enforce them); they exist so this pure seam fails closed on any future capture bug
//!   instead of emitting a malformed egress body.
//! * `time_ms < started_ms` is rejected. The original could not produce it: `started_ms`
//!   is stamped from the same monotonic node clock (`state.rs:576`), and that clock never
//!   decreases (`clock.rs`). The check guards the pure function against a torn snapshot.
//!
//! ## Egress classes (unchanged)
//!
//! Every field keeps the class `docs/egress-policy.md` assigns it: `node`, `release`,
//! `platform`, `custody`, `started_ms`, `time_ms`, `configured`, `closing`, `accounts`,
//! `grants`, `mail_providers` and `pending` are P (public); `bucket`, `region` and
//! `credentials_expires_ms` are E (echo of the operator configuration). No field is added,
//! removed, renamed or reclassed.

use serde::Serialize;

/// The platform names `Platform::name` can return (`enclave/src/platform/mod.rs`):
/// `"nitro"` on the Nitro platform, `"local"` otherwise.
pub const PLATFORM_NITRO: &str = "nitro";
/// `Platform::name` on the local platform.
pub const PLATFORM_LOCAL: &str = "local";

/// The custody names `Custody::as_str` can return (`protocol/src/keys.rs`).
pub const CUSTODY_ENCLAVE: &str = "enclave";
/// `Custody::as_str` for the local platform.
pub const CUSTODY_OPERATOR: &str = "operator";

/// Mail providers compiled into the measured program. The original handler inlines
/// `&["naver_mail"]`; the pure core names it once so the value is reviewable and testable.
pub const MAIL_PROVIDERS: &[&str] = &["naver_mail"];

/// Length of a node id: `b64u` of a 32-byte signing public key is 43 characters
/// (`protocol/src/keys.rs:42`, `node_id`).
pub const NODE_ID_LEN: usize = 43;

/// Side-effect-free capture of everything `GET /v1/health` reports about the node.
///
/// The handler builds one snapshot per call, reading each `Node` accessor exactly once.
/// Snapshots are plain values: they can be constructed in tests without a node, a clock, a
/// lock or a platform, and [`build_health`] gives the same answer for the same snapshot
/// every time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthSnapshot {
    /// `Node::node`: `b64u` of the signing public key (43 characters).
    pub node: String,
    /// `Node::release`: the release tag compiled into the binary.
    pub release: String,
    /// `Node::platform.name()`: `"nitro"` or `"local"`.
    pub platform: String,
    /// `Node::custody.as_str()`: `"enclave"` or `"operator"`.
    pub custody: String,
    /// `Node::started_ms`: the node clock at start.
    pub started_ms: u64,
    /// `Node::now_ms()` at capture.
    pub time_ms: u64,
    /// `Node::is_configured()`.
    pub configured: bool,
    /// `Node::closing` load.
    pub closing: bool,
    /// `Node::account_count()`.
    pub accounts: usize,
    /// `Node::grant_count()`.
    pub grants: usize,
    /// `Node::log_store` state, or `None` when the node has no log store.
    pub log_store: Option<LogStoreSnapshot>,
}

/// The `log_store` half of a [`HealthSnapshot`]: the id the node holds plus the two values
/// read alongside it. Pairing them in one struct is the point — the original handler
/// re-entered `node.log_store` for `credentials_expires_ms()`, so a credentials rotation
/// between the two reads could pair a new expiry with the old id's bucket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogStoreSnapshot {
    /// `LogStoreId::bucket`.
    pub bucket: String,
    /// `LogStoreId::region`.
    pub region: String,
    /// `LogStore::credentials_expires_ms()`: 0 when the node holds no credentials.
    pub credentials_expires_ms: u64,
    /// `Node::pending_count()`.
    pub pending: usize,
}

/// The `GET /v1/health` body: a field-for-field, order-for-order copy of `Health` in
/// `enclave/src/api/responses.rs`. Serde serializes fields in declaration order, which is
/// the wire order `enclave.md` 5.1 pins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HealthBody<'a> {
    /// P: the signing public key of the node.
    pub node: &'a str,
    /// P: the release tag compiled into the binary.
    pub release: &'a str,
    /// P
    pub platform: &'a str,
    /// P
    pub custody: &'a str,
    /// P: node clock.
    pub started_ms: u64,
    /// P: node clock.
    pub time_ms: u64,
    /// P
    pub configured: bool,
    /// P
    pub closing: bool,
    /// P: a count.
    pub accounts: usize,
    /// P: a count.
    pub grants: usize,
    /// P: mail providers compiled into the measured program.
    pub mail_providers: &'a [&'a str],
    /// E and P: the log store of the node, null when it has none.
    pub log_store: Option<LogStoreBody<'a>>,
}

/// The `log_store` object of the health body: a copy of `LogStoreState` in
/// `enclave/src/api/responses.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LogStoreBody<'a> {
    /// E: the bucket the operator configuration named.
    pub bucket: &'a str,
    /// E: its region.
    pub region: &'a str,
    /// E: the end of the credentials the operator domain gave, 0 when the node holds none.
    pub credentials_expires_ms: u64,
    /// P: a count, the accounts that have a pending entry.
    pub pending: usize,
}

/// Why a snapshot cannot become a health body.
///
/// Each variant names the one rule that failed. The variants carry no snapshot data, so an
/// error cannot leak a field value into a log or a response. The original handler had no
/// error path — every value it serialized came from a validated type — so these errors are
/// new at the pure seam, not a change to any wire behavior. In production the handler maps
/// them to the node's internal-failure response; they are unreachable for a snapshot
/// captured from a well-formed `Node`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthError {
    /// `node` is not the 43-character unpadded base64url of a 32-byte key.
    InvalidNodeId,
    /// `release` is empty. A compiled-in release tag is never empty.
    EmptyRelease,
    /// `platform` is neither `"nitro"` nor `"local"` (`Platform::name`).
    InvalidPlatform,
    /// `custody` is neither `"enclave"` nor `"operator"` (`Custody::as_str`).
    InvalidCustody,
    /// The platform/custody pair is impossible: `nitro` nodes hold `enclave` keys and
    /// `local` nodes hold `operator` keys (`Platform::custody`, `state.rs`).
    PlatformCustodyMismatch,
    /// `time_ms < started_ms`: a torn snapshot. The node clock never decreases, so a
    /// snapshot captured through it cannot carry this; the pure function rejects it rather
    /// than serializing a body the original handler could not produce.
    TimeBeforeStart,
    /// The log store bucket is not a bucket name (`LogStoreId::parse` form).
    InvalidBucket,
    /// The log store region is not a region name (`LogStoreId::parse` form).
    InvalidRegion,
}

impl HealthError {
    /// The stable machine-readable code of the error, for logs and tests. Never carries
    /// snapshot data.
    pub const fn code(self) -> &'static str {
        match self {
            HealthError::InvalidNodeId => "invalid_node_id",
            HealthError::EmptyRelease => "empty_release",
            HealthError::InvalidPlatform => "invalid_platform",
            HealthError::InvalidCustody => "invalid_custody",
            HealthError::PlatformCustodyMismatch => "platform_custody_mismatch",
            HealthError::TimeBeforeStart => "time_before_start",
            HealthError::InvalidBucket => "invalid_bucket",
            HealthError::InvalidRegion => "invalid_region",
        }
    }
}

impl std::fmt::Display for HealthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for HealthError {}

/// Whether `text` is unpadded base64url (`A-Z`, `a-z`, `0-9`, `-`, `_`) of
/// [`NODE_ID_LEN`] characters — the form `node_id` in `protocol/src/keys.rs` produces for a
/// 32-byte signing public key. Length is measured in chars; base64url output is ASCII, so
/// any non-ASCII char fails the alphabet check anyway.
fn is_node_id(text: &str) -> bool {
    text.chars().count() == NODE_ID_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Whether `bucket` has the form `LogStoreId::parse` accepts: 3 to 63 characters of
/// lower-case letters, digits and `-`, neither starting nor ending with `-`. Mirrors
/// `protocol/src/keys.rs:110-115` so the pure seam checks the same rule the type enforces.
fn is_bucket_name(bucket: &str) -> bool {
    (3..=63).contains(&bucket.len())
        && bucket
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !bucket.starts_with('-')
        && !bucket.ends_with('-')
}

/// Whether `region` has the form `LogStoreId::parse` accepts: `-`-joined parts, at least
/// three; the first is two lower-case letters, every middle part is lower-case letters,
/// and the last is one or two digits. Mirrors `protocol/src/keys.rs:116-129`.
fn is_region_name(region: &str) -> bool {
    let parts: Vec<&str> = region.split('-').collect();
    let letters = |part: &&str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase());
    match parts.as_slice() {
        [first, between @ .., last] => {
            first.len() == 2
                && letters(first)
                && !between.is_empty()
                && between.iter().all(letters)
                && (1..=2).contains(&last.len())
                && last.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    }
}

/// Whether the platform/custody pair can come from one platform: `nitro` nodes are
/// `enclave` custody, `local` nodes are `operator` custody (`Platform::custody` in
/// `enclave/src/platform/mod.rs`). Callers check [`HealthError::InvalidPlatform`] and
/// [`HealthError::InvalidCustody`] first, so both strings are already known-valid here.
fn platform_matches_custody(platform: &str, custody: &str) -> bool {
    matches!(
        (platform, custody),
        (PLATFORM_NITRO, CUSTODY_ENCLAVE) | (PLATFORM_LOCAL, CUSTODY_OPERATOR)
    )
}

/// Builds the `GET /v1/health` body from one captured snapshot. Pure and total: no I/O, no
/// clock, no lock, no allocation beyond the returned body; the same snapshot always yields
/// the same body or the same error.
///
/// Checks run in field order, so a snapshot with several faults reports the earliest field:
/// node id, release, platform, custody, the platform/custody pairing, the time ordering,
/// then the log store names.
pub fn build_health(snapshot: &HealthSnapshot) -> Result<HealthBody<'_>, HealthError> {
    if !is_node_id(&snapshot.node) {
        return Err(HealthError::InvalidNodeId);
    }
    if snapshot.release.is_empty() {
        return Err(HealthError::EmptyRelease);
    }
    if !matches!(snapshot.platform.as_str(), PLATFORM_NITRO | PLATFORM_LOCAL) {
        return Err(HealthError::InvalidPlatform);
    }
    if !matches!(snapshot.custody.as_str(), CUSTODY_ENCLAVE | CUSTODY_OPERATOR) {
        return Err(HealthError::InvalidCustody);
    }
    if !platform_matches_custody(&snapshot.platform, &snapshot.custody) {
        return Err(HealthError::PlatformCustodyMismatch);
    }
    if snapshot.time_ms < snapshot.started_ms {
        return Err(HealthError::TimeBeforeStart);
    }
    let log_store = match &snapshot.log_store {
        None => None,
        Some(store) => {
            if !is_bucket_name(&store.bucket) {
                return Err(HealthError::InvalidBucket);
            }
            if !is_region_name(&store.region) {
                return Err(HealthError::InvalidRegion);
            }
            Some(LogStoreBody {
                bucket: &store.bucket,
                region: &store.region,
                credentials_expires_ms: store.credentials_expires_ms,
                pending: store.pending,
            })
        }
    };
    Ok(HealthBody {
        node: &snapshot.node,
        release: &snapshot.release,
        platform: &snapshot.platform,
        custody: &snapshot.custody,
        started_ms: snapshot.started_ms,
        time_ms: snapshot.time_ms,
        configured: snapshot.configured,
        closing: snapshot.closing,
        accounts: snapshot.accounts,
        grants: snapshot.grants,
        mail_providers: MAIL_PROVIDERS,
        log_store,
    })
}

/// Whether the node's time is within `window_ms` of `now_ms`, for a liveness reading of a
/// health body. Pure arithmetic on two captured instants: the caller supplies both, so the
/// check itself reads no clock.
///
/// Boundaries mirror the checks the platform/host side makes on health data: a body is
/// fresh when `time_ms` is not before `started_ms` (the node clock never decreases) and
/// not more than `window_ms` ahead of the caller's `now_ms`. A body stamped in the future
/// beyond the window is stale for this purpose, not valid.
pub fn is_fresh(body: &HealthBody<'_>, now_ms: u64, window_ms: u64) -> bool {
    body.time_ms >= body.started_ms
        && body.time_ms <= now_ms.saturating_add(window_ms)
        && now_ms.saturating_sub(body.time_ms) <= window_ms
}

/// The node's uptime at capture, `time_ms - started_ms`. Pure subtraction on the snapshot
/// pair; [`build_health`] has already rejected `time_ms < started_ms`, and this helper
/// saturates so it stays total on a hand-built body.
pub fn uptime_ms(body: &HealthBody<'_>) -> u64 {
    body.time_ms.saturating_sub(body.started_ms)
}

/// Whether the log store credentials the body reports are still in force at `now_ms`: an
/// expiry of 0 means the node holds no credentials (the `credentials_expires_ms` rule), and
/// an expiry at or before `now_ms` has passed. The writer in `log_store.rs` accepts
/// credentials only while `now_ms < expires_ms`; this is the same boundary. A body with no
/// log store has no credentials to expire.
pub fn credentials_valid_at(body: &HealthBody<'_>, now_ms: u64) -> bool {
    match &body.log_store {
        None => true,
        Some(store) => store.credentials_expires_ms > now_ms,
    }
}

/// The JSON body of `GET /v1/health` for one snapshot: [`build_health`] then serialization,
/// the pure half of the original handler's `json_ok(&Health { ... })`. Serialization of a
/// [`HealthBody`] cannot fail (plain strings, numbers, bools and one constant slice), so
/// the only error is a rejected snapshot. Field order is the declaration order above.
pub fn health_json(snapshot: &HealthSnapshot) -> Result<String, HealthError> {
    let body = build_health(snapshot)?;
    Ok(serde_json::to_string(&body).expect("health body is serializable"))
}
