//! Synthetic pure-core refactor of `credential-enclave`'s `enclave/src/api/health.rs`.
//!
//! [`health`] is the separated pure core: snapshot types, the health body type and the
//! deterministic `build_health` function with its validation. [`handler`] is the thin
//! capture step the axum handler keeps. Neither module performs network or file I/O, reads
//! a clock, takes a lock, or uses `unsafe`; the crate depends only on `serde`/`serde_json`
//! (the same crates the target's `responses.rs` serializes with).
//!
//! See `result.md` at the job root for the before/after contract comparison and the
//! regression checklist.

pub mod handler;
pub mod health;
