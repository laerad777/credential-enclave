//! The credential enclave node: the library behind the `credential-enclave` program.
//!
//! The program itself is `src/main.rs`. The modules here are the parts of a node: its state,
//! its API, its providers, its log store and the platform layer. The integration tests of
//! `tests/` drive these parts as the program does.
//!
//! The node keeps its whole state in memory and writes nothing to disk or to standard output.

#![forbid(unsafe_code)]
// Rule E5 of the egress policy: the node writes no output of its own making. The one exception
// is `diagnostic` in `main.rs`, which takes a fixed string.
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

use std::alloc::System;

use zeroizing_alloc::ZeroAlloc;

/// The allocator of the program: it overwrites a block with zeros before it frees it.
///
/// The secret types of the protocol crate overwrite the one value they own. The copies that are
/// not theirs end here: the buffers of the HTTP, TLS, JSON and IMAP libraries, a buffer that
/// was left behind when it grew, a map value that was replaced, and the state of a call, from
/// which a key was moved on.
#[global_allocator]
static ALLOCATOR: ZeroAlloc<System> = ZeroAlloc(System);

pub mod api;
pub mod attest;
pub mod clock;
pub mod egress;
pub mod frame;
pub mod lineage;
pub mod log_store;
pub mod mail;
pub mod oauth;
pub mod platform;
pub mod provider_response;
pub mod providers;
pub mod state;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
pub mod vault;
