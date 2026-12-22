//! The credential enclave node program.
//!
//! ```text
//! credential-enclave --platform {nitro|local}
//! ```
//!
//! The platform is the only argument. The operator configuration arrives through
//! `POST /v1/config`. The node keeps its whole state in memory and writes nothing to disk or to
//! standard output.

#![forbid(unsafe_code)]
// Rule E5 of the egress policy: the node writes no output of its own making. The one exception
// is `diagnostic`, which takes a fixed string.
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

use std::process::ExitCode;
use std::sync::Arc;

use credential_enclave::api;
use credential_enclave::clock::{Clock, CALIBRATION_INTERVAL};
use credential_enclave::egress::Egress;
use credential_enclave::lineage::Lineage;
use credential_enclave::platform::{self, PlatformError, SharedPlatform};
use credential_enclave::providers::Definitions;
use credential_enclave::state::{Limits, Node};

/// The release tag of this build: the value of `CREDENTIAL_ENCLAVE_RELEASE` at compile time
/// (the build passes the git tag), or `dev`. It is part of the binding that the attestation
/// carries, and it is the release that the order of releases compares with (protocol.md
/// 10.3).
const RELEASE: &str = match option_env!("CREDENTIAL_ENCLAVE_RELEASE") {
    Some(tag) if !tag.is_empty() => tag,
    _ => "dev",
};

const USAGE: &str = "usage: credential-enclave --platform {nitro|local}";

/// Reads the platform name from the arguments.
fn platform_argument(mut arguments: impl Iterator<Item = String>) -> Option<String> {
    let first = arguments.next()?;
    let name = match first.strip_prefix("--platform=") {
        Some(name) => name.to_string(),
        None if first == "--platform" => arguments.next()?,
        None => return None,
    };
    if arguments.next().is_some() {
        return None;
    }
    Some(name)
}

/// Takes a new clock correction every 60 seconds. A failed read keeps the last correction.
async fn keep_calibrating(platform: SharedPlatform, clock: Arc<Clock>) {
    loop {
        tokio::time::sleep(CALIBRATION_INTERVAL).await;
        let platform = platform.clone();
        let clock = clock.clone();
        let _ = tokio::task::spawn_blocking(move || clock.calibrate(platform.as_ref())).await;
    }
}

/// Resolves when the process is asked to end. An enclave is ended by its parent, so this only
/// matters for the local platform, where the process is the first process of a container.
async fn terminated() {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut terminate), Ok(mut interrupt)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}

async fn run(platform_name: &str) -> Result<(), PlatformError> {
    let platform = platform::select(platform_name)?;
    let clock = Arc::new(Clock::start(platform.as_ref())?);
    let definitions = Definitions::embedded()
        .map_err(|_| PlatformError("the embedded provider definitions are invalid"))?;
    let egress = Egress::new(clock.clone())?;
    let node = Arc::new(Node::start(
        platform.clone(),
        clock.clone(),
        definitions,
        egress,
        RELEASE,
        Lineage::embedded(RELEASE)?,
        Limits::default(),
    )?);
    let listener = platform.listen().await?;
    tokio::spawn(keep_calibrating(platform, clock));
    tokio::select! {
        _ = api::serve(listener, api::router(node)) => {}
        _ = terminated() => {}
    }
    Ok(())
}

/// Writes a startup diagnostic to the standard error. This is the only output of the node
/// program besides its responses. The text is a fixed string of the source: a console exists
/// in a debug-mode enclave only, and no value of a call can reach it.
#[allow(clippy::print_stderr)]
fn diagnostic(text: &'static str) {
    eprintln!("credential-enclave: {text}");
}

/// Makes the process one the kernel writes no core dump of, and whose memory no other process
/// of the same user reads. A panic of the release build aborts the process, and the dump of a
/// local node would put the keys and tokens in use on the disk of its machine.
#[cfg(target_os = "linux")]
fn keep_memory_private() -> Result<(), PlatformError> {
    nix::sys::prctl::set_dumpable(false)
        .map_err(|_| PlatformError("cannot turn off the core dump of the process"))
}

#[cfg(not(target_os = "linux"))]
fn keep_memory_private() -> Result<(), PlatformError> {
    Ok(())
}

fn main() -> ExitCode {
    if let Err(PlatformError(reason)) = keep_memory_private() {
        diagnostic(reason);
        return ExitCode::FAILURE;
    }
    let Some(platform_name) = platform_argument(std::env::args().skip(1)) else {
        diagnostic(USAGE);
        return ExitCode::from(2);
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            diagnostic("cannot start the runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(&platform_name)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(PlatformError(reason)) => {
            diagnostic(reason);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod argument_tests {
    use super::platform_argument;

    fn parse(arguments: &[&str]) -> Option<String> {
        platform_argument(arguments.iter().map(|argument| argument.to_string()))
    }

    #[test]
    fn the_platform_is_the_only_argument() {
        assert_eq!(parse(&["--platform", "local"]).as_deref(), Some("local"));
        assert_eq!(parse(&["--platform=nitro"]).as_deref(), Some("nitro"));
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["--platform"]), None);
        assert_eq!(parse(&["local"]), None);
        assert_eq!(parse(&["--platform", "local", "--port", "9"]), None);
    }
}
