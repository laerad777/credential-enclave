//! Offline demo of the separated pure core: prints the health body for two fixed
//! snapshots and the rejection of one torn snapshot. No input, no clock, no network —
//! the output is fully determined by the constants below.

use health_pure::health::{health_json, HealthSnapshot, LogStoreSnapshot};

const NODE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn main() {
    let plain = HealthSnapshot {
        node: NODE.to_string(),
        release: "v0.0.0-test".to_string(),
        platform: "local".to_string(),
        custody: "operator".to_string(),
        started_ms: 1_700_000_000_000,
        time_ms: 1_700_000_001_000,
        configured: false,
        closing: false,
        accounts: 0,
        grants: 0,
        log_store: None,
    };
    println!("local/no-log-store: {}", health_json(&plain).unwrap());

    let with_store = HealthSnapshot {
        configured: true,
        accounts: 2,
        grants: 1,
        log_store: Some(LogStoreSnapshot {
            bucket: "log-bucket-1".to_string(),
            region: "eu-central-1".to_string(),
            credentials_expires_ms: 1_800_000_000_000,
            pending: 3,
        }),
        ..plain.clone()
    };
    println!("local/log-store:    {}", health_json(&with_store).unwrap());

    let mut torn = plain;
    torn.time_ms = torn.started_ms - 1;
    match health_json(&torn) {
        Ok(body) => println!("torn snapshot unexpectedly accepted: {body}"),
        Err(error) => println!("torn snapshot rejected: {}", error.code()),
    }
}
