//! R12: concurrency and audit-log integrity of the credential enclave.
//!
//! Two properties of a node are tested here:
//!
//! - the locks of a node can be taken in the orders its public operations use, from many
//!   threads at once, without a deadlock; every scenario runs under a watchdog, so a deadlock
//!   fails the test instead of hanging the run;
//! - a (node, account) credential log is append-only: its entries form a signed hash chain,
//!   and a verifier that starts at a checkpoint rejects a modified, deleted, reordered,
//!   truncated or duplicated entry.
//!
//! Every value that looks like a key, an account or an event is a synthetic fixture. No test
//! reads a real vault, a real provider or a real secret.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Barrier};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use credential_enclave::clock::Clock;
use credential_enclave::egress::Egress;
use credential_enclave::lineage::{self, Lineage};
use credential_enclave::platform;
use credential_enclave::providers::Definitions;
use credential_enclave::state::{self, Account, Limits, Node, OperatorConfig, PendingAuth};
use credential_enclave_protocol::app::{self, derive_account_keys, ChainError};
use credential_enclave_protocol::encoding::{b64u, b64u_decode, to_json, verify, Signed};
use credential_enclave_protocol::keys::NodeKeys;
use credential_enclave_protocol::log::{
    self, entry_hash, object_key, signed_head, EntryBody, Head,
};
use credential_enclave_protocol::purpose;
use credential_enclave_protocol::secret::Secret;
use serde_json::{json, Value};

/// The account of every fixture. Nothing here is a real user identifier.
const SYNTHETIC_USER: &str = "synthetic-user-001";
/// The key identifier of the synthetic account: never a real key.
const SYNTHETIC_KEY_ID: &str = "synthetic-dummy-key-001";
/// The nonce of a live head of the fixtures.
const SYNTHETIC_NONCE: &str = "synthetic-nonce-001";
/// A marker that appears in every synthetic event, so an accidental real value is visible.
const SYNTHETIC_MARKER: &str = "synthetic-dummy-fixture";
/// The release tag of the fixtures. It is not a release of the program.
const SYNTHETIC_RELEASE: &str = "v0.0.0-synthetic";
/// The first synthetic `time_ms` of a chain.
const SYNTHETIC_BASE_MS: u64 = 1_700_000_000_000;

/// The seeds of the synthetic node and account keys. They are constants of this file.
const NODE_SIGN_SEED: [u8; 32] = [0x11; 32];
const NODE_SEAL_SEED: [u8; 32] = [0x22; 32];
const ACCOUNT_SEED: [u8; 32] = [0x33; 32];
const OTHER_NODE_SIGN_SEED: [u8; 32] = [0x55; 32];

/// The time a scenario may take before the watchdog calls it a deadlock. Every scenario here
/// finishes in milliseconds; the bound only exists to turn a hang into a failure.
const WATCHDOG: Duration = Duration::from_secs(30);

fn synthetic_node_keys() -> NodeKeys {
    NodeKeys::from_random(&NODE_SIGN_SEED, &NODE_SEAL_SEED)
}

fn synthetic_log_pk() -> [u8; 32] {
    derive_account_keys(&ACCOUNT_SEED).log_pk()
}

/// A node of the synthetic fixtures: the local platform, a clock from the system time, the
/// embedded provider definitions, an egress client with the public roots and the empty
/// predecessor list of a fixture release. The node has no log store, so appends stay in the
/// account.
fn synthetic_node() -> Arc<Node> {
    let platform = platform::select("local").expect("the local platform exists");
    let clock = Arc::new(Clock::start(platform.as_ref()).expect("the clock starts"));
    let lineage = Lineage::read(
        lineage::RELEASE_KEY_PEM,
        lineage::LOG_KEY_PEM,
        b"[]",
        SYNTHETIC_RELEASE,
    )
    .expect("the fixture release has an empty predecessor list");
    Arc::new(
        Node::start(
            platform,
            clock.clone(),
            Definitions::embedded().unwrap(),
            Egress::new(clock).unwrap(),
            SYNTHETIC_RELEASE,
            lineage,
            Limits::default(),
        )
        .expect("the synthetic node starts"),
    )
}

fn synthetic_event(number: u64) -> Value {
    json!({
        "t": "synthetic_event",
        "n": number,
        "marker": SYNTHETIC_MARKER,
    })
}

fn append_synthetic(node: &Node, account: &mut Account, number: u64) -> u64 {
    node.append_entry(
        account,
        SYNTHETIC_USER,
        SYNTHETIC_KEY_ID,
        &synthetic_log_pk(),
        node.now_ms(),
        &synthetic_event(number),
    )
    .expect("the synthetic node appends an entry");
    account.head.seq
}

/// Joins every handle, and fails the test at `WATCHDOG` when a worker did not finish: a
/// deadlock in the node would leave its threads waiting, and this turns that into a failure
/// with a message that names the scenario.
fn join_all_with_watchdog(name: &str, handles: Vec<JoinHandle<()>>) {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let joined = handles
            .into_iter()
            .map(JoinHandle::join)
            .collect::<Result<Vec<_>, _>>();
        let _ = sender.send(joined);
    });
    match receiver.recv_timeout(WATCHDOG) {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => panic!("{name}: a worker panicked"),
        Err(RecvTimeoutError::Timeout) => {
            panic!("{name}: deadlock: no worker finished within {WATCHDOG:?}")
        }
        Err(RecvTimeoutError::Disconnected) => panic!("{name}: the watchdog disappeared"),
    }
}

/// Starts `count` workers that wait on one barrier, so they contend from the first operation.
fn run_workers(name: &str, workers: Vec<Box<dyn FnOnce() + Send>>) {
    let barrier = Arc::new(Barrier::new(workers.len()));
    let handles: Vec<JoinHandle<()>> = workers
        .into_iter()
        .map(|worker| {
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                worker();
            })
        })
        .collect();
    join_all_with_watchdog(name, handles);
}

/// Interleaved public operations of a node, from many threads at once: account creation,
/// account lookups, enumeration under the accounts lock, per-account appends, operator
/// configuration replacement, challenges and pending authorizations. The scenarios exercise
/// every pair of locks that the public operations take, and the watchdog fails a deadlock.
#[test]
fn interleaved_account_and_configuration_operations_do_not_deadlock() {
    let node = synthetic_node();
    let users: Vec<String> = (0..8)
        .map(|index| format!("synthetic-user-{index:03}"))
        .collect();
    // Create the accounts before the contention, so the workers meet existing entries.
    for user in &users {
        let account = node.account_or_create(user);
        let mut account = state::lock(&account);
        append_synthetic(&node, &mut account, 0);
    }

    const ITERATIONS: usize = 40;
    let mut workers: Vec<Box<dyn FnOnce() + Send>> = Vec::new();
    for user in users.clone() {
        // A writer of one account: takes the accounts lock only to find the account, then the
        // account lock.
        let writer_node = node.clone();
        let writer_user = user.clone();
        workers.push(Box::new(move || {
            for iteration in 0..ITERATIONS {
                let account = writer_node.account_or_create(&writer_user);
                let mut account = state::lock(&account);
                append_synthetic(&writer_node, &mut account, iteration as u64);
                account.status(writer_node.now_ms());
                account.has_grant(writer_node.now_ms());
            }
        }));

        // A reader of one account: account lookup and the state of the account under its lock.
        let reader_node = node.clone();
        let reader_user = user.clone();
        workers.push(Box::new(move || {
            for _ in 0..ITERATIONS {
                let Some(account) = reader_node.account(&reader_user) else {
                    continue;
                };
                let mut account = state::lock(&account);
                let _ = account.head.seq;
                let _ = account.status(reader_node.now_ms());
                let _ = account.pending_entries();
                let _ = account.is_confirmed(1);
            }
        }));
    }

    // A creator of new accounts: the accounts write lock, together with the writers above.
    let creator = node.clone();
    workers.push(Box::new(move || {
        for index in 0..ITERATIONS {
            let account = creator.account_or_create(&format!("synthetic-new-user-{index:03}"));
            let mut account = state::lock(&account);
            append_synthetic(&creator, &mut account, index as u64);
        }
    }));

    // An enumerator: the accounts read lock while it locks every account it found.
    let enumerator = node.clone();
    workers.push(Box::new(move || {
        for _ in 0..ITERATIONS {
            let accounts = enumerator.accounts_after("");
            for (_, account) in &accounts {
                let account = state::lock(account);
                let _ = account.head.seq;
            }
            let _ = enumerator.accounts_with_chain();
            let _ = enumerator.account_count();
            let _ = enumerator.pending_count();
            let _ = enumerator.grant_count();
        }
    }));

    // A configuration writer and a reader: the configuration RwLock.
    let config_writer = node.clone();
    workers.push(Box::new(move || {
        for _ in 0..ITERATIONS {
            config_writer.set_config(OperatorConfig {
                providers: HashMap::new(),
            });
        }
    }));
    let config_reader = node.clone();
    workers.push(Box::new(move || {
        for _ in 0..ITERATIONS {
            let _ = config_reader.operator_config();
            let _ = config_reader.is_configured();
        }
    }));

    // A challenge and pending-authorization worker: the challenges and pending mutexes, and
    // the serial counter.
    let one_time = node.clone();
    workers.push(Box::new(move || {
        for index in 0..ITERATIONS {
            let challenge = one_time.issue_challenge().expect("a challenge");
            let _ = one_time.take_challenge(&b64u(&challenge));
            let _ = one_time.take_challenge(&b64u(&[0u8; 16]));
            one_time.insert_pending(
                format!("synthetic-pending-{index:03}"),
                PendingAuth {
                    user_id: SYNTHETIC_USER.to_string(),
                    key_id: SYNTHETIC_KEY_ID.to_string(),
                    sign_pk: [0x44; 32],
                    provider: "synthetic-provider".to_string(),
                    code_verifier: None,
                    client_id: "synthetic-client-id".to_string(),
                    redirect_uri: "http://localhost/synthetic".to_string(),
                    state: "synthetic-state".to_string(),
                    expires_ms: one_time.now_ms() + 600_000,
                },
            );
            let _ = one_time.take_pending("synthetic-pending-000");
            let _ = one_time.take_pending(&format!("synthetic-pending-{index:03}"));
            let _ = one_time.next_serial();
        }
    }));

    run_workers("interleaved account and configuration operations", workers);
}

/// A held account lock blocks only that account: appends to another account of the same node
/// proceed, and the blocked append completes as soon as the lock is released.
#[test]
fn a_held_account_lock_blocks_only_its_own_account() {
    let node = synthetic_node();
    let held = node.account_or_create("synthetic-user-held");
    let free = node.account_or_create("synthetic-user-free");

    let (locked_sender, locked_receiver) = mpsc::channel();
    let (release_sender, release_receiver) = mpsc::channel::<()>();
    let holder = {
        let held = held.clone();
        thread::spawn(move || {
            let guard = state::lock(&held);
            locked_sender.send(()).expect("the test waits for the lock");
            release_receiver
                .recv_timeout(Duration::from_secs(10))
                .expect("the test releases the lock");
            drop(guard);
        })
    };
    locked_receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("the holder takes the account lock");

    // Another account of the same node is free while the first is held.
    let started = Instant::now();
    for number in 0..32 {
        let mut account = state::lock(&free);
        append_synthetic(&node, &mut account, number);
    }
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "operations on another account were blocked by the held lock"
    );

    // An append to the held account waits for its lock and does not finish before the release.
    let (done_sender, done_receiver) = mpsc::channel();
    let waiter = {
        let node = node.clone();
        let held = held.clone();
        thread::spawn(move || {
            let mut account = state::lock(&held);
            append_synthetic(&node, &mut account, 0);
            let _ = done_sender.send(account.head.seq);
        })
    };
    assert!(
        done_receiver
            .recv_timeout(Duration::from_millis(150))
            .is_err(),
        "an append completed while the account lock was held"
    );
    release_sender.send(()).expect("the holder is waiting");
    let sequence = done_receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("the append completes after the release");
    assert_eq!(sequence, 1);
    holder.join().expect("the holder ends");
    waiter.join().expect("the waiter ends");
}

/// A panic while an account lock is held poisons the mutex. `state::lock` recovers the guard,
/// so the account stays usable, as the release build's abort-on-panic note in `state.rs` says
/// for tests.
#[test]
fn a_poisoned_account_lock_stays_usable() {
    let node = synthetic_node();
    let account = node.account_or_create("synthetic-user-poisoned");
    let panicking = {
        let account = account.clone();
        thread::spawn(move || {
            let _guard = state::lock(&account);
            panic!("synthetic panic while the account lock is held");
        })
    };
    assert!(panicking.join().is_err(), "the holder panics");

    let mut account = state::lock(&account);
    append_synthetic(&node, &mut account, 0);
    assert_eq!(account.head.seq, 1);
}

/// Concurrent appends to one account take the account lock one at a time: every entry gets
/// the next `seq`, the chain has no fork, and the stored entries verify against the head.
#[test]
fn concurrent_appends_to_one_account_keep_a_single_chain() {
    const THREADS: usize = 8;
    const PER_THREAD: usize = 25;
    let node = synthetic_node();
    let account = node.account_or_create(SYNTHETIC_USER);

    run_workers(
        "concurrent appends to one account",
        (0..THREADS)
            .map(|thread_index| {
                let node = node.clone();
                let account = account.clone();
                Box::new(move || {
                    for iteration in 0..PER_THREAD {
                        let mut account = state::lock(&account);
                        append_synthetic(
                            &node,
                            &mut account,
                            (thread_index * PER_THREAD + iteration) as u64,
                        );
                    }
                }) as Box<dyn FnOnce() + Send>
            })
            .collect(),
    );

    let (head, entries) = {
        let account = state::lock(&account);
        assert!(account.unconfirmed.is_empty(), "the node has no log store");
        assert_eq!(account.unacked.len(), THREADS * PER_THREAD);
        (
            account.head,
            account
                .unacked
                .iter()
                .map(|entry| entry.signed.clone())
                .collect::<Vec<Signed>>(),
        )
    };
    assert_eq!(head.seq, (THREADS * PER_THREAD) as u64);
    assert_eq!(
        verify_chain_at(&node, &head, &entries, SYNTHETIC_NONCE),
        Ok(head)
    );

    // The sequence is exactly 1..=N, in order, and the times do not decrease with `seq`.
    let bodies: Vec<EntryBody> = entries
        .iter()
        .map(|entry| entry_body(&node.keys, entry))
        .collect();
    for (index, body) in bodies.iter().enumerate() {
        assert_eq!(body.seq, index as u64 + 1);
        assert_eq!(body.user_id, SYNTHETIC_USER);
        assert_eq!(body.key_id, SYNTHETIC_KEY_ID);
        assert_eq!(body.node, node.keys.node());
    }
    for pair in bodies.windows(2) {
        assert!(pair[0].time_ms <= pair[1].time_ms);
    }
}

/// Appends on different accounts of one node are independent: each chain gets exactly the
/// entries of its own workers and verifies on its own.
#[test]
fn concurrent_appends_on_distinct_accounts_keep_distinct_chains() {
    const ACCOUNTS: usize = 6;
    const PER_ACCOUNT: usize = 30;
    let node = synthetic_node();
    let accounts: Vec<(String, Arc<std::sync::Mutex<Account>>)> = (0..ACCOUNTS)
        .map(|index| {
            let user = format!("synthetic-user-account-{index:03}");
            (user.clone(), node.account_or_create(&user))
        })
        .collect();

    run_workers(
        "concurrent appends on distinct accounts",
        accounts
            .iter()
            .map(|(user, account)| {
                let node = node.clone();
                let user = user.clone();
                let account = account.clone();
                Box::new(move || {
                    let log_pk = synthetic_log_pk();
                    for number in 0..PER_ACCOUNT {
                        let mut account = state::lock(&account);
                        node.append_entry(
                            &mut account,
                            &user,
                            SYNTHETIC_KEY_ID,
                            &log_pk,
                            node.now_ms(),
                            &synthetic_event(number as u64),
                        )
                        .expect("the synthetic node appends an entry");
                    }
                }) as Box<dyn FnOnce() + Send>
            })
            .collect(),
    );

    for (user, account) in &accounts {
        let (head, entries) = {
            let account = state::lock(account);
            assert_eq!(account.head.seq, PER_ACCOUNT as u64);
            (
                account.head,
                account
                    .unacked
                    .iter()
                    .map(|entry| entry.signed.clone())
                    .collect::<Vec<Signed>>(),
            )
        };
        let signed = signed_head(
            &node.keys,
            user,
            &head,
            SYNTHETIC_NONCE,
            SYNTHETIC_BASE_MS,
            false,
        );
        assert_eq!(
            app::verify_chain(
                &node.keys.sign_public(),
                user,
                &Head::EMPTY,
                &entries,
                &signed,
                Some(SYNTHETIC_NONCE),
            ),
            Ok(head)
        );
        // An entry of one account is not an entry of another: the verifier checks `user_id`.
        assert!(entries.iter().all(|entry| {
            let body = entry_body(&node.keys, entry);
            body.user_id == *user
        }));
    }
}

/// A verifier that snapshots a chain under the account lock while another thread appends sees
/// a consistent prefix every time: its entries end at the head it was given, and the chain
/// verifies from the start.
#[test]
fn snapshots_taken_while_appending_verify() {
    const APPENDS: u64 = 80;
    let node = synthetic_node();
    let account = node.account_or_create(SYNTHETIC_USER);
    let done = Arc::new(AtomicBool::new(false));
    let final_seq = Arc::new(AtomicUsize::new(0));

    let writer = {
        let node = node.clone();
        let account = account.clone();
        let writer_done = done.clone();
        thread::spawn(move || {
            for number in 0..APPENDS {
                let mut account = state::lock(&account);
                append_synthetic(&node, &mut account, number);
                drop(account);
                thread::yield_now();
            }
            writer_done.store(true, Ordering::SeqCst);
        })
    };
    let verifier = {
        let node = node.clone();
        let account = account.clone();
        let done = done.clone();
        let final_seq = final_seq.clone();
        thread::spawn(move || {
            // `check` snapshots under the account lock and verifies the prefix it took. Every
            // snapshot is a prefix of one chain, so every one verifies against its own head.
            let check = |known: &mut u64| {
                let (head, entries) = {
                    let account = state::lock(&account);
                    (
                        account.head,
                        account
                            .unacked
                            .iter()
                            .map(|entry| entry.signed.clone())
                            .collect::<Vec<Signed>>(),
                    )
                };
                // The snapshot is a prefix of the chain: its head is the end of its entries.
                assert_eq!(head.seq, entries.len() as u64);
                assert_eq!(
                    verify_chain_at(&node, &head, &entries, SYNTHETIC_NONCE),
                    Ok(head)
                );
                assert!(head.seq >= *known, "a snapshot went behind an earlier one");
                *known = head.seq;
            };
            let mut known = 0;
            while !done.load(Ordering::SeqCst) {
                check(&mut known);
                thread::yield_now();
            }
            // The final state, after the writer stored its last entry and its flag.
            check(&mut known);
            final_seq.store(known as usize, Ordering::SeqCst);
        })
    };
    join_all_with_watchdog("snapshots while appending", vec![writer, verifier]);

    assert_eq!(final_seq.load(Ordering::SeqCst), APPENDS as usize);
    let account = state::lock(&account);
    assert_eq!(account.head.seq, APPENDS);
}

// ---------------------------------------------------------------------------------------------
// The audit log: the signed hash chain of one (node, account) chain.
// ---------------------------------------------------------------------------------------------

/// A synthetic chain and the keys that signed it.
struct SyntheticChain {
    keys: NodeKeys,
    entries: Vec<Signed>,
    head: Head,
}

/// Builds `length` entries of the fixtures, each sealed to the synthetic log key and signed by
/// the synthetic node key.
fn build_chain(length: usize) -> SyntheticChain {
    build_salted_chain(length, 0)
}

/// [`build_chain`] with a salt in the seeds and the times, so two chains of the same length
/// have no entry in common. A verifier must not take an entry of one for an entry of the
/// other.
fn build_salted_chain(length: usize, salt: u8) -> SyntheticChain {
    let keys = synthetic_node_keys();
    let log_pk = synthetic_log_pk();
    let mut head = Head::EMPTY;
    let mut entries = Vec::with_capacity(length);
    for seq in 1..=length {
        let (entry, next) = log::append(
            &keys,
            &head,
            SYNTHETIC_USER,
            SYNTHETIC_KEY_ID,
            &log_pk,
            SYNTHETIC_BASE_MS + u64::from(salt) * 1_000 + seq as u64,
            &synthetic_event(u64::from(salt) * 1_000 + seq as u64),
            &Secret::new([seq as u8 ^ salt; 32]),
        );
        entries.push(entry);
        head = next;
    }
    SyntheticChain {
        keys,
        entries,
        head,
    }
}

fn live_head(chain: &SyntheticChain) -> Signed {
    signed_head(
        &chain.keys,
        SYNTHETIC_USER,
        &chain.head,
        SYNTHETIC_NONCE,
        SYNTHETIC_BASE_MS + 10_000,
        false,
    )
}

fn entry_body(keys: &NodeKeys, entry: &Signed) -> EntryBody {
    let bytes = verify(&keys.sign_public(), purpose::LOG_ENTRY, entry)
        .expect("a synthetic entry verifies under its node key");
    serde_json::from_slice(&bytes).expect("a synthetic entry body is JSON")
}

fn resigned(keys: &NodeKeys, body: &EntryBody) -> Signed {
    keys.sign(purpose::LOG_ENTRY, &to_json(body))
}

fn with_entry(entries: &[Signed], index: usize, entry: Signed) -> Vec<Signed> {
    let mut changed = entries.to_vec();
    changed[index] = entry;
    changed
}

/// Verifies `entries` against a live head of `head`, from the start of the chain.
fn verify_chain_at(
    node: &Node,
    head: &Head,
    entries: &[Signed],
    nonce: &str,
) -> Result<Head, ChainError> {
    verify_chain_with(
        &node.keys,
        SYNTHETIC_USER,
        &Head::EMPTY,
        entries,
        &signed_head(
            &node.keys,
            SYNTHETIC_USER,
            head,
            nonce,
            SYNTHETIC_BASE_MS + 10_000,
            false,
        ),
        Some(nonce),
    )
}

fn verify_chain_with(
    keys: &NodeKeys,
    user: &str,
    checkpoint: &Head,
    entries: &[Signed],
    head: &Signed,
    nonce: Option<&str>,
) -> Result<Head, ChainError> {
    app::verify_chain(&keys.sign_public(), user, checkpoint, entries, head, nonce)
}

/// The unmodified synthetic chain verifies from the empty checkpoint, and a checkpoint taken
/// in the middle lets a verifier check only the suffix that follows it.
#[test]
fn an_untouched_chain_verifies_and_a_checkpoint_advances() {
    let chain = build_chain(5);
    let head = live_head(&chain);
    assert_eq!(
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &Head::EMPTY,
            &chain.entries,
            &head,
            Some(SYNTHETIC_NONCE),
        ),
        Ok(chain.head)
    );

    // Advance the checkpoint to entry 2, then verify only entries 3..=5 against the same head.
    let checkpoint = Head {
        seq: 2,
        hash: entry_hash(
            &verify(
                &chain.keys.sign_public(),
                purpose::LOG_ENTRY,
                &chain.entries[1],
            )
            .unwrap(),
        ),
    };
    assert_eq!(
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &checkpoint,
            &chain.entries[2..],
            &head,
            Some(SYNTHETIC_NONCE),
        ),
        Ok(chain.head)
    );
    // The same suffix without its first entry has a gap after the checkpoint: `Broken`.
    assert_eq!(
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &checkpoint,
            &chain.entries[3..],
            &head,
            Some(SYNTHETIC_NONCE),
        ),
        Err(ChainError::Broken)
    );
    // A suffix that ends before the head is incomplete.
    assert_eq!(
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &checkpoint,
            &chain.entries[2..4],
            &head,
            Some(SYNTHETIC_NONCE),
        ),
        Err(ChainError::Incomplete)
    );
}

/// Every single-entry modification is detected: a changed body, a changed ciphertext, a
/// changed `prev`, `seq`, `time_ms`, `user_id`, `node` or signature. A modification that is
/// re-signed with the node key still breaks the hash link to the next entry or the head.
#[test]
fn every_single_entry_modification_is_detected() {
    let chain = build_chain(5);
    let head = live_head(&chain);
    let verify_variant = |entries: &[Signed]| {
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &Head::EMPTY,
            entries,
            &head,
            Some(SYNTHETIC_NONCE),
        )
    };
    assert_eq!(verify_variant(&chain.entries), Ok(chain.head));

    for index in 0..chain.entries.len() {
        let body = entry_body(&chain.keys, &chain.entries[index]);

        // A modified body byte and a modified signature byte, without a new signature.
        let mut body_bytes = b64u_decode(&chain.entries[index].body).unwrap();
        let middle = body_bytes.len() / 2;
        body_bytes[middle] ^= 0x01;
        let mut tampered = chain.entries.clone();
        tampered[index].body = b64u(&body_bytes);
        assert_eq!(verify_variant(&tampered), Err(ChainError::Broken));

        let mut signature_bytes = b64u_decode(&chain.entries[index].sig).unwrap();
        signature_bytes[0] ^= 0x01;
        let mut tampered = chain.entries.clone();
        tampered[index].sig = b64u(&signature_bytes);
        assert_eq!(verify_variant(&tampered), Err(ChainError::Broken));

        // A modified field that is re-signed with the node key: the entry hash changes, so
        // the next entry's `prev` or the head no longer matches.
        let mut changed = body.clone();
        changed.ct = b64u(&[0x7f; 48]);
        assert_eq!(
            verify_variant(&with_entry(
                &chain.entries,
                index,
                resigned(&chain.keys, &changed)
            )),
            Err(ChainError::Broken),
            "re-signed ct at {index}"
        );

        let mut changed = body.clone();
        changed.time_ms += 1;
        assert_eq!(
            verify_variant(&with_entry(
                &chain.entries,
                index,
                resigned(&chain.keys, &changed)
            )),
            Err(ChainError::Broken),
            "re-signed time at {index}"
        );

        let mut changed = body.clone();
        changed.prev = b64u(&[0xaa; 32]);
        assert_eq!(
            verify_variant(&with_entry(
                &chain.entries,
                index,
                resigned(&chain.keys, &changed)
            )),
            Err(ChainError::Broken),
            "re-signed prev at {index}"
        );

        let mut changed = body.clone();
        changed.seq += 10;
        assert_eq!(
            verify_variant(&with_entry(
                &chain.entries,
                index,
                resigned(&chain.keys, &changed)
            )),
            Err(ChainError::Broken),
            "re-signed seq at {index}"
        );

        let mut changed = body.clone();
        changed.user_id = "synthetic-user-002".to_string();
        assert_eq!(
            verify_variant(&with_entry(
                &chain.entries,
                index,
                resigned(&chain.keys, &changed)
            )),
            Err(ChainError::Broken),
            "re-signed user at {index}"
        );

        let mut changed = body.clone();
        changed.node = "synthetic-node-002".to_string();
        assert_eq!(
            verify_variant(&with_entry(
                &chain.entries,
                index,
                resigned(&chain.keys, &changed)
            )),
            Err(ChainError::Broken),
            "re-signed node at {index}"
        );

        let mut changed = body;
        changed.v = 2;
        assert_eq!(
            verify_variant(&with_entry(
                &chain.entries,
                index,
                resigned(&chain.keys, &changed)
            )),
            Err(ChainError::Broken),
            "re-signed version at {index}"
        );
    }
}

/// Deletion, truncation, reordering and duplication of entries are detected: a gap is
/// `Broken`, a missing tail is `Incomplete`, and a repeated or out-of-order `seq` is `Broken`.
#[test]
fn deletion_truncation_reordering_and_duplication_are_detected() {
    let chain = build_chain(6);
    let head = live_head(&chain);
    let verify_variant = |entries: &[Signed]| {
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &Head::EMPTY,
            entries,
            &head,
            Some(SYNTHETIC_NONCE),
        )
    };

    for index in 0..chain.entries.len() {
        // Delete one entry. A missing middle entry breaks the sequence; a missing last entry
        // leaves the chain short of the head.
        let mut deleted = chain.entries.clone();
        deleted.remove(index);
        let expected = if index + 1 == chain.entries.len() {
            ChainError::Incomplete
        } else {
            ChainError::Broken
        };
        assert_eq!(verify_variant(&deleted), Err(expected), "delete {index}");

        // Duplicate one entry inside the chain: its `seq` no longer follows its predecessor.
        // A copy placed after the last entry is outside the signed head and is not part of
        // the chain the head names; that case is checked after this loop.
        if index + 1 < chain.entries.len() {
            let mut duplicated = chain.entries.clone();
            duplicated.insert(index + 1, chain.entries[index].clone());
            assert_eq!(
                verify_variant(&duplicated),
                Err(ChainError::Broken),
                "duplicate {index}"
            );
        }
    }

    // The signed head bounds the chain: bytes stored after its entry are not verified.
    let mut trailing_duplicate = chain.entries.clone();
    trailing_duplicate.push(chain.entries[chain.entries.len() - 1].clone());
    assert_eq!(verify_variant(&trailing_duplicate), Ok(chain.head));

    // Every proper prefix is incomplete against the head of the full chain.
    for length in 0..chain.entries.len() {
        assert_eq!(
            verify_variant(&chain.entries[..length]),
            Err(ChainError::Incomplete),
            "truncate to {length}"
        );
    }

    // Every adjacent swap puts an entry out of sequence.
    for index in 0..chain.entries.len() - 1 {
        let mut swapped = chain.entries.clone();
        swapped.swap(index, index + 1);
        assert_eq!(
            verify_variant(&swapped),
            Err(ChainError::Broken),
            "swap {index}"
        );
    }

    // An entry of another chain, put in place of one here, does not link.
    let other = build_salted_chain(6, 0x5a);
    for index in 0..chain.entries.len() {
        let foreign = with_entry(&chain.entries, index, other.entries[index].clone());
        assert_eq!(
            verify_variant(&foreign),
            Err(ChainError::Broken),
            "foreign {index}"
        );
    }
}

/// A head is the signed end of a chain: its nonce, `final` flag, node, user, `seq` and hash are
/// all checked. A head that names another node, user or length is rejected, and a changed hash
/// breaks the link to the last entry.
#[test]
fn a_tampered_head_is_rejected() {
    let chain = build_chain(4);
    let live = live_head(&chain);
    let check_head = |head: &Signed| {
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &Head::EMPTY,
            &chain.entries,
            head,
            Some(SYNTHETIC_NONCE),
        )
    };
    assert_eq!(check_head(&live), Ok(chain.head));

    // The live head with the wrong expectation: a final head, or a nonce that is not the one
    // the verifier sent.
    let final_head = signed_head(
        &chain.keys,
        SYNTHETIC_USER,
        &chain.head,
        "",
        SYNTHETIC_BASE_MS + 10_001,
        true,
    );
    assert_eq!(check_head(&final_head), Err(ChainError::Head));
    assert_eq!(
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &Head::EMPTY,
            &chain.entries,
            &final_head,
            None,
        ),
        Ok(chain.head)
    );

    // The same chain with a head signed by another node.
    let other_keys = NodeKeys::from_random(&OTHER_NODE_SIGN_SEED, &NODE_SEAL_SEED);
    let other_head = signed_head(
        &other_keys,
        SYNTHETIC_USER,
        &chain.head,
        SYNTHETIC_NONCE,
        SYNTHETIC_BASE_MS + 10_000,
        false,
    );
    assert_eq!(check_head(&other_head), Err(ChainError::Head));

    // A head for another user, signed with this node key.
    let other_user = signed_head(
        &chain.keys,
        "synthetic-user-002",
        &chain.head,
        SYNTHETIC_NONCE,
        SYNTHETIC_BASE_MS + 10_000,
        false,
    );
    assert_eq!(check_head(&other_user), Err(ChainError::Head));

    // A head whose `seq` is one beyond the entries: the store is missing an entry.
    let beyond = signed_head(
        &chain.keys,
        SYNTHETIC_USER,
        &Head {
            seq: chain.head.seq + 1,
            hash: chain.head.hash,
        },
        SYNTHETIC_NONCE,
        SYNTHETIC_BASE_MS + 10_000,
        false,
    );
    assert_eq!(check_head(&beyond), Err(ChainError::Incomplete));

    // A head whose `seq` is one before the last entry: the hash is not the hash of that entry.
    let before = signed_head(
        &chain.keys,
        SYNTHETIC_USER,
        &Head {
            seq: chain.head.seq - 1,
            hash: chain.head.hash,
        },
        SYNTHETIC_NONCE,
        SYNTHETIC_BASE_MS + 10_000,
        false,
    );
    assert_eq!(check_head(&before), Err(ChainError::Broken));

    // A head whose hash is another one: the last entry does not hash to it.
    let mut changed_hash = chain.head.hash;
    changed_hash[0] ^= 0x01;
    let changed = signed_head(
        &chain.keys,
        SYNTHETIC_USER,
        &Head {
            seq: chain.head.seq,
            hash: changed_hash,
        },
        SYNTHETIC_NONCE,
        SYNTHETIC_BASE_MS + 10_000,
        false,
    );
    assert_eq!(check_head(&changed), Err(ChainError::Broken));

    // A head whose hash does not decode to 32 bytes.
    let short = signed_head(
        &chain.keys,
        SYNTHETIC_USER,
        &Head {
            seq: chain.head.seq,
            hash: [0u8; 32],
        },
        SYNTHETIC_NONCE,
        SYNTHETIC_BASE_MS + 10_000,
        false,
    );
    let mut body: Value =
        serde_json::from_slice(&verify(&chain.keys.sign_public(), purpose::HEAD, &short).unwrap())
            .unwrap();
    body["hash"] = json!(b64u(&[0x01; 31]));
    let short_hash = chain.keys.sign(purpose::HEAD, &to_json(&body));
    assert_eq!(check_head(&short_hash), Err(ChainError::Broken));

    // A checkpoint beyond the head: the head is behind the point the verifier trusts.
    assert_eq!(
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &Head {
                seq: chain.head.seq + 1,
                hash: chain.head.hash,
            },
            &chain.entries,
            &live,
            Some(SYNTHETIC_NONCE),
        ),
        Err(ChainError::Head)
    );
}

/// The chain hash and the object key bind the bytes of an entry: one changed bit of a body
/// changes the hash, and an entry stored under the key of another hash is not that entry.
#[test]
fn the_chain_hash_and_object_key_bind_the_entry_bytes() {
    let chain = build_chain(3);
    for (index, entry) in chain.entries.iter().enumerate() {
        let body = verify(&chain.keys.sign_public(), purpose::LOG_ENTRY, entry).unwrap();
        let hash = entry_hash(&body);
        for bit in [0usize, 1, 7, 63, body.len() * 8 - 1] {
            let mut changed = body.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(
                entry_hash(&changed),
                hash,
                "a changed bit of entry {index} did not change the chain hash"
            );
            assert_ne!(
                object_key(
                    SYNTHETIC_USER,
                    &chain.keys.node(),
                    index as u64 + 1,
                    &entry_hash(&changed)
                ),
                object_key(SYNTHETIC_USER, &chain.keys.node(), index as u64 + 1, &hash),
                "the object key did not bind the changed hash"
            );
        }
        // The head of the prefix is the hash of its last entry.
        let prefix_head = Head {
            seq: index as u64 + 1,
            hash,
        };
        assert_eq!(
            verify_chain_with(
                &chain.keys,
                SYNTHETIC_USER,
                &Head::EMPTY,
                &chain.entries[..=index],
                &signed_head(
                    &chain.keys,
                    SYNTHETIC_USER,
                    &prefix_head,
                    SYNTHETIC_NONCE,
                    SYNTHETIC_BASE_MS,
                    false,
                ),
                Some(SYNTHETIC_NONCE),
            ),
            Ok(prefix_head)
        );
    }
}

/// A deterministic property test over chain edits: every edit produced by the generator is a
/// modification, deletion, reordering, truncation or duplication of a stored entry, and every
/// one of them is rejected by the verifier. The seed is fixed, so a failure reproduces.
#[test]
fn every_generated_chain_edit_is_rejected() {
    let chain = build_chain(6);
    let head = live_head(&chain);
    let verify_variant = |entries: &[Signed]| {
        verify_chain_with(
            &chain.keys,
            SYNTHETIC_USER,
            &Head::EMPTY,
            entries,
            &head,
            Some(SYNTHETIC_NONCE),
        )
    };

    let mut random = XorShift::new(0x5eed_1234_9abc_def0);
    let mut rejected = 0usize;
    const ROUNDS: usize = 128;
    for round in 0..ROUNDS {
        let length = chain.entries.len();
        let index = (random.next() as usize) % length;
        let mut variant = chain.entries.clone();
        let edit = random.next() % 8;
        match edit {
            // A changed body byte, without a new signature.
            0 => {
                let mut body = b64u_decode(&variant[index].body).unwrap();
                let at = random.next() as usize % body.len();
                body[at] ^= 0x01;
                variant[index].body = b64u(&body);
            }
            // A changed signature.
            1 => {
                let mut signature = b64u_decode(&variant[index].sig).unwrap();
                let at = random.next() as usize % signature.len();
                signature[at] ^= 0x01;
                variant[index].sig = b64u(&signature);
            }
            // A deleted entry.
            2 => {
                variant.remove(index);
            }
            // A truncated chain: every proper prefix is short of the head.
            3 => {
                variant.truncate((random.next() as usize) % length);
            }
            // A duplicated entry, placed inside the chain the head names.
            4 => {
                let at = index.min(length - 2);
                variant.insert(at + 1, chain.entries[at].clone());
            }
            // A reordering of two distinct entries.
            5 => {
                let other = (random.next() as usize) % (length - 1);
                let other = if other >= index { other + 1 } else { other };
                variant.swap(index, other);
            }
            // A re-signed entry with another time.
            6 => {
                let mut body = entry_body(&chain.keys, &chain.entries[index]);
                body.time_ms += (random.next() % 1_000) + 1;
                variant[index] = resigned(&chain.keys, &body);
            }
            // A re-signed entry with another `prev`.
            _ => {
                let mut body = entry_body(&chain.keys, &chain.entries[index]);
                body.prev = b64u(&[random.next() as u8; 32]);
                variant[index] = resigned(&chain.keys, &body);
            }
        }
        assert!(
            verify_variant(&variant).is_err(),
            "round {round}: an edit (kind {edit}) was accepted"
        );
        rejected += 1;
    }
    assert_eq!(rejected, ROUNDS);
}

/// A small deterministic generator for the property test. It is not a cryptographic source and
/// creates nothing but indices of the fixture chain.
struct XorShift(u64);

impl XorShift {
    fn new(seed: u64) -> XorShift {
        XorShift(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }
}

/// The entries of the fixtures name the synthetic account and no other, and their sealed
/// events decrypt to the synthetic event: no real identifier or secret is behind them.
#[test]
fn the_fixtures_are_synthetic() {
    let chain = build_chain(1);
    let body = entry_body(&chain.keys, &chain.entries[0]);
    assert_eq!(body.user_id, SYNTHETIC_USER);
    assert_eq!(body.key_id, SYNTHETIC_KEY_ID);
    let account = derive_account_keys(&ACCOUNT_SEED);
    let bytes = verify(
        &chain.keys.sign_public(),
        purpose::LOG_ENTRY,
        &chain.entries[0],
    )
    .unwrap();
    let event: Value = serde_json::from_slice(&app::open_entry(&account.log, &bytes).unwrap())
        .expect("the synthetic event is JSON");
    assert_eq!(event["marker"], SYNTHETIC_MARKER);
    assert_eq!(event["t"], "synthetic_event");
}
