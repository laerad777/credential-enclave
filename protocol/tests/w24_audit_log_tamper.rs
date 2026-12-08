//! W24-H11: offline synthetic tests of the credential (audit) log.
//!
//! The suite covers three invariants of `protocol.md` section 7 without a node, a network or a
//! real secret:
//!
//! 1. A chain is a hash chain: the verification detects a removed, replaced, reordered or
//!    re-signed middle entry, a truncated tail, and a forged head.
//! 2. A rotation boundary is a checkpoint: every split of one chain into stored segments
//!    verifies from the head of the segment in front of it without losing or repeating an
//!    entry.
//! 3. A serialized entry, a `Debug` rendering and an error carry none of the plaintext of a
//!    synthetic secret. Only the log key opens the event.
//!
//! Everything here is synthetic: fixed seeds, fixed dummy strings and the reserved
//! `synthetic.example` host. No value is read from the environment, a file or a service.

use credential_enclave_protocol::app::{self, ChainError};
use credential_enclave_protocol::encoding::{b64u, b64u_decode, verify, Signed};
use credential_enclave_protocol::envelope::{Grant, TransferGrant};
use credential_enclave_protocol::keys::{Custody, NodeKeys};
use credential_enclave_protocol::log::{self, EntryBody, Head};
use credential_enclave_protocol::purpose;
use credential_enclave_protocol::secret::Secret;
use serde_json::{json, Value};

/// The account every chain in this file belongs to.
const USER: &str = "w24-synthetic-user";

/// A marker that must never appear in output. It is a dummy, not a credential.
const MARKER: &str = "W24_SYNTHETIC_PLAINTEXT_9f3c2a7d";

/// A second marker, as raw bytes: the shape of a derived key.
const MARKER_BYTES: [u8; 32] = [0xa7; 32];

/// A nonce for a live head. `verify_chain` compares it as an opaque string.
const NONCE: &str = "dzI0LXN5bnRoZXRpYy1ub25jZQ";

struct Fixture {
    keys: NodeKeys,
    account: app::AccountKeys,
    entries: Vec<Signed>,
    /// `heads[i]` is the end of the chain after `entries[i]`.
    heads: Vec<Head>,
}

impl Fixture {
    fn new(count: u64) -> Fixture {
        let keys = NodeKeys::from_random(&[0x11; 32], &[0x22; 32]);
        let account = app::derive_account_keys(&[0x33; 32]);
        let mut head = Head::EMPTY;
        let mut entries = Vec::new();
        let mut heads = Vec::new();
        for seq in 1..=count {
            let event = json!({
                "t": "secret_released",
                "record_id": format!("synthetic-record-{seq}"),
                "kind": "vault_password",
                "field": "value",
                "origin": "https://synthetic.example",
                "context": "browser:fill",
            });
            let (entry, next) = log::append(
                &keys,
                &head,
                USER,
                &account.key_id(),
                &account.log_pk(),
                1_000 + seq,
                &event,
                &Secret::new([0x5a; 32]),
            );
            entries.push(entry);
            head = next;
            heads.push(head);
        }
        Fixture {
            keys,
            account,
            entries,
            heads,
        }
    }

    fn live_head(&self, seq: usize, nonce: &str) -> Signed {
        log::signed_head(&self.keys, USER, &self.heads[seq - 1], nonce, 2_000, false)
    }

    fn final_head(&self) -> Signed {
        log::signed_head(
            &self.keys,
            USER,
            &self.heads[self.heads.len() - 1],
            "",
            3_000,
            true,
        )
    }

    fn check(
        &self,
        checkpoint: &Head,
        entries: &[Signed],
        head: &Signed,
        nonce: Option<&str>,
    ) -> Result<Head, ChainError> {
        app::verify_chain(
            &self.keys.sign_public(),
            USER,
            checkpoint,
            entries,
            head,
            nonce,
        )
    }

    /// The verified body of an entry this fixture's node signed.
    fn body(&self, entry: &Signed) -> EntryBody {
        let bytes = verify(&self.keys.sign_public(), purpose::LOG_ENTRY, entry).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
}

#[test]
fn a_chain_links_every_entry_to_the_hash_before_it_and_to_its_head() {
    let fixture = Fixture::new(5);
    let head = fixture.live_head(5, NONCE);
    let end = fixture
        .check(&Head::EMPTY, &fixture.entries, &head, Some(NONCE))
        .unwrap();
    assert_eq!(end, fixture.heads[4]);

    let mut previous = Head::EMPTY;
    for (index, entry) in fixture.entries.iter().enumerate() {
        let signed = fixture.body(entry);
        assert_eq!(signed.seq, index as u64 + 1, "entry {index}");
        assert_eq!(signed.prev, b64u(&previous.hash), "entry {index}");
        assert_eq!(
            log::entry_hash(
                &verify(&fixture.keys.sign_public(), purpose::LOG_ENTRY, entry).unwrap()
            ),
            fixture.heads[index].hash,
            "entry {index}"
        );
        previous = fixture.heads[index];
    }

    // A checkpoint in the middle is a starting point, not a new chain: the rest continues from
    // the same hash.
    assert_eq!(
        fixture
            .check(
                &fixture.heads[2],
                &fixture.entries[3..],
                &fixture.live_head(5, NONCE),
                Some(NONCE),
            )
            .unwrap(),
        fixture.heads[4]
    );
}

#[test]
fn a_removed_replaced_reordered_or_truncated_middle_entry_is_detected() {
    let fixture = Fixture::new(5);
    let head = fixture.live_head(5, NONCE);

    // The middle entry is gone. The gap shows in `seq`.
    let mut removed = fixture.entries.clone();
    removed.remove(2);
    assert_eq!(
        fixture.check(&Head::EMPTY, &removed, &head, Some(NONCE)),
        Err(ChainError::Broken)
    );

    // The same entry appears twice: the second copy is out of sequence.
    let mut duplicated = fixture.entries.clone();
    duplicated.insert(3, fixture.entries[2].clone());
    assert_eq!(
        fixture.check(&Head::EMPTY, &duplicated, &head, Some(NONCE)),
        Err(ChainError::Broken)
    );

    // Two adjacent entries are in the other order.
    let mut reordered = fixture.entries.clone();
    reordered.swap(1, 2);
    assert_eq!(
        fixture.check(&Head::EMPTY, &reordered, &head, Some(NONCE)),
        Err(ChainError::Broken)
    );

    // A replacement signed by the same node, for the same account, with the same `prev`, but a
    // different event. It links to entry 2; entry 4 no longer links to it.
    let (replacement, _) = log::append(
        &fixture.keys,
        &fixture.heads[1],
        USER,
        &fixture.account.key_id(),
        &fixture.account.log_pk(),
        9_000,
        &json!({"t": "grant_revoked"}),
        &Secret::new([0xe1; 32]),
    );
    let mut substituted = fixture.entries.clone();
    substituted[2] = replacement;
    assert_eq!(
        fixture.check(&Head::EMPTY, &substituted, &head, Some(NONCE)),
        Err(ChainError::Broken)
    );

    // A replacement signed by another node key at the same position fails the signature.
    let other_keys = NodeKeys::from_random(&[0x91; 32], &[0x92; 32]);
    let (forged, _) = log::append(
        &other_keys,
        &fixture.heads[1],
        USER,
        &fixture.account.key_id(),
        &fixture.account.log_pk(),
        9_001,
        &json!({"t": "grant_revoked"}),
        &Secret::new([0xe2; 32]),
    );
    let mut forged_chain = fixture.entries.clone();
    forged_chain[2] = forged;
    assert_eq!(
        fixture.check(&Head::EMPTY, &forged_chain, &head, Some(NONCE)),
        Err(ChainError::Broken)
    );

    // An entry of another account at the same position fails the account check.
    let other_account = app::derive_account_keys(&[0x44; 32]);
    let (foreign, _) = log::append(
        &fixture.keys,
        &fixture.heads[1],
        "w24-other-user",
        &other_account.key_id(),
        &other_account.log_pk(),
        9_002,
        &json!({"t": "grant_revoked"}),
        &Secret::new([0xe3; 32]),
    );
    let mut foreign_chain = fixture.entries.clone();
    foreign_chain[2] = foreign;
    assert_eq!(
        fixture.check(&Head::EMPTY, &foreign_chain, &head, Some(NONCE)),
        Err(ChainError::Broken)
    );

    // A body changed after signing: the signature no longer covers it.
    let mutated = &fixture.entries[2];
    let mut value: Value = serde_json::from_slice(&b64u_decode(&mutated.body).unwrap()).unwrap();
    value["time_ms"] = json!(4_242);
    let mut mutated_chain = fixture.entries.clone();
    mutated_chain[2].body = b64u(&serde_json::to_vec(&value).unwrap());
    assert_eq!(
        fixture.check(&Head::EMPTY, &mutated_chain, &head, Some(NONCE)),
        Err(ChainError::Broken)
    );

    // The tail is short of the head's `seq`.
    assert_eq!(
        fixture.check(&Head::EMPTY, &fixture.entries[..3], &head, Some(NONCE)),
        Err(ChainError::Incomplete)
    );
    assert_eq!(
        fixture.check(&Head::EMPTY, &[], &head, Some(NONCE)),
        Err(ChainError::Incomplete)
    );

    // A head one past the entries.
    let ahead = log::signed_head(
        &fixture.keys,
        USER,
        &Head {
            seq: 6,
            hash: fixture.heads[4].hash,
        },
        NONCE,
        9_100,
        false,
    );
    assert_eq!(
        fixture.check(&Head::EMPTY, &fixture.entries, &ahead, Some(NONCE)),
        Err(ChainError::Incomplete)
    );

    // A head whose hash is not the hash of the last entry.
    let wrong_hash = log::signed_head(
        &fixture.keys,
        USER,
        &Head {
            seq: 5,
            hash: [0x5a; 32],
        },
        NONCE,
        9_101,
        false,
    );
    assert_eq!(
        fixture.check(&Head::EMPTY, &fixture.entries, &wrong_hash, Some(NONCE)),
        Err(ChainError::Broken)
    );
}

#[test]
fn a_forged_head_and_a_wrong_nonce_are_rejected() {
    let fixture = Fixture::new(5);
    let head = fixture.live_head(5, NONCE);

    // A signature byte changed.
    let mut altered = head.clone();
    let mut signature = b64u_decode(&altered.sig).unwrap();
    signature[0] ^= 0x01;
    altered.sig = b64u(&signature);
    assert_eq!(
        fixture.check(&Head::EMPTY, &fixture.entries, &altered, Some(NONCE)),
        Err(ChainError::Head)
    );

    // The head belongs to another account.
    let other_user = log::signed_head(
        &fixture.keys,
        "w24-other-user",
        &fixture.heads[4],
        NONCE,
        4_000,
        false,
    );
    assert_eq!(
        fixture.check(&Head::EMPTY, &fixture.entries, &other_user, Some(NONCE)),
        Err(ChainError::Head)
    );

    // The nonce is not the one the verifier sent.
    let other_nonce = fixture.live_head(5, "dzI0LW90aGVyLW5vbmNl");
    assert_eq!(
        fixture.check(&Head::EMPTY, &fixture.entries, &other_nonce, Some(NONCE)),
        Err(ChainError::Head)
    );

    // A final head answers only a verifier that asked for none.
    let final_head = fixture.final_head();
    assert_eq!(
        fixture.check(&Head::EMPTY, &fixture.entries, &final_head, Some(NONCE)),
        Err(ChainError::Head)
    );
    assert_eq!(
        fixture.check(&Head::EMPTY, &fixture.entries, &head, None),
        Err(ChainError::Head)
    );

    // A head behind the checkpoint rolls the chain back.
    assert_eq!(
        fixture.check(
            &fixture.heads[3],
            &[],
            &fixture.live_head(2, NONCE),
            Some(NONCE)
        ),
        Err(ChainError::Head)
    );

    // A head whose body decodes but whose fields are not the protocol's.
    let mut not_a_head: Value = serde_json::from_slice(&b64u_decode(&head.body).unwrap()).unwrap();
    not_a_head["type"] = json!("entry");
    let body = b64u(&serde_json::to_vec(&not_a_head).unwrap());
    let body_with_old_signature = Signed {
        body,
        sig: head.sig.clone(),
    };
    assert_eq!(
        fixture.check(
            &Head::EMPTY,
            &fixture.entries,
            &body_with_old_signature,
            Some(NONCE)
        ),
        Err(ChainError::Head)
    );
}

#[test]
fn every_rotation_boundary_keeps_the_chain_continuous_and_loses_no_entry() {
    let fixture = Fixture::new(12);
    let final_head = fixture.final_head();

    // Split the chain at every possible boundary. The first segment ends with a live head,
    // the second with the final head; the checkpoint of the first is the start of the second.
    for split in 0..=fixture.entries.len() {
        let boundary = match split {
            0 => Head::EMPTY,
            _ => fixture.heads[split - 1],
        };
        let live = log::signed_head(&fixture.keys, USER, &boundary, NONCE, 5_000, false);
        let checkpoint = fixture
            .check(&Head::EMPTY, &fixture.entries[..split], &live, Some(NONCE))
            .unwrap_or_else(|error| panic!("first segment at split {split}: {error:?}"));
        assert_eq!(checkpoint, boundary, "split {split}");

        let end = fixture
            .check(&checkpoint, &fixture.entries[split..], &final_head, None)
            .unwrap_or_else(|error| panic!("second segment at split {split}: {error:?}"));
        assert_eq!(end, fixture.heads[11], "split {split}");
    }

    // The segments hold every entry exactly once and in `seq` order. The first entry of the
    // segment after a boundary links to the checkpoint the segment before it produced.
    let mut seen = Vec::new();
    for (index, entry) in fixture.entries.iter().enumerate() {
        let signed = fixture.body(entry);
        assert_eq!(signed.seq, index as u64 + 1);
        seen.push(signed.seq);
        if index > 0 {
            assert_eq!(signed.prev, b64u(&fixture.heads[index - 1].hash));
        }
    }
    assert_eq!(seen, (1..=12).collect::<Vec<u64>>());

    // An empty first segment, then the whole chain from the empty checkpoint.
    let empty_head = log::signed_head(&fixture.keys, USER, &Head::EMPTY, NONCE, 5_100, false);
    assert_eq!(
        fixture
            .check(&Head::EMPTY, &[], &empty_head, Some(NONCE))
            .unwrap(),
        Head::EMPTY
    );
}

#[test]
fn a_missing_or_repeated_entry_at_a_rotation_boundary_is_detected() {
    let fixture = Fixture::new(12);
    let boundary = fixture.heads[3];
    let first = log::signed_head(&fixture.keys, USER, &boundary, NONCE, 6_000, false);
    let second = log::signed_head(&fixture.keys, USER, &fixture.heads[7], NONCE, 6_001, false);
    let checkpoint = fixture
        .check(&Head::EMPTY, &fixture.entries[..4], &first, Some(NONCE))
        .unwrap();
    assert_eq!(checkpoint, boundary);

    // The first entry of the second segment is missing: the segment starts at seq 6 where the
    // checkpoint expects seq 5. The gap is visible although later entries are present.
    assert_eq!(
        fixture.check(&checkpoint, &fixture.entries[5..8], &second, Some(NONCE)),
        Err(ChainError::Broken)
    );

    // The last entry of the first segment is repeated in front of the second: seq 4 where the
    // checkpoint expects seq 5.
    let mut repeated = vec![fixture.entries[3].clone()];
    repeated.extend_from_slice(&fixture.entries[4..8]);
    assert_eq!(
        fixture.check(&checkpoint, &repeated, &second, Some(NONCE)),
        Err(ChainError::Broken)
    );

    // The last entry of the first segment is missing from it: its head cannot be reached.
    assert_eq!(
        fixture.check(&Head::EMPTY, &fixture.entries[..3], &first, Some(NONCE)),
        Err(ChainError::Incomplete)
    );

    // The second segment is verified against the far head: it ends too early.
    assert_eq!(
        fixture.check(
            &checkpoint,
            &fixture.entries[4..8],
            &fixture.final_head(),
            None
        ),
        Err(ChainError::Incomplete)
    );

    // An empty segment at a checkpoint verifies that checkpoint and no further head.
    assert_eq!(
        fixture
            .check(&checkpoint, &[], &first, Some(NONCE))
            .unwrap(),
        checkpoint
    );
    assert_eq!(
        fixture.check(&checkpoint, &[], &second, Some(NONCE)),
        Err(ChainError::Incomplete)
    );
}

#[test]
fn a_serialized_entry_and_its_debug_output_hold_no_plaintext() {
    let fixture = Fixture::new(1);
    let event = json!({
        "t": "secret_released",
        "record_id": "synthetic-record-1",
        "kind": "vault_password",
        "field": "value",
        "origin": "https://synthetic.example",
        "context": MARKER,
    });
    let (entry, chain_head) = log::append(
        &fixture.keys,
        &Head::EMPTY,
        USER,
        &fixture.account.key_id(),
        &fixture.account.log_pk(),
        7_000,
        &event,
        &Secret::new([0x77; 32]),
    );

    // The carried `{body, sig}` and the signed body hold ciphertext only.
    let carried = serde_json::to_string(&entry).unwrap();
    let body_bytes = verify(&fixture.keys.sign_public(), purpose::LOG_ENTRY, &entry).unwrap();
    let body_text = String::from_utf8(body_bytes.clone()).unwrap();
    for text in [&carried, &body_text] {
        assert!(!text.contains(MARKER), "plaintext in {text}");
        assert!(!text.contains(&b64u(MARKER.as_bytes())), "base64 plaintext");
        assert!(!text.contains(&b64u(&MARKER_BYTES)), "marker bytes");
    }

    // Only the log key opens the event; the plaintext is exactly what was recorded.
    let opened = app::open_entry(&fixture.account.log, &body_bytes).unwrap();
    let opened: Value = serde_json::from_slice(&opened).unwrap();
    assert_eq!(opened, event);
    assert!(serde_json::to_string(&opened).unwrap().contains(MARKER));

    // A wrong key fails, and neither the error nor its debug form carries the plaintext.
    let wrong = app::derive_account_keys(&[0x88; 32]);
    let error = app::open_entry(&wrong.log, &body_bytes).unwrap_err();
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains(MARKER), "plaintext in {text}");
        assert!(!text.contains(&b64u(MARKER.as_bytes())), "base64 plaintext");
    }
    assert_eq!(error.code(), "open_failed");

    // The head carries the seq and the hash, never the event.
    let signed_head = log::signed_head(&fixture.keys, USER, &chain_head, NONCE, 7_100, false);
    let head_text = serde_json::to_string(&signed_head).unwrap();
    assert!(!head_text.contains(MARKER));
    assert!(!head_text.contains(&b64u(MARKER.as_bytes())));
}

#[test]
fn a_secret_and_the_structures_that_hold_one_redact_their_debug_output() {
    // The secret type itself, in every shape the node holds one.
    let rendered = [
        format!("{:?}", Secret::new(MARKER.to_string())),
        format!("{:?}", Secret::new(MARKER.as_bytes().to_vec())),
        format!("{:?}", Secret::new(MARKER_BYTES)),
        format!("{:?}", Secret::new(json!({"token": MARKER}))),
        format!("{:#?}", Secret::new(json!({"token": MARKER}))),
    ];
    for text in &rendered {
        assert_eq!(text.as_str(), "Secret(..)");
        assert!(!text.contains(MARKER));
    }

    // A key pair prints no seed.
    let keys = NodeKeys::from_random(&[0x11; 32], &[0x22; 32]);
    assert_eq!(format!("{keys:?}"), "NodeKeys(..)");
    assert_eq!(format!("{keys:#?}"), "NodeKeys(..)");
    assert!(!format!("{keys:?}").contains(&b64u(&[0x11; 32])));

    // A grant and a transferred grant print the user key as a fixed marker.
    let grant = Grant {
        user_id: USER.to_string(),
        node: keys.node(),
        challenge: "czI0LXN5bnRoZXRpYy1jaGFsbGVuZ2U".to_string(),
        sign_pk: [0x31; 32],
        log_pk: [0x32; 32],
        custody: Custody::Enclave,
        user_key: Secret::new(MARKER_BYTES),
        not_after_ms: 1_900_000_000_000,
    };
    let transfer = TransferGrant {
        user_id: USER.to_string(),
        sign_pk: [0x31; 32],
        log_pk: [0x32; 32],
        custody: Custody::Operator,
        user_key: Secret::new(MARKER_BYTES),
        not_after_ms: 1_900_000_000_000,
    };
    for text in [format!("{grant:?}"), format!("{transfer:?}")] {
        assert!(text.contains("<redacted>"), "{text}");
        assert!(!text.contains(&b64u(&MARKER_BYTES)), "{text}");
        assert!(
            !text.contains(&format!("{:02x}", MARKER_BYTES[0])),
            "{text}"
        );
    }
}
