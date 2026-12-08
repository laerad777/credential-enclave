//! Property tests of the serialization boundaries of the protocol and of the erasure of secret
//! bytes (W19/R20).
//!
//! Every value in this file is synthetic. The generator is a deterministic SplitMix64 so that a
//! failing round is reproducible from the seed printed in its message, and the file adds no
//! dependency: only the crates of the workspace are used.
//!
//! The properties fall in three groups:
//!
//! * the encodings of section 1 of protocol.md (`b64u`, `to_json`, `{body, sig}`) round trip
//!   every byte string and accept only canonical input;
//! * the parsers of the wire formats (`Envelope`, `TransferEnvelope`, `Record`, `Signed`) answer
//!   every JSON shape, reject the boundary shapes with the code of protocol.md 11, and survive
//!   oversized payloads, bytes outside UTF-8 and truncated frames;
//! * the secret types erase their bytes: `Wipe` clears every byte, `Secret` wipes on drop and
//!   its `Debug` output never carries the value.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use credential_enclave_protocol::encoding::{
    b64u, b64u_decode, b64u_decode_array, sign, to_json, verify, wipe_json, Signed,
};
use credential_enclave_protocol::envelope::{hpke_seal, open_command, Envelope, TransferEnvelope};
use credential_enclave_protocol::keys::{Custody, NodeKeys};
use credential_enclave_protocol::record::{open_record, seal_record, Kind, Record};
use credential_enclave_protocol::secret::{Secret, Wipe};
use credential_enclave_protocol::{is_valid_name, limits, purpose, ProtocolError};
use ed25519_dalek::SigningKey;
use serde_json::{json, Map, Value};

/// SplitMix64: 64 bits of state, no allocation, the same sequence on every platform.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `0..bound`; `bound` must be positive.
    fn below(&mut self, bound: usize) -> usize {
        assert!(bound > 0, "bound is positive");
        (self.next_u64() % bound as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    /// A byte string of a length in `0..=max`.
    fn bytes_up_to(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max + 1);
        self.bytes(len)
    }

    /// A byte string of a length in `1..=max`.
    fn bytes_nonempty(&mut self, max: usize) -> Vec<u8> {
        let len = 1 + self.below(max);
        self.bytes(len)
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        self.bytes(N).as_slice().try_into().expect("N bytes")
    }

    /// Printable ASCII without spaces, tabs or line breaks: values that `to_json` may write
    /// without quoting beyond the JSON string itself.
    fn text(&mut self, len: usize) -> String {
        const ALPHABET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/@";
        (0..len)
            .map(|_| ALPHABET[self.below(ALPHABET.len())] as char)
            .collect()
    }

    /// A text of a length in `0..=max`.
    fn text_up_to(&mut self, max: usize) -> String {
        let len = self.below(max + 1);
        self.text(len)
    }

    /// A text of a length in `1..=max`.
    fn text_nonempty(&mut self, max: usize) -> String {
        let len = 1 + self.below(max);
        self.text(len)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// The keys of the wire formats, used to build JSON shapes that are near misses.
const FIELDS: [&str; 13] = [
    "v", "node", "enc", "ct", "from", "to", "id", "user_id", "key_id", "custody", "kind",
    "provider", "nonce",
];

fn arbitrary_value(rng: &mut Rng, depth: usize) -> Value {
    let leaf = if depth >= 3 { 5 } else { 7 };
    match rng.below(leaf) {
        0 => Value::Null,
        1 => Value::Bool(rng.next_u64().is_multiple_of(2)),
        2 => json!(rng.next_u64()),
        3 => json!(rng.next_u64() as f64 / 7.0),
        4 => Value::String(rng.text_up_to(24)),
        5 => Value::Array(
            (0..rng.below(4))
                .map(|_| arbitrary_value(rng, depth + 1))
                .collect(),
        ),
        _ => {
            let mut map = Map::new();
            for _ in 0..rng.below(5) {
                map.insert(
                    rng.pick(&FIELDS).to_string(),
                    arbitrary_value(rng, depth + 1),
                );
            }
            Value::Object(map)
        }
    }
}

fn arbitrary_object(rng: &mut Rng) -> Value {
    let mut map = Map::new();
    for _ in 0..rng.below(6) {
        map.insert(rng.pick(&FIELDS).to_string(), arbitrary_value(rng, 0));
    }
    Value::Object(map)
}

#[test]
fn base64url_round_trips_byte_strings_of_every_length() {
    let mut rng = Rng::new(0x51d3_0001);
    for _ in 0..4_000 {
        let input = rng.bytes_up_to(300);
        let encoded = b64u(&input);
        assert!(!encoded.contains('='), "padding in {encoded}");
        assert!(
            encoded
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
            "foreign character in {encoded}"
        );
        assert_eq!(b64u_decode(&encoded), Ok(input));
    }
}

#[test]
fn base64url_decode_accepts_only_canonical_encodings() {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+=./";
    let mut rng = Rng::new(0x51d3_0002);
    for _ in 0..3_000 {
        let text: String = (0..rng.below(48))
            .map(|_| ALPHABET[rng.below(ALPHABET.len())] as char)
            .collect();
        match b64u_decode(&text) {
            Ok(bytes) => assert_eq!(b64u(&bytes), text, "non-canonical text accepted: {text}"),
            Err(error) => assert_eq!(error, ProtocolError::InvalidRequest, "{text}"),
        }
    }
}

#[test]
fn base64url_decode_rejects_a_foreign_character_at_every_position() {
    const FOREIGN: [char; 8] = ['+', '/', '=', ' ', '\n', '\t', '\u{e9}', '\u{fffd}'];
    let mut rng = Rng::new(0x51d3_0003);
    for _ in 0..200 {
        let encoded = b64u(&rng.bytes_up_to(48));
        for foreign in FOREIGN {
            for position in 0..=encoded.len() {
                let mut mutated = encoded.clone();
                mutated.insert(position, foreign);
                assert_eq!(
                    b64u_decode(&mutated),
                    Err(ProtocolError::InvalidRequest),
                    "position {position}, character {foreign:?}"
                );
            }
        }
    }
}

fn array_length_binding<const N: usize>(rng: &mut Rng) {
    let bytes = rng.bytes(N);
    let expected: [u8; N] = bytes.as_slice().try_into().expect("N bytes");
    assert_eq!(b64u_decode_array::<N>(&b64u(&bytes)), Ok(expected));
    if N > 0 {
        assert_eq!(
            b64u_decode_array::<N>(&b64u(&bytes[..N - 1])),
            Err(ProtocolError::InvalidRequest),
            "a shorter buffer is not an array of {N} bytes"
        );
    }
    assert_eq!(
        b64u_decode_array::<N>(&b64u(&rng.bytes(N + 1))),
        Err(ProtocolError::InvalidRequest),
        "a longer buffer is not an array of {N} bytes"
    );
}

#[test]
fn base64url_array_decode_binds_the_length() {
    let mut rng = Rng::new(0x51d3_0004);
    array_length_binding::<1>(&mut rng);
    array_length_binding::<12>(&mut rng);
    array_length_binding::<16>(&mut rng);
    for _ in 0..64 {
        array_length_binding::<32>(&mut rng);
        array_length_binding::<64>(&mut rng);
    }
    array_length_binding::<128>(&mut rng);
}

#[test]
fn json_output_is_compact_and_stable() {
    let mut rng = Rng::new(0x51d3_0005);
    for _ in 0..600 {
        let mut map = Map::new();
        for index in 0..rng.below(6) {
            map.insert(
                format!("k{index}{}", rng.text_up_to(8)),
                Value::String(rng.text_up_to(40)),
            );
        }
        let value = Value::Object(map);
        let bytes = to_json(&value);
        assert!(
            !bytes
                .iter()
                .any(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t')),
            "whitespace in {}",
            String::from_utf8_lossy(&bytes)
        );
        let parsed: Value = serde_json::from_slice(&bytes).expect("to_json writes JSON");
        assert_eq!(parsed, value);
        assert_eq!(to_json(&parsed), bytes, "serialization is stable");
    }
}

#[test]
fn the_wire_structs_write_the_fields_in_protocol_order() {
    let envelope = Envelope {
        v: 1,
        node: "n".to_string(),
        enc: "AA".to_string(),
        ct: "BB".to_string(),
    };
    assert_eq!(
        String::from_utf8(to_json(&envelope)).expect("JSON is UTF-8"),
        r#"{"v":1,"node":"n","enc":"AA","ct":"BB"}"#
    );
    let record = Record {
        v: 1,
        id: "AA".to_string(),
        user_id: "u".to_string(),
        key_id: "0123456789abcdef".to_string(),
        custody: "enclave".to_string(),
        kind: "oauth".to_string(),
        provider: "p".to_string(),
        nonce: "AA".to_string(),
        ct: "BB".to_string(),
    };
    assert_eq!(
        String::from_utf8(to_json(&record)).expect("JSON is UTF-8"),
        concat!(
            r#"{"v":1,"id":"AA","user_id":"u","key_id":"0123456789abcdef","#,
            r#""custody":"enclave","kind":"oauth","provider":"p","nonce":"AA","ct":"BB"}"#
        )
    );
}

#[test]
fn signatures_cover_exactly_the_received_bytes() {
    let mut rng = Rng::new(0x51d3_0006);
    let contexts = [
        purpose::COMMAND,
        purpose::REPLY,
        purpose::STATEMENT,
        purpose::PEER,
    ];
    for _ in 0..120 {
        let key = SigningKey::from_bytes(&rng.array::<32>());
        let public = key.verifying_key().to_bytes();
        let body = rng.bytes_up_to(257);
        let context = *rng.pick(&contexts);
        let signed = sign(&key, context, &body);
        assert_eq!(verify(&public, context, &signed), Ok(body.clone()));

        let other_context = *rng.pick(&contexts);
        if other_context != context {
            assert_eq!(
                verify(&public, other_context, &signed),
                Err(ProtocolError::BadSignature),
                "a signature does not carry over to another purpose"
            );
        }

        let mut tampered = body.clone();
        if tampered.is_empty() {
            tampered.push(0);
        } else {
            let index = rng.below(tampered.len());
            tampered[index] ^= 1 << rng.below(8);
        }
        assert_eq!(
            verify(
                &public,
                context,
                &Signed {
                    body: b64u(&tampered),
                    sig: signed.sig.clone(),
                }
            ),
            Err(ProtocolError::BadSignature),
            "a changed body does not verify"
        );

        let mut signature = b64u_decode(&signed.sig).expect("the signature is base64url");
        let index = rng.below(signature.len());
        signature[index] ^= 1 << rng.below(8);
        assert_eq!(
            verify(
                &public,
                context,
                &Signed {
                    body: signed.body.clone(),
                    sig: b64u(&signature),
                }
            ),
            Err(ProtocolError::BadSignature),
            "a changed signature does not verify"
        );

        let stranger = SigningKey::from_bytes(&rng.array::<32>());
        assert_eq!(
            verify(&stranger.verifying_key().to_bytes(), context, &signed),
            Err(ProtocolError::BadSignature),
            "another public key does not verify"
        );
    }
}

#[test]
fn truncated_signed_frames_never_verify() {
    let key = SigningKey::from_bytes(&[0x42; 32]);
    let public = key.verifying_key().to_bytes();
    let body: Vec<u8> = (0..=255u8).collect();
    let signed = sign(&key, purpose::COMMAND, &body);
    assert!(verify(&public, purpose::COMMAND, &signed).is_ok());

    for length in 0..body.len() {
        let frame = Signed {
            body: b64u(&body[..length]),
            sig: signed.sig.clone(),
        };
        assert_eq!(
            verify(&public, purpose::COMMAND, &frame),
            Err(ProtocolError::BadSignature),
            "a body of {length} bytes does not verify"
        );
    }

    for cut in 0..signed.body.len() {
        let frame = Signed {
            body: signed.body[..cut].to_string(),
            sig: signed.sig.clone(),
        };
        let outcome = verify(&public, purpose::COMMAND, &frame);
        assert!(
            matches!(
                outcome,
                Err(ProtocolError::BadSignature | ProtocolError::InvalidRequest)
            ),
            "a frame cut at {cut} of {} characters was answered with {outcome:?}",
            signed.body.len()
        );
    }

    let signature = b64u_decode(&signed.sig).expect("the signature is base64url");
    for length in 0..signature.len() {
        let frame = Signed {
            body: signed.body.clone(),
            sig: b64u(&signature[..length]),
        };
        assert_eq!(
            verify(&public, purpose::COMMAND, &frame),
            Err(ProtocolError::BadSignature),
            "a signature of {length} bytes does not verify"
        );
    }
}

#[test]
fn hpke_open_rejects_truncated_mutated_and_misdirected_frames() {
    let mut rng = Rng::new(0x51d3_0007);
    let keys = NodeKeys::from_random(&[0x33; 32], &[0x44; 32]);
    let recipient = keys.seal_public();
    let info = purpose::MESSAGE.as_bytes();
    let aad = b"synthetic-aad".as_slice();
    for _ in 0..24 {
        let plaintext = rng.bytes_up_to(200);
        let seed: [u8; 32] = rng.array();
        let (enc, ct) =
            hpke_seal(&recipient, info, aad, &plaintext, &seed).expect("the seal holds");
        let opened = keys.open(&enc, info, aad, &ct).expect("the frame opens");
        assert_eq!(opened.expose_secret().as_slice(), plaintext.as_slice());

        for cut in 0..ct.len().min(24) {
            assert_eq!(
                keys.open(&enc, info, aad, &ct[..cut]).unwrap_err(),
                ProtocolError::OpenFailed,
                "a ciphertext of {cut} bytes opens"
            );
        }

        let mut flipped = ct.clone();
        let index = rng.below(flipped.len());
        flipped[index] ^= 1 << rng.below(8);
        assert_eq!(
            keys.open(&enc, info, aad, &flipped).unwrap_err(),
            ProtocolError::OpenFailed,
            "a changed ciphertext opens"
        );

        let mut bad_enc = enc;
        let index = rng.below(bad_enc.len());
        bad_enc[index] ^= 1 << rng.below(8);
        assert_eq!(
            keys.open(&bad_enc, info, aad, &ct).unwrap_err(),
            ProtocolError::OpenFailed,
            "a changed encapsulation opens"
        );
        assert_eq!(
            keys.open(&enc[..enc.len() - 1], info, aad, &ct)
                .unwrap_err(),
            ProtocolError::OpenFailed,
            "a short encapsulation opens"
        );
        assert_eq!(
            keys.open(&enc, info, b"synthetic-aae", &ct).unwrap_err(),
            ProtocolError::OpenFailed,
            "a different aad opens"
        );
    }
}

#[test]
fn every_json_shape_is_answered_by_the_parsers() {
    let mut rng = Rng::new(0x51d3_0008);
    for _ in 0..2_000 {
        let value = match rng.below(3) {
            0 => serde_json::from_slice::<Value>(&rng.bytes_up_to(48)).unwrap_or(Value::Null),
            1 => arbitrary_value(&mut rng, 0),
            _ => arbitrary_object(&mut rng),
        };
        if let Ok(envelope) = Envelope::from_value(&value) {
            assert_eq!(envelope.v, 1);
        }
        if let Ok(envelope) = TransferEnvelope::from_value(&value) {
            assert_eq!(envelope.v, 1);
        }
        if let Ok(record) = Record::from_value(&value) {
            assert_eq!(record.v, 1);
        }
    }
}

#[test]
fn the_parsers_reject_the_boundary_shapes() {
    let envelope = json!({"v": 1, "node": "n", "enc": "AA", "ct": "BB"});
    assert_eq!(Envelope::from_value(&envelope).expect("an envelope").v, 1);
    let mut with_extra = envelope.clone();
    with_extra["extra"] = json!([1, 2, {"x": null}]);
    assert_eq!(
        Envelope::from_value(&with_extra)
            .expect("unknown keys are ignored")
            .node,
        "n"
    );

    let versions = [
        json!(0),
        json!(2),
        json!(255),
        json!("1"),
        json!(null),
        json!(true),
        json!([]),
        json!({}),
        json!(1.0),
        json!(1.5),
        json!(-1),
    ];
    for version in versions {
        let mut value = envelope.clone();
        value["v"] = version.clone();
        assert_eq!(
            Envelope::from_value(&value),
            Err(ProtocolError::UnsupportedVersion),
            "v = {version}"
        );
    }
    let mut missing_version = envelope.clone();
    missing_version
        .as_object_mut()
        .expect("an object")
        .remove("v");
    assert_eq!(
        Envelope::from_value(&missing_version),
        Err(ProtocolError::UnsupportedVersion)
    );

    for key in ["node", "enc", "ct"] {
        let mut missing = envelope.clone();
        missing.as_object_mut().expect("an object").remove(key);
        assert_eq!(
            Envelope::from_value(&missing),
            Err(ProtocolError::InvalidRequest),
            "missing {key}"
        );
        for field in [
            json!(7),
            json!(null),
            json!(true),
            json!(["AA"]),
            json!({"x": 1}),
        ] {
            let mut value = envelope.clone();
            value[key] = field.clone();
            assert_eq!(
                Envelope::from_value(&value),
                Err(ProtocolError::InvalidRequest),
                "{key} = {field}"
            );
        }
    }
    for shape in [json!("x"), json!(5), json!(null), json!([]), json!(true)] {
        assert_eq!(
            Envelope::from_value(&shape),
            Err(ProtocolError::InvalidRequest),
            "{shape}"
        );
        assert_eq!(
            TransferEnvelope::from_value(&shape),
            Err(ProtocolError::InvalidRequest),
            "{shape}"
        );
        assert_eq!(
            Record::from_value(&shape),
            Err(ProtocolError::RecordInvalid),
            "{shape}"
        );
    }

    let transfer = json!({"v": 1, "from": "a", "to": "b", "enc": "AA", "ct": "BB"});
    assert_eq!(
        TransferEnvelope::from_value(&transfer)
            .expect("a transfer envelope")
            .from,
        "a"
    );
    for key in ["from", "to", "enc", "ct"] {
        let mut missing = transfer.clone();
        missing.as_object_mut().expect("an object").remove(key);
        assert_eq!(
            TransferEnvelope::from_value(&missing),
            Err(ProtocolError::InvalidRequest),
            "missing {key}"
        );
    }

    let record = json!({
        "v": 1,
        "id": "AA",
        "user_id": "u",
        "key_id": "0123456789abcdef",
        "custody": "enclave",
        "kind": "oauth",
        "provider": "p",
        "nonce": "AA",
        "ct": "BB",
    });
    assert_eq!(Record::from_value(&record).expect("a record").v, 1);
    for key in [
        "id", "user_id", "key_id", "custody", "kind", "provider", "nonce", "ct",
    ] {
        let mut missing = record.clone();
        missing.as_object_mut().expect("an object").remove(key);
        assert_eq!(
            Record::from_value(&missing),
            Err(ProtocolError::RecordInvalid),
            "missing {key}"
        );
    }

    assert!(serde_json::from_str::<Signed>(r#"{"body":"AA","sig":"BB"}"#).is_ok());
    for text in [
        r#"{"body":"AA"}"#,
        r#"{"sig":"BB"}"#,
        r#"{"body":"AA","sig":7}"#,
        r#"{"body":7,"sig":"BB"}"#,
        r#"{"body":"AA","sig":"BB""#,
        r#"[]"#,
    ] {
        assert!(
            serde_json::from_str::<Signed>(text).is_err(),
            "a signed frame parsed from {text}"
        );
    }
}

#[test]
fn oversized_envelope_fields_fail_at_the_open_boundary() {
    let keys = NodeKeys::from_random(&[0x55; 32], &[0x66; 32]);
    let node = keys.node();
    let mut rng = Rng::new(0x51d3_0009);
    let payload = rng.bytes(1 << 20);
    let envelope = Envelope {
        v: 1,
        node: node.clone(),
        enc: b64u(&[0x77; 32]),
        ct: b64u(&payload),
    };
    assert_eq!(
        open_command(&keys, &envelope).unwrap_err(),
        ProtocolError::OpenFailed,
        "a 1 MiB synthetic ciphertext opens"
    );
    let value = serde_json::to_value(&envelope).expect("an envelope is JSON");
    assert_eq!(
        Envelope::from_value(&value)
            .expect("the envelope parser has no length rule")
            .ct
            .len(),
        envelope.ct.len()
    );
    let mut not_base64 = envelope;
    not_base64.ct = "!".repeat(1 << 20);
    assert_eq!(
        open_command(&keys, &not_base64).unwrap_err(),
        ProtocolError::OpenFailed,
        "a 1 MiB field outside the alphabet opens"
    );
}

#[test]
fn deeply_nested_and_truncated_json_documents_are_rejected() {
    let depth = 400;
    let arrays = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert!(
        serde_json::from_str::<Value>(&arrays).is_err(),
        "a document {depth} arrays deep is parsed"
    );
    let objects = format!("{}{}{}", r#"{"a":"#.repeat(depth), "1", "}".repeat(depth));
    assert!(
        serde_json::from_str::<Value>(&objects).is_err(),
        "a document {depth} objects deep is parsed"
    );
    for truncated in [
        "",
        "{",
        r#"{"v":1"#,
        r#"{"v":1,"node":"n""#,
        r#"{"v":1,"node":"n","enc":"AA","ct":"BB""#,
    ] {
        assert!(
            serde_json::from_str::<Value>(truncated).is_err(),
            "{truncated:?} was parsed"
        );
    }
    assert_eq!(
        serde_json::from_str::<Value>(r#"{"v":1}"#).expect("the parser is still usable"),
        json!({"v": 1})
    );
}

#[test]
fn bytes_outside_utf8_are_rejected_at_every_entry_point() {
    for byte in 0x80..=0xffu8 {
        assert!(
            std::str::from_utf8(&[byte]).is_err(),
            "0x{byte:02x} alone is UTF-8"
        );
        assert!(
            String::from_utf8(vec![byte]).is_err(),
            "0x{byte:02x} is a string"
        );
        assert!(
            serde_json::from_slice::<Value>(&[b'[', byte, b']']).is_err(),
            "0x{byte:02x} in a document"
        );
    }
    for truncated in [vec![0xe2], vec![0xe2, 0x82], vec![0xf0, 0x9f, 0x92]] {
        assert!(std::str::from_utf8(&truncated).is_err(), "{truncated:?}");
    }
    for overlong in [
        vec![0xc0, 0x80],
        vec![0xe0, 0x80, 0x80],
        vec![0xf0, 0x80, 0x80, 0x80],
    ] {
        assert!(std::str::from_utf8(&overlong).is_err(), "{overlong:?}");
    }
    assert!(
        serde_json::from_str::<Value>(r#""\ud800""#).is_err(),
        "a lone surrogate escape is parsed"
    );
    assert!(
        serde_json::from_slice::<Value>(b"\xef\xbb\xbf{}").is_err(),
        "a byte order mark is parsed"
    );
    assert!(
        serde_json::from_slice::<Value>(&[0xff, 0xfe]).is_err(),
        "UTF-16 bytes are parsed"
    );
}

#[test]
fn record_frames_round_trip_and_reject_every_tamper() {
    let mut rng = Rng::new(0x51d3_0012);
    let custodies = [Custody::Enclave, Custody::Operator];
    for _ in 0..60 {
        let user_key: [u8; 32] = rng.array();
        let id: [u8; 16] = rng.array();
        let nonce: [u8; 12] = rng.array();
        let plaintext = rng.bytes_up_to(512);
        let custody = *rng.pick(&custodies);
        let kind = *rng.pick(&Kind::ALL);
        let user_id = format!("user-{}", rng.text_up_to(8));
        let key_id = format!("{:016x}", rng.next_u64());
        let provider = format!("provider-{}", rng.text_up_to(6));
        let record = seal_record(
            &user_key,
            &id,
            &nonce,
            &user_id,
            &key_id,
            custody,
            kind.as_str(),
            &provider,
            &plaintext,
        );
        let opened = open_record(&user_key, &record).expect("a sealed record opens");
        assert_eq!(opened.as_slice(), plaintext.as_slice());

        let stranger: [u8; 32] = rng.array();
        assert_eq!(
            open_record(&stranger, &record),
            Err(ProtocolError::RecordInvalid),
            "another user key opens a record"
        );

        let mut other_custody = record.clone();
        other_custody.custody = match custody {
            Custody::Enclave => Custody::Operator,
            Custody::Operator => Custody::Enclave,
        }
        .as_str()
        .to_string();
        assert_eq!(
            open_record(&user_key, &other_custody),
            Err(ProtocolError::RecordInvalid),
            "a changed custody opens a record"
        );

        let mut next_version = record.clone();
        next_version.v = 2;
        assert_eq!(
            open_record(&user_key, &next_version),
            Err(ProtocolError::UnsupportedVersion),
            "v = 2 opens a record"
        );

        let mut ct = b64u_decode(&record.ct).expect("the ciphertext is base64url");
        let index = rng.below(ct.len());
        ct[index] ^= 1 << rng.below(8);
        let mut changed = record.clone();
        changed.ct = b64u(&ct);
        assert_eq!(
            open_record(&user_key, &changed),
            Err(ProtocolError::RecordInvalid),
            "a changed ciphertext opens a record"
        );

        let mut short = record.clone();
        short.ct = b64u(&ct[..ct.len() - 1]);
        assert_eq!(
            open_record(&user_key, &short),
            Err(ProtocolError::RecordInvalid),
            "a short ciphertext opens a record"
        );

        let mut nonce_bytes = b64u_decode(&record.nonce).expect("the nonce is base64url");
        nonce_bytes[0] ^= 0x80;
        let mut changed_nonce = record.clone();
        changed_nonce.nonce = b64u(&nonce_bytes);
        assert_eq!(
            open_record(&user_key, &changed_nonce),
            Err(ProtocolError::RecordInvalid),
            "a changed nonce opens a record"
        );

        let mut odd_id = record.clone();
        odd_id.id = b64u(&rng.bytes(32));
        assert_eq!(
            open_record(&user_key, &odd_id),
            Err(ProtocolError::RecordInvalid),
            "a 32-byte id opens a record"
        );

        let mut control = record.clone();
        control.kind = format!("{}\u{1}", kind.as_str());
        assert_eq!(
            open_record(&user_key, &control),
            Err(ProtocolError::RecordInvalid),
            "a control character in kind opens a record"
        );

        for user_id in [String::new(), "u".repeat(limits::NAME_CHARS + 1)] {
            let mut changed = record.clone();
            changed.user_id = user_id;
            assert_eq!(
                open_record(&user_key, &changed),
                Err(ProtocolError::RecordInvalid),
                "an out-of-rule user id opens a record"
            );
        }

        let mut not_base64 = record.clone();
        not_base64.nonce = "!".to_string();
        assert_eq!(
            open_record(&user_key, &not_base64),
            Err(ProtocolError::RecordInvalid),
            "a non-base64url nonce opens a record"
        );
    }
}

#[test]
fn an_envelope_of_random_bytes_never_opens() {
    let mut rng = Rng::new(0x51d3_0016);
    let keys = NodeKeys::from_random(&[0x77; 32], &[0x88; 32]);
    let node = keys.node();
    for _ in 0..300 {
        let envelope = Envelope {
            v: 1,
            node: node.clone(),
            enc: b64u(&rng.bytes_up_to(48)),
            ct: b64u(&rng.bytes_up_to(128)),
        };
        assert_eq!(
            open_command(&keys, &envelope).unwrap_err(),
            ProtocolError::OpenFailed,
            "a random frame opens"
        );
    }
}

#[test]
fn names_hold_the_protocol_length_rule() {
    for length in 0..=limits::NAME_CHARS {
        assert_eq!(
            is_valid_name(&"z".repeat(length)),
            length > 0,
            "a name of {length} characters"
        );
    }
    assert!(!is_valid_name(&"z".repeat(limits::NAME_CHARS + 1)));
    assert!(is_valid_name("z \u{7f}"));
    let mut rng = Rng::new(0x51d3_0018);
    for _ in 0..500 {
        let control = char::from(rng.next_u64() as u8 & 0x1f);
        let name = format!("{}{control}{}", rng.text_up_to(8), rng.text_up_to(8));
        assert!(
            !is_valid_name(&name),
            "a name with {control:?} is accepted: {name:?}"
        );
    }
}

/// A value that records its own wipe, so that the drop of a [`Secret`] is observable.
struct Recorder {
    wipes: Arc<AtomicUsize>,
    payload: Vec<u8>,
}

impl Wipe for Recorder {
    fn wipe(&mut self) {
        self.wipes.fetch_add(1, Ordering::SeqCst);
        self.payload.wipe();
    }
}

#[test]
fn dropping_a_secret_wipes_its_value_exactly_once() {
    let wipes = Arc::new(AtomicUsize::new(0));
    let secret = Secret::new(Recorder {
        wipes: Arc::clone(&wipes),
        payload: b"synthetic-plaintext".to_vec(),
    });
    assert_eq!(wipes.load(Ordering::SeqCst), 0);
    drop(secret);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);

    let wipes = Arc::new(AtomicUsize::new(0));
    let secret = Secret::new(Recorder {
        wipes: Arc::clone(&wipes),
        payload: b"synthetic-plaintext".to_vec(),
    });
    assert_eq!(secret.expose_secret().payload.len(), 19);
    drop(secret);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn wipe_clears_fixed_buffers_strings_vectors_and_json_leaves() {
    fn fixed_buffer<const N: usize>(rng: &mut Rng) {
        let mut buffer: [u8; N] = rng.array();
        Wipe::wipe(&mut buffer);
        assert_eq!(buffer, [0u8; N], "a buffer of {N} bytes kept a byte");
    }

    let mut rng = Rng::new(0x51d3_0019);
    fixed_buffer::<1>(&mut rng);
    fixed_buffer::<12>(&mut rng);
    for _ in 0..200 {
        fixed_buffer::<16>(&mut rng);
        fixed_buffer::<32>(&mut rng);
    }
    fixed_buffer::<64>(&mut rng);
    fixed_buffer::<256>(&mut rng);

    for _ in 0..300 {
        let mut text = rng.text_nonempty(200);
        let capacity = text.capacity();
        assert!(!text.is_empty());
        text.wipe();
        assert!(text.is_empty(), "a wiped string keeps bytes");
        assert!(capacity > 0, "the allocation of the string is kept");
    }

    for _ in 0..300 {
        let mut bytes = rng.bytes_nonempty(200);
        bytes.wipe();
        assert!(bytes.is_empty(), "a wiped vector keeps bytes");
    }

    let marker = "synthetic-token-7f3a";
    let mut value = json!({
        "token": marker,
        "list": [marker, 7, {"nested": marker}],
        "flag": true,
    });
    wipe_json(&mut value);
    let mut strings = Vec::new();
    fn collect_strings(value: &Value, strings: &mut Vec<String>) {
        match value {
            Value::String(text) => strings.push(text.clone()),
            Value::Array(items) => items.iter().for_each(|item| collect_strings(item, strings)),
            Value::Object(map) => map.values().for_each(|item| collect_strings(item, strings)),
            _ => {}
        }
    }
    collect_strings(&value, &mut strings);
    assert_eq!(strings.len(), 3);
    for text in &strings {
        assert!(text.is_empty(), "a wiped JSON string keeps bytes");
    }
    assert_eq!(value["list"][1], json!(7), "a number is left as is");
    assert_eq!(value["flag"], json!(true), "a boolean is left as is");
}

#[test]
fn debug_output_never_carries_a_secret_value() {
    #[derive(Debug)]
    #[allow(dead_code)]
    struct Holder {
        name: &'static str,
        secret: Secret<String>,
    }

    let mut rng = Rng::new(0x51d3_0020);
    for _ in 0..400 {
        let bytes = rng.bytes_nonempty(64);
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(format!("{:?}", Secret::new(hex.clone())), "Secret(..)");
        assert_eq!(format!("{:?}", Secret::new(bytes.clone())), "Secret(..)");
        let array: [u8; 32] = rng.array();
        assert_eq!(format!("{:?}", Secret::new(array)), "Secret(..)");

        let value = json!({"token": hex, "nested": [hex.clone()]});
        let printed = format!("{value:#?}");
        assert!(printed.contains(&hex), "the marker is in the plain value");
        let printed = format!("{:?}", Secret::new(value));
        assert_eq!(printed, "Secret(..)");

        let holder = Holder {
            name: "app",
            secret: Secret::new(hex.clone()),
        };
        let printed = format!("{holder:?}");
        assert_eq!(printed, r#"Holder { name: "app", secret: Secret(..) }"#);
        assert!(!printed.contains(&hex));

        let sign_seed: [u8; 32] = rng.array();
        let seal_private: [u8; 32] = rng.array();
        let keys = NodeKeys::from_random(&sign_seed, &seal_private);
        let printed = format!("{keys:?}");
        assert_eq!(printed, "NodeKeys(..)");
        assert!(!printed.contains(&b64u(&sign_seed)));
        assert!(!printed.contains(&b64u(&seal_private)));
        assert!(!printed.contains(&format!("{sign_seed:?}")));
        assert!(!printed.contains(&format!("{seal_private:?}")));
    }
}
