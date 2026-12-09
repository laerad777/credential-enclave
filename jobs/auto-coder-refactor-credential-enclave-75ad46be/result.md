# credential-enclave `enclave/src/api/health.rs` — pure-core separation refactor

Synthetic, read-only analysis of `laerad777/credential-enclave` `enclave/src/api/health.rs`
(the `GET /v1/health` handler, `enclave.md` 5.1). The deliverable lives under
`jobs/auto-coder-refactor-credential-enclave-75ad46be/output/` as a standalone offline
crate (`health-pure`); the target repository was not modified, pushed or merged. The crate
was built and tested for real (evidence below); no code in the output reaches the network,
a clock, a lock or `unsafe`.

## 1. What the original mixes

The whole original handler is one struct literal passed to `json_ok`. Three kinds of work
are interleaved in it:

1. **Snapshot capture (I/O against shared state).** Every field is a live read:
   `node.closing.load(SeqCst)`, `node.now_ms()`, `node.is_configured()` (a poison-tolerant
   `RwLock` read), `node.account_count()`, `node.grant_count()` (a clock re-read plus one
   `Mutex` per account), `node.pending_count()` (one `Mutex` per account), plus the log
   store reads below.
2. **Assembly rules.** Which value goes to which field; the constant
   `mail_providers: &["naver_mail"]`; and the `log_store` object built by an
   `Option::map` closure over `node.log_store.id()`.
3. **Implicit validation.** The strings are safe only because their types are:
   `Custody::as_str()` yields just `"enclave"`/`"operator"`
   (`protocol/src/keys.rs`), `LogStoreId` can hold only parser-validated bucket/region
   pairs (`LogStoreId::parse`), `Platform::name()` is documented
   `"nitro"`/`"local"`, and `node` is `b64u` of a 32-byte key (43 chars). As soon as a
   value arrives as a plain `String` — which is what any testable seam needs — those
   guarantees evaporate unless the seam re-checks them.

Two capture defects hide in the original:

- **Double `log_store` read.** The closure reads `node.log_store.id()` to decide the
  branch, then `node.log_store.credentials_expires_ms()` again for the field. A
  credentials rotation between the two reads pairs the new expiry with the old id's
  bucket/region — a torn echo in an egress-class-E field.
- **`now_ms` re-read inside `grant_count`.** The body's `time_ms` is captured once, but
  `grant_count()` captures the clock again to expire grants. The body is unaffected
  (a count, not a timestamp), but the snapshot is not single-instant.

## 2. Before/after contract

Wire contract **unchanged**: same endpoint, same fields, same declaration order
(`enclave/src/api/responses.rs` `Health`/`LogStoreState`), same egress classes
(`docs/egress-policy.md` E4: `node`, `release`, `platform`, `custody`, `started_ms`,
`time_ms`, `configured`, `closing`, `accounts`, `grants`, `mail_providers`, `pending` are
P; `bucket`, `region`, `credentials_expires_ms` are E). For every snapshot the original
handler can produce, the refactored body is byte-identical — the tests pin three literal
bodies, including the exact first-call body of
`health_reports_the_node_in_the_key_order_of_5_1` (`enclave/src/tests/surface.rs`).

| aspect | before (original handler) | after (this refactor) |
| --- | --- | --- |
| capture | inline in the struct literal; `log_store` read twice; clock read twice (`now_ms` + inside `grant_count`) | `capture_snapshot` reads each accessor once and pairs id + expiry + pending in one `LogStoreSnapshot` |
| assembly | the handler's `map` closure | `build_health(&snapshot)` — pure, deterministic, no I/O/clock/lock |
| validation | implicit in `Custody`/`LogStoreId`/`Platform::name` types | explicit at the pure boundary; rejects with typed `HealthError` instead of serializing |
| `time_ms < started_ms` | impossible (same monotonic clock, `state.rs:576`, `clock.rs`) | rejected (`TimeBeforeStart`) — guards a torn snapshot |
| platform/custody pairing | impossible (`Platform::custody`) | rejected (`PlatformCustodyMismatch`) |
| error path | none (infallible) | `Err(HealthError)` from the pure core only; unreachable for a well-formed `Node`; mapped by the caller to the node's internal-failure response. No new wire error |
| test seam | a live `Node` behind axum + locks + clock | a plain `HealthSnapshot` value; same tests run with no node at all |

## 3. Separated pure functions (`output/src/health.rs`)

| function | what it does | purity |
| --- | --- | --- |
| `build_health(&HealthSnapshot) -> Result<HealthBody, HealthError>` | validates (node id form, non-empty release, platform, custody, platform/custody pairing, time ordering, `LogStoreId::parse` name forms) and assembles the body, field order preserved | pure, total, deterministic; checks run in field order so the first fault wins |
| `health_json(&HealthSnapshot) -> Result<String, HealthError>` | `build_health` + serde serialization — the pure half of the original `json_ok(&Health { ... })` | pure (serialization cannot fail here) |
| `is_fresh(&body, now_ms, window_ms)` | liveness reading: body time within `[started_ms, now_ms + window]` and within `window` behind `now_ms` | pure arithmetic on caller-supplied instants |
| `uptime_ms(&body)` | `time_ms - started_ms` (saturating) | pure |
| `credentials_valid_at(&body, now_ms)` | log-store credentials in force: `expires_ms > now_ms`, and no log store ⇒ nothing to expire. Same boundary as the `log_store.rs` writer (`now_ms < expires_ms`) | pure |
| `HealthError::code()` | stable machine-readable code; carries no snapshot data | const |

`output/src/handler.rs` keeps only the non-pure remainder: `capture_snapshot` (one read
per accessor, the two log-store reads present exactly in the `Some` branch as in the
original closure) and `health_json_of`, the scoped capture→build→serialize shape the
target axum handler takes over `State<Arc<Node>>`. `NodeLike` is the synthetic stand-in
for the `Node`/`Platform`/`LogStore` accessors, with a per-accessor mapping table in the
module docs so the port is mechanical.

Validation rules mirror the source types exactly:

- node id: 43 chars, unpadded base64url alphabet (`b64u` of 32 bytes, `keys.rs:42`).
- platform ∈ {`nitro`, `local`}; custody ∈ {`enclave`, `operator`}; pairing
  `nitro`↔`enclave`, `local`↔`operator` (`Platform::custody`, `platform/mod.rs`).
- bucket: 3–63 chars, lower-case/digit/`-`, no leading/trailing `-`; region: ≥3
  `-`-parts, first two lower-case letters, middles lower-case letters, last 1–2 digits
  (`LogStoreId::parse`, `keys.rs:109-134`).
- `time_ms >= started_ms` (node clock never decreases, `clock.rs`; `started_ms` stamped
  from it at `state.rs:576`).

## 4. Tests and evidence

`output/tests/health_pure.rs` — **27 tests**, all against literal expected JSON or exact
error variants:

- byte-identical bodies: local/no-log-store first-call shape; nitro configured with log
  store; zero-expiry echo; closing/configured passthrough; `MAIL_PROVIDERS` constant;
  counts carried; determinism (same snapshot ⇒ same body twice); accessors carry values.
- derived readings: `uptime_ms`; freshness window edges (capture instant, ±1 ms past
  each edge, future-stamped body); credentials boundary (`expires_ms - 1` valid,
  `expires_ms` itself passed — the writer's rule); no-log-store ⇒ nothing to expire.
- rejection matrix: node id wrong length (0/5/42/44) and wrong alphabet (`=`, `+`, `/`,
  space, non-ASCII) vs accepted `-`/`_`; empty release; unknown platform/custody;
  both impossible pairings; `time_ms = started_ms - 1` rejected, `= started_ms` accepted;
  six invalid buckets and seven invalid regions vs the valid boundaries (3/63-char
  buckets, shortest and longer regions); first-fault precedence across four fault pairs;
  stable error codes carrying no data.
- capture seam: `FakeNode` counts accessor reads — 11 with no log store, 13 with one
  (id + expiry + pending each exactly once), snapshot equality, and the scoped handler
  emitting the original's exact body.

Scan: `grep -rn unsafe src tests` hits only doc comments saying "no `unsafe`";
`std::fs|std::net|tokio|reqwest|TcpStream|Command` — no hits. Dependencies: `serde` +
`serde_json` only (the same pair `responses.rs` serializes with), resolved `--offline`,
`--locked`.

Toolchain note: the host's default `x86_64-pc-windows-msvc` toolchain has no MSVC
linker (`link.exe` fails on every build script), so the suite was built and run with
the installed GNU toolchain `stable-x86_64-pc-windows-gnu`. The crate is portable
`std`-only Rust; the source is identical under either toolchain.

## 5. Regression-prevention checklist

- [ ] Field order in `HealthBody`/`LogStoreBody` still matches `responses.rs`
      (`node, release, platform, custody, started_ms, time_ms, configured, closing,
      accounts, grants, mail_providers, log_store`) — pinned by the literal-JSON tests.
- [ ] Egress classes unchanged: no field added/renamed/reclassed; `bucket`/`region`/
      `credentials_expires_ms` stay E, everything else P.
- [ ] Capture reads each accessor exactly once per call; id/expiry/pending paired in one
      snapshot (no second `log_store` entry — rotation race stays closed).
- [ ] `capture_snapshot` is the only function touching `Node`; `build_health` gains no
      clock, lock, I/O or allocation beyond its result.
- [ ] Node-id rule stays 43 chars + base64url alphabet (padding/`+`/`/` rejected).
- [ ] Platform/custody pairing and `time_ms >= started_ms` checks stay: the pure seam
      fails closed on torn snapshots instead of serializing them.
- [ ] Bucket/region forms stay byte-equal to `LogStoreId::parse`; a form change there
      must change `is_bucket_name`/`is_region_name` here in the same commit.
- [ ] `credentials_expires_ms = 0` still serializes as `0` (not null) when a log store
      exists; `credentials_valid_at` keeps the writer boundary (`now < expires_ms`).
- [ ] Error precedence (field order) and `HealthError::code` strings unchanged; errors
      carry no snapshot values.
- [ ] `MAIL_PROVIDERS` stays the single compiled-in constant (`["naver_mail"]`).
- [ ] Synthetic tests stay hermetic: fixed times, no clock/network/filesystem, no
      secrets, no `unsafe`.

## 6. Porting note (for the target repo, not done here)

In `credential-enclave`, `enclave/src/api/health.rs` becomes: capture a `HealthSnapshot`
from `Arc<Node>` (reading `closing` with `Ordering::SeqCst` as today), call
`build_health`, and pass the body to the existing `json_ok`; a rejected snapshot maps to
the node's internal-failure response. `Health`/`LogStoreState` in `responses.rs` need no
change — `HealthBody`/`LogStoreBody` here are field-for-field copies so the port can
instead reuse the existing response types directly.

```json
{"verdict":"PASS","findings":["Original handler mixes live Node reads (atomic load, clock, poison-tolerant RwLock, per-account locks), record assembly and type-implicit validation in one struct literal; log_store is read twice (id + expiry) allowing a torn bucket/expiry echo across a credentials rotation, and grant_count re-reads the clock","Separates capture into capture_snapshot (one read per accessor, id/expiry/pending paired) and a pure deterministic build_health validating node id (43-char unpadded base64url), release, platform, custody, platform/custody pairing, time ordering and LogStoreId::parse bucket/region forms, plus is_fresh/uptime_ms/credentials_valid_at derived readings","Wire contract unchanged: identical fields, declaration order (responses.rs Health/LogStoreState), egress classes and the constant mail_providers=[naver_mail]; byte-identical bodies pinned by literal JSON including the surface-test first-call shape; 27 hermetic tests pass offline with the GNU toolchain, no unsafe, no I/O, no secrets/PII"],"rejected":[],"build":{"commands":[{"cmd":"cd jobs/auto-coder-refactor-credential-enclave-75ad46be/output && cargo +stable-x86_64-pc-windows-gnu test --offline","exit_code":0,"log":"27 passed; 0 failed (tests/health_pure.rs); bin health_demo also exits 0 printing both literal bodies and time_before_start rejection. Default msvc toolchain cannot link on this host (no link.exe); GNU toolchain preinstalled for x86_64-pc-windows-gnu."},{"cmd":"cd jobs/auto-coder-refactor-credential-enclave-75ad46be/output && cargo +stable-x86_64-pc-windows-gnu build --offline --locked","exit_code":0,"log":"Finished dev profile, exit 0; grep finds unsafe only in doc comments, no std::fs/std::net/tokio/reqwest/TcpStream/Command in src or tests; 27 #[test] functions (>=15 required)"}],"summary":"Pure-core refactor of enclave/src/api/health.rs as standalone offline crate health-pure (output/src/health.rs + handler.rs capture seam, output/tests/health_pure.rs 27 tests, health_demo bin); byte-identical health bodies, typed fail-closed validation at the pure seam, one-read capture closing the double log_store read; target repo untouched"},"secrets":false,"pii":false}
```
