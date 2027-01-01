# W1 Proofs A–B — OpenMLS JNI, staged storage, atomic Room commit and host measurements

Date: 2027-01-01. Status: host measurements and lifecycle tests PASS; on-device PSS/worker-thread idle measurement pending (no Android device or emulator attached to this workstation).

## Structure

- `rust/svaka-core` (`rlib`, no `jni` dependency): `MlsClient` owns the signing keypair, credential, and an OpenMLS provider (`RustCrypto` + `MemoryStorage`).
- `rust/svaka-jni` (`cdylib`): one bounded, panic-guarded `NativeMlsJni.invoke(handle, opcode, args)` export plus the three pre-existing `NativeCore` diagnostics. Handles are random non-sequential 64-bit registry keys, never raw pointers, and are cleared on `closeClient`.
- Kotlin `NativeMlsJni` keeps the raw `external fun` private; `SvakaMlsEngine` validates sizes/counts and decodes the bounded binary response. Release R8 keeps only the two raw JNI classes.

## Staged persistence semantics

Every mutating operation clones the committed KV map into a fresh provider, runs OpenMLS against that working copy, and returns a token. `commitStaged(token)` is the only place the working map replaces the committed provider; `abortStaged(token)` drops it. `reloadGroupFromStorage` applies either the canonical full KV snapshot (`SVK1`) or a legacy KV delta (`SVKD`).

The persisted per-group payload is the **full canonical KV snapshot** sorted by key (`SVK1` + version byte + key/value map). Cold start therefore needs only the latest `group_states.state_payload`; there is no delta chain to replay.

## Lifecycle tests (`cargo test --release -p svaka-core --locked`)

Proof A host tests pass:

- `two_leaf_group_lifecycle_and_snapshot`: create, add, Welcome join, encrypted application round-trip, export/restore, abort/rollback, tamper rejection.
- `forty_leaf_group_add_join_remove_and_broadcast`: 40 leaves, single Add commit + Welcome, join on 39 members, broadcast from last leaf to first, Remove commit, authenticator equality.
- `rejects_malformed_and_tampered_inputs`: malformed frames, bad Welcome, modified KeyPackage, oversized/empty plaintext.
- `proof_a_metrics_2_leaf_and_40_leaf`: measurements below.
- existing `self_test_is_stable_and_32_bytes`.

## Measurements (host Apple Silicon, Rust 1.98.1, `--release`, OpenMLS 0.10.0, ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`)

| Metric | 2 leaves | 40 leaves |
|---|---:|---:|
| `stageCreateGroup` payload | 5,801 B | 5,801 B |
| `stageAddMembers` payload | 7,742 B | 49,446 B |
| Welcome join payload | 9,420 B | 49,672–51,135 B (median 49,980 B) |
| Application-message commit payload | 8,097–8,116 B | 50,498–50,518 B |
| `export_state` full client blob | — | 49,862 B |
| Add commit wire bytes | — | 12,432 B |
| Add Welcome wire bytes | — | 14,529 B |
| Outgoing application stage + commit latency | p50 217 µs, p95 297 µs, max 433 µs | p50 0.95 ms, p95 1.03 ms, max 1.15 ms |

`forty_leaf` application deliveries: 200/200 delivered and decrypted at leaf 39. Payload bytes include all group state and ratchet keys, not just the message.

## Native artifact

- `libsvaka_jni.so` (arm64-v8a release, rebuilt after Argon2id KDF + memfd JNI additions): **2,056,240 bytes (~1.96 MiB)**.
- Dynamic exports: **7**, all JNI-named `Java_com_svaka_messenger_*` (4 original + `NativeKdfJni_invoke` + `NativeMemfdJni_create` + `NativeMemfdJni_closeFd`) — verified by `scripts/ci_gates.py symbols`.
- ELF `PT_LOAD` alignment: all segments `0x4000` (16 KiB) — verified by `scripts/ci_gates.py elf16k` after release APK build.

## Pending on-device evidence

PSS after a 40-leaf lifecycle and `svaka-mls` dispatcher idle CPU/state must be measured on the Pixel/Samsung/OEM reference devices before the Proof A checkbox can be marked complete. The workstation has no attached device and no system image installed.

## Proof B — staged overlay ↔ Room atomic commit

`MlsCommitTransaction` (`app/src/main/java/com/svaka/messenger/data/db/MlsCommitTransaction.kt`) implements `TX_CommitStagedMls`: `group_states` CAS on `storage_version`, `commit_log`, `processed_mls_ciphertext_hashes`, and `outbox` enqueue commit in one Room transaction. On SQL failure the staged token is aborted; on cancellation or simulated process death after SQL commit it is not aborted. After SQL commit it calls native `commitStaged`; if that publish fails, the committed DB payload is authoritative and `reloadGroupFromStorage` rehydrates the native cache. `SvakaDatabaseFactory.openEncrypted` opens Room through SQLCipher `SupportOpenHelperFactory` with a 32-byte raw key and clears its passphrase copy.

`commit_log` inserts require a serialized commit envelope; incoming commits pass the exact wire bytes to `commitStagedMls(..., inputWireBytes = mlsWire)`. Signed sequenced-commit outer wrapping remains production integration work beyond this proof.

### Fault-cycle test

`MlsCommitTransactionFaultTest` uses Robolectric + an in-memory Room database with the same generated DAO/schema and a deterministic model of the Rust staged overlay (the Rust overlay itself is covered by the host tests above).

```
JAVA_HOME=/opt/homebrew/opt/openjdk@17 ./gradlew :app:testDebugUnitTest --tests 'com.svaka.messenger.data.db.MlsCommitTransactionFaultTest' -PskipRust=true
```

Result (reproducible): 2 tests, 0 failures; the 10,000-cycle test covers, in each group of five cycles:

1. SQL exception after all SQL mutations → Room rollback, staged token aborted, DB version/payload unchanged.
2. Process death (`SimulatedProcessCrashException`) after SQL commit and before native publish → new engine instance rehydrated from SQL; DB/native version, epoch, commit sequence and hash agree.
3. Native publish failure after SQL commit → DB authoritative, `engineResynced=true`, reload restores agreement.
4. Stale staged token (another commit wins first) → `CasConflictException`, token aborted, both DB and engine remain at the newer state.
5. Incoming commit with SQL exception → staged MLS ratchet/epoch advance fully rolled back.

After every cycle the test asserts `storage_version`, `epoch`, `last_commit_seq` and `last_commit_hash` match between `group_states` and the engine, plus commit-log sequence contiguity, outbox rows, and processed-hash uniqueness. Total: **10,000 injected fault cycles + 2 normal final operations, zero divergence**.

### Remaining device evidence

- Run the same suite as an instrumented test on Android against real SQLCipher (`SupportOpenHelperFactory`) and the real Rust `.so` via JNI.
- Add a `kill -9` subprocess/instrumentation harness for true process signals; the current proof uses injected exception/crash equivalents permitted by the Proof B wording.
