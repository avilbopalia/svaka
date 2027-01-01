# W1 Proof B — Staged OpenMLS overlay ↔ Room/SQLCipher atomic commit

Date: 2027-01-01. Status: host fault-injection proof PASS (10,000 injected fault cycles). Real SQLCipher device build is configured; native SQLCipher execution still requires an Android device/emulator.

## Components

- Rust `MlsClient` stages every OpenMLS mutation on a cloned provider map and returns an opaque single-use token. Only `commitStaged(token)` publishes the staged map; `abortStaged(token)` discards it. (`rust/svaka-core/src/mls.rs`)
- `SvakaMlsEngine` validates all JNI arguments and decode bounds; raw JNI is private and panic-guarded.
- Room entities/DAO in `data/db/` implement: `group_states` CAS on `storage_version`, `commit_log`, `processed_mls_ciphertext_hashes`, and `outbox` enqueue. All rows commit in one `runInTransaction` block.
- `MlsCommitTransaction.commitStagedMls` is the `TX_CommitStagedMls` implementation. On SQL failure, the staged token is aborted; on cancellation or simulated process death after SQL commit it is not aborted. After SQL commit it calls native `commitStaged`; if that publish fails, the committed DB payload is authoritative and `reloadGroupFromStorage` rehydrates the native cache.
- `SvakaDatabaseFactory.openEncrypted` opens Room through SQLCipher `SupportOpenHelperFactory` with a 32-byte raw key. The hook applies `cipher_memory_security=ON`, `foreign_keys=ON`, `secure_delete=ON`, `synchronous=FULL`, `journal_mode=WAL`, `busy_timeout=5000`; Room journal mode is WAL. The factory clears its passphrase copy.

## State payload encoding

`state_encoding = 1` (`FULL_SNAPSHOT`): `state_payload` is the self-describing canonical full KV snapshot (`SVK1`, version 1, sorted key/value entries). Legacy `SVKD` deltas are accepted on reload but are not produced. This avoids delta-chain replay on cold start.

`commit_log` inserts require a serialized commit envelope; incoming commits pass the exact wire bytes to `commitStagedMls(..., inputWireBytes = mlsWire)`. The production caller must wrap it in the signed sequenced envelope before W3 commit-sequencer integration replaces this proof-level raw envelope.

## Fault-cycle test

`app/src/test/java/com/svaka/messenger/data/db/MlsCommitTransactionFaultTest.kt` uses Robolectric + an in-memory Room database with the same generated DAO/schema and a deterministic model of the Rust staged overlay (the Rust overlay itself is covered by host tests).

Command:

```
./gradlew :app:testDebugUnitTest --tests 'com.svaka.messenger.data.db.MlsCommitTransactionFaultTest' -PskipRust=true
```

Result (reproducible): 2 tests, 0 failures; the 10,000-cycle test covers, in each group of five cycles:

1. SQL exception after all SQL mutations → Room rollback, staged token aborted, DB version/payload unchanged.
2. Process death (`SimulatedProcessCrashException`) after SQL commit and before native publish → new engine instance rehydrated from SQL; DB/native version, epoch, commit sequence and hash agree.
3. Native publish failure after SQL commit → DB authoritative, `engineResynced=true`, reload restores agreement.
4. Stale staged token (another commit wins first) → `CasConflictException`, token aborted, both DB and engine remain at the newer state.
5. Incoming commit with SQL exception → staged MLS ratchet/epoch advance must be fully rolled back.

After every cycle the test asserts `storage_version`, `epoch`, `last_commit_seq` and `last_commit_hash` match between `group_states` and the engine. It also checks commit-log sequence contiguity, outbox rows, and processed-hash uniqueness. Total: **10,000 injected fault cycles + 2 normal final operations, zero divergence**.

## Remaining device evidence

- Run the same suite as an instrumented test on Android against real SQLCipher (`SupportOpenHelperFactory`) and the real Rust `.so` via JNI.
- Add a `kill -9` subprocess/instrumentation harness for true process signals; the current proof uses injected exception/crash equivalents permitted by the Proof B wording.
