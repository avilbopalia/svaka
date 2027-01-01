# W1 Proof A — OpenMLS JNI, staged storage, lifecycle and host measurements

Date: 2027-01-01. Status: host measurements and lifecycle tests PASS; on-device PSS/worker-thread idle measurement pending (no Android device or emulator attached to this workstation).

## Structure

- `rust/svaka-core` (`rlib`, no `jni` dependency): `MlsClient` owns the signing keypair, credential, and an OpenMLS provider (`RustCrypto` + `MemoryStorage`).
- `rust/svaka-jni` (`cdylib`): one bounded, panic-guarded `NativeMlsJni.invoke(handle, opcode, args)` export plus the three pre-existing `NativeCore` diagnostics. Handles are random non-sequential 64-bit registry keys, never raw pointers, and are cleared on `closeClient`.
- Kotlin `NativeMlsJni` keeps the raw `external fun` private; `SvakaMlsEngine` validates sizes/counts and decodes the bounded binary response. Release R8 keeps only the two raw JNI classes.

## Staged persistence semantics

Every mutating operation clones the committed KV map into a fresh provider, runs OpenMLS against that working copy, and returns a token. `commitStaged(token)` is the only place the working map replaces the committed provider; `abortStaged(token)` drops it. `reloadGroupFromStorage` applies either the canonical full KV snapshot (`SVK1`) or a legacy KV delta (`SVKD`).

The persisted per-group payload is the **full canonical KV snapshot** sorted by key (`SVK1` + version byte + key/value map). Cold start therefore needs only the latest `group_states.state_payload`; there is no delta chain to replay.

## Lifecycle tests (`cargo test --release -p svaka-core --locked`)

Five host tests pass:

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
