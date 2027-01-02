# Threat model: SVAKA
<!-- threat-model-format: 1 -->

## System
SVAKA is a native Android (Kotlin + Jetpack Compose) end-to-end encrypted family messenger with a Rust/OpenMLS core loaded over JNI (`libsvaka_jni.so`). It is a single-user-installed APK with no vendor backend: family devices talk over LAN/hotspot TLS (pinned), WebRTC data channels/calls, family relay envelopes, local encrypted backups, USB `.svsync` bundles, and UnifiedPush/ntfy wake tickets. Runtime trust anchors are Android Keystore (TEE/StrongBox), SQLCipher Room storage, and Google hardware attestation roots bundled as assets. It operates as a family-managed, single-tenant deployment; each phone holds its own MLS leaf `(assumed)`. Not shipped: `app/src/test`, `app/src/androidTest`, `rust/fuzz`, `rust/target`, `dist/`, `docs/`, `productmap.md`, `private-build-archive/`, `scripts/` (build-time only) `(assumed: only app/src/main and built Rust cdylib ship)`.

## Principals
- P1 Remote unauthenticated attacker: anyone on the LAN/hotspot, an internet relay/push-path attacker, or the author of a hostile QR/imported file. Controls: all bytes arriving on sockets, QR codes, backups, `.svsync` files, push HTTP bodies, exported-receiver intents. Trusted for: nothing.
- P2 Push distributor / ntfy / UnifiedPush operator and any wake sender reaching the exported receiver. Controls: push endpoint URL and encrypted body delivery, timing/volume. Trusted for: nothing about ticket authenticity; may drop/reorder/inject bodies.
- P3 Remote family endpoint (active or revoked/compromised device of a member, or malicious active member). Controls: MLS ciphertext, Welcomes/Commits, envelopes, history backfill, vault manifests/DEKs, call signaling/SDP, relay envelopes, push tickets. Trusted for: its own authorized keys and membership according to roster; not trusted for protocol framing, scope, or authorization.
- P4 Local untrusted app on the same phone. Controls: intents to exported components (launcher Activity, UnifiedPush receiver, Telecom binding), binds to `:calls`/`:syncnet` services, reads of non-app-private storage. Trusted for: nothing.
- P5 Device user. Controls: passphrases, biometric prompts, SAF file picks, backup/USB imports, SAS word comparison, admin approvals. Trusted for: local consent and human SAS check; not assumed to verify cryptography.
- P6 Android OS, Keystore/TEE/StrongBox, Telecom, SAF provider. Controls: hardware key non-export, biometric enforcement, file access. Trusted for: key custody/enforcement (assumed honest platform; rooted/compromised OS out of scope).
- P7 Maintainer / CI pipeline and dependency supply chain. Controls: commits to `main`, workflow edits, dependency versions, signing secrets. Trusted for: release integrity.

## Assets
- A1 Message, file, call, and vault plaintext and per-file DEKs.
- A2 Long-term device identity keys, hardware Keystore keys, database and vault keys, push subscription secrets.
- A3 Family roster and governance state (members, roles, admin quorum, recovery authority, audit log).
- A4 Privacy/metadata: family identity, member/device identifiers, message timing/size, push endpoints.
- A5 Integrity/availability of on-device data, encrypted backups, and signed release artifacts.

## Wanted
- W1 A remote peer or revoked/compromised device makes an unauthorized MLS membership/epoch change or injects an inner message attributed to another device or conversation, despite roster policy, commit-chain, or signature checks. Where: S1, S2.
- W2 Enrollment takeover: forged/replayed/expired QR accepted, bootstrap TLS pin or admin proof bypassed, attestation or SAS bypass, invite nonce reused or not burned on HMAC failure. Where: S1.
- W3 Local boundary escape: another app invokes `:calls`/`:syncnet` Binder methods or exported components, or an untrusted intent reaches privileged navigation/call state, or lock/Panic Lock fails to close viewers and wipe RAM keys synchronously. Where: S6, S7.
- W4 Vault/backup confidentiality and integrity: Personal Vault manifest/DEK crosses to family scope, plaintext lands on disk, or tampered backup/`.svsync`/partial blob/KDF parameters are accepted. Where: S3, S4.
- W5 Push/call spoofing, replay, or privacy leak: forged/replayed wake ticket rings or syncs a device, call admission or DTLS fingerprint check bypassed, message text/names leaked into push bodies or notifications. Where: S5, S6, S2.
- W6 Local key/credential bypass: biometric or passphrase gate skipped, software-level key accepted, Keystore wrapper swapped, SQLCipher key exposed, Emergency Wipe incomplete. Where: S7.
- W7 Release/native supply-chain failure: unpinned CI action, wrong signing certificate accepted, forbidden license/symbol/16KB ELF gate bypassed, or memory unsafety/panic in JNI parsing of untrusted bytes. Where: S8, S9.

## Not wanted
- N1 Loss of data already read, saved, photographed, or copied on a stolen/unlocked phone, or attacks by malware/root on the live device. Reason: documented honest limits; OS compromise out of scope. Source: `docs/offline/05-security-limits-and-threat-model.md`, `productmap.md` §5.5, §6.4.
- N2 Remote erasure of plaintext/DEKs on a removed device, or guaranteed deletion against malicious/rooted clients (delete-for-everyone, disappearing messages are best-effort). Reason: information-theoretic limit. Source: `docs/offline/05-security-limits-and-threat-model.md`, `productmap.md` §5.5.
- N3 Metadata visible to notification/relay servers (who sent, rough size, timing); push bodies are text-free by design. Reason: accepted residual risk. Source: `docs/offline/05-security-limits-and-threat-model.md`.
- N4 Delivery/call reachability failures when no family device is reachable, admin is offline, or direct ICE fails without user TURN; group size above mesh limits. Reason: physical/architecture limit. Source: `productmap.md` §5.5.
- N5 Non-Android clients, Tor transport, URL previews, screen sharing, and other listed non-goals. Reason: out of v1.0.0 scope. Source: `productmap.md` §5.5.

## Validation
- V1 A finding names the principal, the concrete entry point/message/file, the `file:symbol` check that is bypassed or absent, and the resulting state or data impact; "missing hardening" without a reachable path is not a finding.
- V2 Crypto/protocol findings show the malformed bytes or parameters, the parser/verifier path, and which invariant they violate (size cap, canonical CBOR, signature, freshness, scope, nonce state). Existing harnesses: unit tests under `app/src/test/**` and `rust/fuzz/fuzz_targets/fuzz_core_envelope.rs`.
- V3 Local-component findings must show an attacker app lacking the signature permission or same UID can reach the operation and cause a privileged effect; mere reachability of a no-op or wake is insufficient.
- V4 Native/JNI findings show input bytes and the Kotlin/Rust boundary where a length, trailing-byte, handle, or `catch_unwind` check is missing, reproduced through the JNI contract or fuzz harness.
- V5 Release/CI findings cite the workflow or `scripts/*.py` gate that is bypassed and the artifact/secret affected; only the six-phase audit runs commands (for example `python3 scripts/ci_gates.py self-test`).

## Surfaces
### S1 Enrollment, invites, roster and recovery governance
- paths: `app/src/main/java/com/svaka/messenger/enrollment/*.kt`, `app/src/main/java/com/svaka/messenger/roster/*.kt`
- reached by: P1, P3, P5
- input: QR invite bytes, bootstrap TLS/frames/nonces, joiner hello/evidence/attestation chain, HMAC/PSK proofs, SAS confirmation, governance envelopes, recovery kit files, signed key packages.
- invariants:
  - I1 Invite lifetime is ≤300 s, signature low-S P-256 over canonical fields, role/mode/target consistency and genesis pin are enforced on decode; admin deviceId equals hash of admin key. Enforced: `app/src/main/java/com/svaka/messenger/roster/QrInvite.kt` `QrInvite`, `QrInvite.verifySignature`.
  - I2 Invite nonces are single-use/terminal, expire with bounded skew, and burn on HMAC proof mismatch or mid-SAS cancel. Enforced: `app/src/main/java/com/svaka/messenger/roster/InviteNonceMachine.kt` `InviteNonceMachine`, `app/src/main/java/com/svaka/messenger/enrollment/BootstrapTlsSession.kt` `BootstrapServerSession`.
  - I3 Bootstrap TLS is pinned to the QR `bootstrapTlsPubKeySec1`; joiner verifies admin HMAC proof and admin verifies joiner proof before SAS/commit. Enforced: `app/src/main/java/com/svaka/messenger/enrollment/BootstrapTlsSession.kt` `BootstrapTlsPinTrustManager`, `app/src/main/java/com/svaka/messenger/enrollment/Bootstrap.kt` `BootstrapProof`.
  - I4 Attestation chains are validated to bundled Google roots, challenge, key/curve, hardware level, boot state, device-lock policy and CRL status before enrollment. Enforced: `app/src/main/java/com/svaka/messenger/security/attestation/KeyAttestation.kt` `AttestationVerifier.verify`, `app/src/main/java/com/svaka/messenger/security/attestation/TrustAnchorStore.kt` `TrustAnchorStore`.
  - I5 SAS words derive from the bootstrap transcript + hardware key + MLS identity with a constant-time word-list hash check. Enforced: `app/src/main/java/com/svaka/messenger/enrollment/SasDerivation.kt` `SasDerivation`, `SasDerivation.verifyWordlistBytes`.
  - I6 Enrollment consumes the nonce and writes roster/member/device/push/audit rows in one transaction with target/mode/role checks; governance actions need distinct active admin member signatures, never device count, and keep an admin. Enforced: `app/src/main/java/com/svaka/messenger/roster/RosterRepository.kt` `RosterRepository.commitVerifiedEnrollment`, `app/src/main/java/com/svaka/messenger/roster/Authority.kt` `GovernanceVerifier.verifyAction`, `app/src/main/java/com/svaka/messenger/roster/MembershipPolicy.kt` `MembershipPolicy`.
  - I7 KeyPackage wrappers bind member/device to a low-S hardware-key signature and are checked before Add; Recovery Kit is genesis-anchored and succession is signed/acknowledged. Enforced: `app/src/main/java/com/svaka/messenger/roster/SignedKeyPackage.kt` `SignedKeyPackage.verifySignature`, `app/src/main/java/com/svaka/messenger/roster/RecoveryKit.kt` `RecoveryKitManager`.
- sinks: roster/member/device mutations, invite nonce consumption, trust of joining device keys, recovery succession admin grant.

### S2 MLS messaging, envelopes, history backfill and relay intake
- paths: `app/src/main/java/com/svaka/messenger/messaging/*.kt`, `app/src/main/java/com/svaka/messenger/wire/*.kt`, `app/src/main/java/com/svaka/messenger/mls/api/*.kt`
- reached by: P1, P3, P5
- input: MLS wire/Welcome/Commit artifacts, inner `AppEnvelope` CBOR, history backfill chunks, relay envelopes, sync hello frames, chat settings/tombstones.
- invariants:
  - I1 All signed/parsed structures use canonical CBOR with strict field/number/size bounds and reject malformed input before state mutation. Enforced: `app/src/main/java/com/svaka/messenger/wire/CborStrict.kt` `decodeCanonicalMap`, `app/src/main/java/com/svaka/messenger/messaging/AppEnvelope.kt` `AppEnvelope`.
  - I2 Incoming inner envelopes must match MLS leaf device, conversation, roster binding, monotonic commit sequence, and staged group-diff policy before apply. Enforced: `app/src/main/java/com/svaka/messenger/messaging/MlsMessageCoordinator.kt` `MlsMessageCoordinator.verifyIncomingPolicy`, `MlsMessageCoordinator.stageAddMembers`.
  - I3 Rejected ciphertext is deduplicated/quarantined; history backfill and chunk counts are capped and validated. Enforced: `app/src/main/java/com/svaka/messenger/messaging/MlsMessageCoordinator.kt` `MlsMessageCoordinator` (`rejectedQuarantine`), `app/src/main/java/com/svaka/messenger/messaging/HistoryBackfill.kt` `HistoryBackfillBody`, `app/src/main/java/com/svaka/messenger/messaging/LiveMlsSessionManager.kt` `receiveHistoryBackfill`.
  - I4 Relay envelopes require an active origin transport key, valid Ed25519 transport signature, non-expired TTL, and bounded ciphertext; relay cache enforces global/per-origin/burst quotas and contiguous sequence floors. Enforced: `app/src/main/java/com/svaka/messenger/transport/RelayEnvelope.kt` `RelayEnvelope.decodeAndVerify`, `app/src/main/java/com/svaka/messenger/transport/RelayCacheStore.kt` `RelayCacheStore.offer`.
  - I5 Welcome join requires size cap and verified conversation descriptor; sync frames are bounded by `MAX_FRAME_BYTES`. Enforced: `app/src/main/java/com/svaka/messenger/messaging/MlsMessageCoordinator.kt` `joinFromWelcome`, `app/src/main/java/com/svaka/messenger/messaging/LiveMlsSessionManager.kt` `joinGroupFromWelcome`, `app/src/main/java/com/svaka/messenger/transport/SyncFrames.kt` `SyncFrames`.
- sinks: MLS group state/epoch changes, message/FTS/DB writes, relay queue state, sync state.

### S3 Vault, attachments, DEK intake and media viewers
- paths: `app/src/main/java/com/svaka/messenger/vault/*/*.kt`, `app/src/main/java/com/svaka/messenger/vault/storage/*.kt`
- reached by: P3, P5, P4
- input: SAF-picked media/PDF streams, incoming vault manifest/DEK `AppEnvelope` bodies, sealed DEK/key envelopes, blob ranges, viewer open requests.
- invariants:
  - I1 Incoming vault manifests are accepted only for the matching conversation scope; Personal Vault manifests/DEKs are rejected outside the owner's Self-Sync and never enter family scope. Enforced: `app/src/main/java/com/svaka/messenger/vault/media/VaultManifestSync.kt` `VaultManifestSync.handleIncoming`.
  - I2 DEK intake unwraps only inside authenticated MLS and persists only sealed public-key envelopes, never raw DEKs. Enforced: `app/src/main/java/com/svaka/messenger/vault/crypto/SealedDekIntake.kt` `SealedDekIntake.processIncoming`.
  - I3 Blob writes are streaming AEAD-encrypted, enforce the declared plaintext size exactly, reject existing targets, record owner references transactionally, and partial uploads verify full interval coverage plus ciphertext SHA-256 on completion. Enforced: `app/src/main/java/com/svaka/messenger/vault/storage/LocalBlobStore.kt` `LocalBlobStore.commitPlaintext`, `LocalBlobStore.completePartial`.
  - I4 Viewer/player FDs and decrypting streams are registered and closed synchronously on vault lock; registration after close-all is refused. Enforced: `app/src/main/java/com/svaka/messenger/vault/pdf/VaultFdRegistry.kt` `VaultFdRegistry`, `app/src/main/java/com/svaka/messenger/vault/pdf/PdfViewerSession.kt` `PdfViewerSession`, `app/src/main/java/com/svaka/messenger/vault/media/VaultDecryptingDataSource.kt` `VaultDataSourceRegistry.closeAllOnLock`.
- sinks: encrypted blob/DEK/reference DB rows, decrypted media/PDF rendering, memfd creation, file deletion/GC.

### S4 Backup/restore, USB sync, LAN/relay transports and Recovery Kit files
- paths: `app/src/main/java/com/svaka/messenger/backup/*.kt`, `app/src/main/java/com/svaka/messenger/sync/*.kt`, `app/src/main/java/com/svaka/messenger/transport/*.kt`
- reached by: P1, P3, P5
- input: backup files, `.svsync` bundles, LAN/hotspot TLS connections and NSD records, WebRTC sync frames, SDP/ICE, peer certificates/cross-certs, Recovery Kit files.
- invariants:
  - I1 Backups are Argon2id (bounds checked before KDF) + StreamingAEAD; restore verifies header signature (when signer expected), full authenticated stream, per-record hashes/count, and stages everything before committing live rows. Enforced: `app/src/main/java/com/svaka/messenger/backup/BackupContainer.kt` `BackupContainer.verifyBackup`, `app/src/main/java/com/svaka/messenger/backup/BackupService.kt` `BackupService.StagingSink.commitRestore`.
  - I2 `.svsync` bundles enforce magic/flags/header lengths, envelope/record caps, bounded KDF parameters, passphrase AEAD, and digest-of-digests manifest verification. Enforced: `app/src/main/java/com/svaka/messenger/sync/UsbSyncBundle.kt` `UsbSyncBundle.read`, `UsbSyncBundle.validateSyncKdfBounds`.
  - I3 LAN TLS is TLS 1.3 only with exact SPKI pin verification plus roster-cross-certified mutual Ed25519 proof bound to nonces; self-asserted keys are rejected. Enforced: `app/src/main/java/com/svaka/messenger/transport/LanTlsTransport.kt` `LanTlsTransport`, `app/src/main/java/com/svaka/messenger/transport/TransportTls.kt` `PinnedSpkiTrustManager.checkServerTrusted`, `TransportCrossCert`.
  - I4 Recovery Kit opening verifies size/format, canonical CBOR fields, genesis/family binding, genesis-anchored recovery key, and private/public key consistency; incoming succession must verify signature and expected target. Enforced: `app/src/main/java/com/svaka/messenger/roster/RecoveryKit.kt` `RecoveryKitManager`.
  - I5 WebRTC sync data channel frames are bounded and buffered-amount capped. Enforced: `app/src/main/java/com/svaka/messenger/sync/WebRtcSyncNetEngine.kt` `WebRtcSyncNetEngine`.
- sinks: database/roster/vault restore, backup file output, LAN peer socket/trust, sync frame import.

### S5 Push / ntfy / UnifiedPush intake and notifications
- paths: `app/src/main/java/com/svaka/messenger/push/*.kt`, `app/src/main/java/com/svaka/messenger/notify/*.kt`
- reached by: P1, P2, P3
- input: UnifiedPush receiver intents (endpoint/registration/message), HTTP push body, RFC 8291 plaintext ticket bytes, endpoint URLs, notification payload.
- invariants:
  - I1 Push body decryption enforces fixed `rs=3072`/`BODY_LENGTH`/ticket caps; tickets are Ed25519-signed by an active roster origin, freshness-window checked, and consumed against the `seen_push_tickets` replay table in one DB transaction. Enforced: `app/src/main/java/com/svaka/messenger/push/PushCrypto.kt` `PushCrypto`, `app/src/main/java/com/svaka/messenger/push/PushTicket.kt` `PushTicketVerifier.verifyAndConsume`, `app/src/main/java/com/svaka/messenger/push/PushIntakeCoordinator.kt` `PushIntakeCoordinator.runAtomicTicketCheck`.
  - I2 Wake abuse is rate-limited by a fixed-window limiter. Enforced: `app/src/main/java/com/svaka/messenger/push/PushIntakeCoordinator.kt` `PushWakeRateLimiter`.
  - I3 Push sender accepts only HTTPS endpoints (loopback HTTP only in tests) and never puts text/names into push bodies; notification request codes and intents target the non-exported `LockGateTrampolineActivity`. Enforced: `app/src/main/java/com/svaka/messenger/push/WebPushSender.kt` `OkHttpPushSender.isAllowedEndpoint`, `app/src/main/java/com/svaka/messenger/notify/SvakaNotifications.kt` `LockGateTrampolineActivity`.
- sinks: WorkManager sync scheduling, incoming-call ring trigger, notification display.

### S6 Android components, IPC, calls and deep-link routing
- paths: `app/src/main/java/com/svaka/messenger/MainActivity.kt`, `app/src/main/java/com/svaka/messenger/calls/*.kt`, `app/src/main/java/com/svaka/messenger/ipc/*.kt`, `app/src/main/java/com/svaka/messenger/sync/SyncNetProcessService.kt`, `app/src/main/AndroidManifest.xml`, `app/src/main/res/xml/*.xml`
- reached by: P1, P3, P4, P6
- input: launcher/receiver intents and extras, Binder transactions to AIDL stubs, Telecom connection requests, call signaling/SDP/ICE payloads, DTLS fingerprints.
- invariants:
  - I1 `:calls`/`:syncnet` services are non-exported with signature permission and every Binder stub method first enforces caller UID == own UID, then length/transaction caps. Enforced: `app/src/main/java/com/svaka/messenger/ipc/IpcSecurity.kt` `IpcGate.enforceSelf`, `CallBinderStub`, `SyncNetBinderStub`, `app/src/main/AndroidManifest.xml` `<service>` declarations.
  - I2 `MainActivity` routes only allowlisted notification extras and refuses delivery to locked/uninitialized state; `SvakaConnectionService` is protected by `BIND_TELECOM_CONNECTION_SERVICE`. Enforced: `app/src/main/java/com/svaka/messenger/MainActivity.kt` `parseAllowlistedRoute`, `canDeliverExternalRoute`, `app/src/main/AndroidManifest.xml` `SvakaConnectionService`.
  - I3 Call sessions require host signature, admitted participant equality, and signal delivery checks; SDP must carry a SHA-256 DTLS fingerprint which is bound before applying remote SDP. Enforced: `app/src/main/java/com/svaka/messenger/calls/CallDomain.kt` `CallSessionDescriptor.verifyHostSignature`, `admitReceiver`, `checkSignalDelivery`, `app/src/main/java/com/svaka/messenger/calls/WebRtcCallProcessEngine.kt` `applyRemoteSdp`, `DtlsFingerprints.extractSha256FromSdp`.
  - I4 Backups are disabled, cleartext traffic is off, and only system trust anchors are trusted (no user CAs). Enforced: `app/src/main/AndroidManifest.xml` `application`, `app/src/main/res/xml/network_security_config.xml` `base-config`, `app/src/main/res/xml/data_extraction_rules.xml`.
- sinks: cross-process camera/mic/WebRTC control, call state, external navigation, network trust.

### S7 Lock, biometrics, Keystore and encrypted database
- paths: `app/src/main/java/com/svaka/messenger/security/*/*.kt`, `app/src/main/java/com/svaka/messenger/data/db/*.kt`
- reached by: P4, P5, P6
- input: biometric prompts, passphrases, lock/Panic Lock triggers, wrapped key blobs, Keystore aliases, attestation metadata, SQLCipher key material, Strict-mode staging frames.
- invariants:
  - I1 Panic lock/lock closes viewers, wipes RAM keys and (Strict) closes DB/session synchronously before publishing locked state; lock timeouts are bounded. Enforced: `app/src/main/java/com/svaka/messenger/security/lock/LockController.kt` `LockController.panicLock`, `wipeRamKeysAndCloseViewers`.
  - I2 Biometric vault keys require `AUTH_BIOMETRIC_STRONG` user authentication and unwrap failure maps to explicit invalidation; prompts use biometric-bound CryptoObject. Enforced: `app/src/main/java/com/svaka/messenger/security/biometric/VaultBiometricKeyManager.kt` `VaultBiometricKeyManager`, `BiometricVaultPromptController`.
  - I3 Device root keys reject software-level attestation, prefer StrongBox with allowed TEE fallback, and aliases are validated; DB/vault wrappers use Android Keystore AEAD and reject malformed lengths. Enforced: `app/src/main/java/com/svaka/messenger/security/keystore/DeviceRootKeyManager.kt` `generateRootKey`, `KeystoreDbKeyWrapper`, `KeystoreWrappedBytesStore`.
  - I4 SQLCipher uses a raw 32-byte non-zero key with `secure_delete`, `foreign_keys`, WAL and memory-security pragmas. Enforced: `app/src/main/java/com/svaka/messenger/data/db/SvakaDatabaseFactory.kt` `SvakaDatabaseFactory`.
  - I5 Strict-mode staging enforces frame/byte/segment caps and minimum free space before accepting envelopes. Enforced: `app/src/main/java/com/svaka/messenger/security/lock/StrictStagingStore.kt` `StrictStagingStore`.
- sinks: key generation/wrapping/deletion, DB key open, RAM secret lifetime, local encrypted staging files.

### S8 Native JNI / Rust MLS core
- paths: `rust/svaka-jni/src/*.rs`, `rust/svaka-core/src/*.rs`, `rust/fuzz/fuzz_targets/*.rs`, `app/src/main/java/com/svaka/messenger/nativebridge/*.kt`
- reached by: P1, P3
- input: byte arrays crossing JNI from untrusted wire/CBOR/MLS payloads, opcodes, handles, KDF parameters, memfd requests.
- invariants:
  - I1 Every JNI export is wrapped in `catch_unwind` and returns structured error codes instead of unwinding; input copies re-check length caps and never pin caller arrays. Enforced: `rust/svaka-jni/src/lib.rs` `panic_guard`, `copy_byte_array`, `rust/svaka-jni/src/mls.rs` `copy`.
  - I2 MLS request decoding caps argument sizes, rejects truncated/trailing request bytes, and dispatches only known handles/opcodes; KDF parameters are bounds-checked in core. Enforced: `rust/svaka-jni/src/mls.rs` `dispatch`, `rust/svaka-core/src/kdf.rs` `Argon2Params`.
  - I3 Fuzz harness covers snapshot reload, Welcome join, incoming processing and Argon2id inputs. Enforced: `rust/fuzz/fuzz_targets/fuzz_core_envelope.rs` `fuzz_target`.
- sinks: native memory allocation/copy, MLS engine state, KDF computation, memfd creation.

### S9 Build, release and dependency pipeline
- paths: `.github/workflows/*.yml`, `scripts/*.py`, `scripts/*.json`, `app/build.gradle.kts`, `build.gradle.kts`, `gradle/*.toml`, `rust/Cargo.toml`, `rust/Cargo.lock`, `rust/fuzz/Cargo.toml`, `app/src/main/assets/security/attestation/*.der`
- reached by: P7
- input: pushed commits/tags, workflow inputs/secrets, Gradle/Maven/Cargo dependencies, release APK, native `.so`, license metadata.
- invariants:
  - I1 Workflow actions are pinned by commit SHA, checkout uses `persist-credentials: false`, top-level token is `contents: read`, and only the release job escalates to `contents: write`; workflow is not `pull_request_target`. Enforced: `.github/workflows/android-release.yml` `release`, `permissions`.
  - I2 Release APK verification accepts exactly one signer matching the pinned `RELEASE_CERT_SHA256` and expected package/version/ABI; license gates reject non-allowlisted SPDX, MPL outside `hpke-rs*`, unexpected native exports, and non-16KB ELF alignment; SBOM/notices/MPL sources are generated. Enforced: `scripts/verify_release_apk.py` `verify_signature`, `verify_badging`, `scripts/ci_gates.py` `spdx_allowed`, `check_symbols_text`, `check_elf_bytes_16k`, `write_sbom`.
  - I3 Build scripts/packaging are not classified as a runtime surface beyond gate inputs; attestation roots shipped are the official Google DER roots under assets. Enforced: `app/src/main/assets/security/attestation/google-attestation-root-ec-p384.der`, `google-attestation-root-rsa.der`, `app/build.gradle.kts` `generateThirdPartyNotices`.
- sinks: published APK/release assets, SBOM/notices, CI git push/tag/release using repository token.

## Global invariants
- G1 Security-sensitive byte comparisons (MAC/HMAC/signature/hash/id equality) use constant-time `MessageDigest.isEqual` on the verification paths. Enforced: `app/src/main/java/com/svaka/messenger/enrollment/Bootstrap.kt` `BootstrapProof.verifyJoinerProof`, `app/src/main/java/com/svaka/messenger/roster/Authority.kt` `GovernanceVerifier`.
- G2 Every cryptographic/protocol payload limits lengths before allocation/copy and rejects non-canonical encodings; domain tags separate signed structures. Enforced: `app/src/main/java/com/svaka/messenger/wire/CanonicalCbor.kt` `CanonicalCbor`, `app/src/main/java/com/svaka/messenger/crypto/DomainTags.kt` `DomainTags`.
- G3 No plaintext vault/media file is written to app or external storage by design; viewers/renderers operate on encrypted streams or anonymous memfd. Enforced: `app/src/main/java/com/svaka/messenger/vault/pdf/PdfViewerSession.kt` `PdfViewerSession`, `app/src/main/java/com/svaka/messenger/vault/storage/LocalBlobStore.kt` `LocalBlobStore`.
- G4 Local Keystore/DB boundaries reject software keys, malformed wrappers and unknown scopes rather than degrading. Enforced: `app/src/main/java/com/svaka/messenger/security/keystore/DeviceRootKeyManager.kt` `generateRootKey`, `app/src/main/java/com/svaka/messenger/data/db/SvakaDatabaseFactory.kt` `SvakaDatabaseFactory`.
