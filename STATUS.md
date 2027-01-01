# SVAKA Implementation Status

Updated automatically during build. Workstream plan mirrors `productmap.md` Section 12.

- [x] W0.1 Git repository + ignore rules
- [ ] W0.2 Version catalog + Gradle wrapper + shell APK
- [ ] W0.3 Rust workspace (`svaka-core` + `svaka-jni`) + 16 KB ELF check
- [ ] W0.4 License / SBOM / symbol / 16 KB CI gate scripts with negative tests
- [ ] W0.5 SasWordListV1 (256 words, SHA-256 committed)
- [ ] W0.6 Shell app + release-minified arm64 APK
- [ ] W1 Proof A: OpenMLS JNI + storage + group lifecycle
- [ ] W1 Proof B: Staged MLS overlay atomic SQLite commit
- [ ] W1 Proof C: RFC 8291 push encoder + vector test
- [ ] W1 Proof D: WebRTC isolation / signalling baseline
- [ ] W1 Proof E: Tink streaming + encrypted media pipeline baseline
- [ ] W2 Lock, Keystore, vault crypto, Room/SQLCipher schema, blob store
- [ ] W3 Genesis, invites, attestation verifier, governance, recovery, KeyPackages
- [ ] W4 MLS messaging, chat features, FTS, search, outbox
- [ ] W5 LAN TLS, sync/relay, UnifiedPush, notifications, offline hotspot/sync bundles
- [ ] W6 Networked vault, versions, trash, GC, backups/restores
- [ ] W7 Calls service + WebRTC signalling/calling UI
- [ ] W8 Full Compose UI, Security Center, accessibility, offline guide
- [ ] W9 Tests/verification (host-passing scope documented)
- [ ] W10 Release documentation and verification report
