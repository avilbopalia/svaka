# SVAKA — Product Requirements, System Design & SDLC Plan (`productmap.md`)

> **Document status:** Master Software Development Life Cycle (SDLC) specification — requirements baseline, analysis, high-level design, low-level design, testing, deployment, release, and maintenance plan.
>
> **Current workspace state:** Implemented in this repository (Kotlin/Compose app, Room + SQLCipher persistence, proprietary Rust JNI bridge for OpenMLS, low-level WebRTC in isolated `:calls`/`:syncnet` processes, UnifiedPush/ntfy wake delivery). This file is the single maintained specification and status tracker (see Section 18); third-party notices are generated at build time and are not tracked here.
>
> **Target release:** **Single production release — Version `1.0.0` (`versionName = "1.0.0"`, `versionCode = 1`).**
> - No MVP release, no `0.x` phased rollout, and no staged feature releases to family.
> - Internal engineering workstreams (`W0`–`W9`, Section 12) are **build and verification sequencing only**. Family installation happens only after the complete feature set (`FF-01`–`FF-20`) and all non-functional requirements (`NFR-*`) pass verification and an independent security audit.
>
> **Application runtime scope:** Native Android (Kotlin + Jetpack Compose UI, Room + SQLCipher persistence, proprietary Rust JNI bridge for OpenMLS, low-level WebRTC in isolated processes, UnifiedPush/ntfy wake delivery). Closed-source proprietary application and bridge code.

---

## Table of Contents

1. [SDLC Governance, Scope & Conventions](#1-sdlc-governance-scope--conventions)
2. [Stakeholders, Personas & Use Cases](#2-stakeholders-personas--use-cases)
3. [Functional Requirements (`FF-01` – `FF-20`)](#3-functional-requirements-ff-01--ff-20)
4. [Non-Functional Requirements (`NFR`)](#4-non-functional-requirements-nfr)
5. [Requirements Analysis, Feasibility & Non-Goals](#5-requirements-analysis-feasibility--non-goals)
6. [System Analysis, Domain Model & Threat Analysis](#6-system-analysis-domain-model--threat-analysis)
7. [High-Level Design (HLD)](#7-high-level-design-hld)
8. [Low-Level Design (LLD)](#8-low-level-design-lld)
9. [Testing & Quality Assurance Plan](#9-testing--quality-assurance-plan)
10. [Deployment & Release Management Plan](#10-deployment--release-management-plan)
11. [Operations, Maintenance & Incident Response](#11-operations-maintenance--incident-response)
12. [SDLC Workstreams, Traceability & Release Governance](#12-sdlc-workstreams-traceability--release-governance)
13. [Risk Register & Mitigations](#13-risk-register--mitigations)
14. [Parameters Locked in Workstream W0](#14-parameters-locked-in-workstream-w0)
15. [Non-Negotiable Invariants & Definition of Done](#15-non-negotiable-invariants--definition-of-done)
16. [Glossary & Acronyms](#16-glossary--acronyms)
17. [Technical References](#17-technical-references)
18. [Implementation Status Snapshot (2027-01-01)](#18-implementation-status-snapshot-2027-01-01)

---

## 1. SDLC Governance, Scope & Conventions

### 1.1 SDLC methodology adapted to this project

The project follows a **requirements-driven V-model SDLC with continuous verification and an independent security audit gate**:

| SDLC stage | Planned outputs / artifacts (authored or maintained during implementation) | Exit criteria to leave stage |
|---|---|---|
| **1. Planning & Feasibility** | Product scope, Option B infrastructure model, license feasibility, risk register, device inventory | Stakeholder approval of Option B, closed-source licensing rules, and single-release v1.0.0 scope |
| **2. Requirements Engineering** | Stakeholder list, use cases (`UC-*`), functional requirements (`FF-*`), NFRs (`NFR-*`), acceptance criteria, traceability matrix | All requirements uniquely identified, testable, prioritized `Must` for v1.0.0, and baselined (no open requirement ambiguities) |
| **3. System Analysis** | Domain model, state machines, logical data model, STRIDE threat model, trust boundaries | Threat model review complete; every threat mapped to a control and a verification test |
| **4. High-Level Design (HLD)** | Process/module architecture, subsystem interfaces, protocol topology, deployment views, technology selection | Architecture review checklist passes (AS/DS separation, no owned runtime server, memory isolation, license rules) |
| **5. Low-Level Design (LLD)** | Kotlin/Rust module APIs, wire schemas, SQL DDL, state transitions, algorithms/pseudocode, error codes, IPC contracts | Each FF maps to concrete types/tables/algorithms; canonical byte and transaction rules unambiguous |
| **6. Implementation** | Kotlin modules, proprietary Rust bridge, resource files, unit tests | Code review + CI static/license/size gates pass |
| **7. Integration & System Verification** | Integrated developer test builds (never installed for real family data), integration/system test reports, crash-injection logs, benchmarks | 100% automated test pass; performance/battery/memory budgets measured against NFRs |
| **8. Security Audit & User Acceptance Testing (UAT)** | External audit report (under NDA), remediation evidence, UAT checklist execution on isolated QA family devices | Zero open Critical/High or security-invariant Medium findings; UAT 100% pass |
| **9. Release & Deployment** | Signed `arm64-v8a` release APK(s), SHA-256 manifest, SBOM, `THIRD_PARTY_NOTICES`, unmodified MPL source archives, private mapping/native symbol archive, installation runbook | Master v1.0.0 Release Gate (Section 15) signed off |
| **10. Operations & Maintenance** | Family incident runbooks, update cadence, Room/OpenMLS migration tests, dependency patch log | Ongoing maintenance per Section 11 |

### 1.2 Requirement language & identifiers

- [ ] **SHALL / MUST** = mandatory for v1.0.0 release; non-compliance blocks release.
- [ ] **SHOULD** = strong recommendation; deviation requires documented justification approved in requirements change control (no security/privacy SHOULD deviations permitted for v1.0.0).
- [ ] **MAY** = optional configuration choice exposed to the user inside the app (not missing implementation). All `FF-*` features themselves are mandatory implementations; `MAY` applies only to user-selectable modes.

Identifier scheme:

| Prefix | Meaning | Example |
|---|---|---|
| `UC-xx` | Use case | `UC-02` Invite and enroll a new device |
| `FF-xx` | Functional requirement group (mandatory in v1.0.0) | `FF-07` Group and 1:1 chat |
| `NFR-XXX-nn` | Non-functional requirement by quality category | `NFR-BAT-01` standby drain |
| `TC-XXX-nn` | Concrete test case / test suite | `TC-ENR-01` expired QR invite |
| `ADR-xx` | Architecture decision recorded in Section 5.3 | `ADR-03` OpenMLS over libsignal |

### 1.3 Change control

- [ ] **Pre-release (before v1.0.0):** Any change that removes an `FF`/`NFR` group, weakens a security invariant (Section 15), or alters wire protocols requires updating this file first (requirement → threat analysis → design → test mapping) before code changes.
- [ ] **Post-release (after v1.0.0):**
  - [ ] Wire formats, MLS ciphersuites, and signed record schemas are **append-only / version-tagged**. Never silently change the canonical byte layout of an already-signed structure.
  - [ ] New protocol fields use explicit optional tags or a new `protocolVersion`; receivers must reject unknown mandatory critical flags safely.

---

## 2. Stakeholders, Personas & Use Cases

### 2.1 Stakeholders

| ID | Stakeholder | Interests & responsibilities | System relationship |
|---|---|---|---|
| `STK-01` | **Founding Admin** | Creates family, controls invites, revocation, admin policy; bears recovery responsibility | First device root; manages co-admins, members, and devices |
| `STK-02` | **Co-Admins** | Share administrative load; provide quorum/failover capacity for admin operations | Hardware-backed delegated admin authority; demotable by authorized admin quorum |
| `STK-03` | **Family Members** (including non-technical adults, teens, elders) | Simple chat, calls, voice notes, shared vault; zero accounts/servers to manage | Enrolled via QR; manage own profile, privacy toggles, own devices; cannot invite others by default |
| `STK-04` | **Technical Maintainer (project owner)** | Builds, signs, audits, updates closed-source APKs; maintains offline signing keystore and release artifacts | Only person holding build/signing toolchain; never has cryptographic access to family messages |
| `STK-05` | **Independent Security Auditor** (external, under NDA) | Verifies protocol composition, attestation, state consistency, storage, and native bridge safety | Read-only build/source access under NDA on frozen candidate; no runtime backend access exists |
| `STK-06` | **External infrastructure providers** (public ntfy hosts, public STUN operators, optional family-chosen TURN host) | Provide push forwarding and NAT address discovery/relay under their own terms | Untrusted for confidentiality and availability; see metadata only |

### 2.2 Personas (design assumptions for UX and policy)

- [ ] **P1 — Non-technical family member:** Knows messaging apps; unfamiliar with keys, hashes, or NAT. Needs clear labels, large touch targets, explicit warning dialogs, and zero server setup. Default screens must not show raw crypto jargon.
- [ ] **P2 — Family admin (moderately technical or guided):** Comfortable scanning QRs and comparing words in person, but not a cryptographer. Needs explicit distinction between adding a new person vs adding a second phone to an existing person, plus safe revocation prompts.
- [ ] **P3 — Multi-device power user:** Carries a phone and keeps a tablet/second phone. Wants chats, personal vault, and settings consistent on all enrolled devices without cloning keys.
- [ ] **P4 — High-paranoia user (optional configuration):** Wants no message preview in notifications, receipts/typing off, Strict Mode DB lock, rapid Panic Lock, and manual encrypted USB backups.

### 2.3 Use cases (`UC-01` – `UC-16`)

Each use case maps to functional requirements (`FF-*`) and is verified by acceptance tests (`TC-*`, Section 9).

| ID & Name | Actors | Preconditions | Main success flow | Alternate / exception flows | Postconditions |
|---|---|---|---|---|---|
| **UC-01 Create family genesis offline** | Founding Admin (P2) | Fresh install on phone; unlocked Android device | 1. Select `Create new family`. 2. Enter local admin display name and family label. 3. Complete local biometric confirmation. 4. App generates Keystore Device Root Key, SQLCipher key, and signs Genesis document locally. 5. Display Genesis Fingerprint for record. | If hardware Keystore unavailable (non-AndroidKeystore or software failure) → block family creation with clear incompatibility message; never fall back silently to unprotected keys. Optional co-founder flow scans second founder’s local QR before genesis signing. | Family exists locally; admin device is sole/active founding admin; zero network traffic required. |
| **UC-02 Invite & enroll new member or additional device** | Admin (`STK-01/02`), Joiner (`STK-03`) | Admin active; joiner fresh install or not enrolled in this family; both within local Wi-Fi/hotspot reach or reachable bootstrap | 1. Admin chooses `Invite member` or `Add device for <Person>`. 2. Admin passes biometric prompt → QR shown (`FLAG_SECURE`, 5-min timer). 3. Joiner scans QR → validates signature/expiry/genesis hash → generates hardware key with attestation challenge, local vault keys, MLS KeyPackages, UP subscription; confirms fingerprint locally. 4. Joiner connects to QR-pinned TLS bootstrap and proves `inviteSecret`. 5. Admin verifies attestation locally. 6. Both verify SAS words and tap `Codes match`. 7. Admin commits roster + consumes nonce atomically and distributes signed roster. | QR expired → reject and offer admin generate new invite. SAS mismatch/cancel → nonce burned, no roster write. Attestation fails policy → block enrollment and show exact reason (software keystore, bad chain, revoked cert, wrong challenge). User adds fingerprint later → recovery passphrase flow (UC-10). | New `deviceId` active in roster bound to correct `memberId`; own MLS leaf added to relevant groups; push subscription shared inside secure channel only. |
| **UC-03 Send chat while online on LAN** | Sender, Recipient(s) | Both enrolled; same Wi-Fi / LAN reachable | 1. Sender composes text → app encrypts in MLS for conversation group → persists DB row, FTS entry, and outbox atomically. 2. Discovers/connects via NSD + pinned TLS 1.3 to reachable member devices. 3. Transfers envelopes → recipients process idempotently and send encrypted delivery acks. 4. Sender updates status to `Delivered`. | Offline recipient → envelope cached on reachable family relay or stays in sender outbox (`Waiting via family peer` / `Queued on this device`). | Exactly one visible message per device; honest delivery state. |
| **UC-04 Send chat while recipient is offline (peer-assisted relay)** | Sender, Online Family Relay Peer, Offline Recipient | Recipient device asleep/offline or unreachable; at least one other authorized family device online | 1. Sender MLS-encrypts envelope → wraps in signed `RelayEnvelope`. 2. Sends to reachable family relay peers (and queues locally). 3. Relay peers verify outer signature/quota/TTL and store exact ciphertext without decrypting for relay. 4. Sender coalesces UnifiedPush wake to target → target wakes and pulls missing envelopes from any reachable peer holding them via sequence reconciliation. | No relay peer reachable → message remains in sender outbox until future rendezvous or network callback. All relays full → sender retains outbox (relays withhold ack). | Recipient receives exact once; message never decrypted on push server or in transit. |
| **UC-05 Receive vault data while vault is locked** | Background Sync Engine, Recipient User (later) | Vault locked (Standard Mode); app or DB unlocked per Standard policy | 1. Push wakes app → MLS decrypts incoming file/DEK control message in RAM. 2. App immediately seals raw DEK to local public Vault Envelope Key via Tink `HybridEncrypt` and stores sealed envelope in SQLCipher. 3. Optional ciphertext blob downloads via byte ranges in background. 4. Raw DEK buffer zeroized. 5. Later user unlocks vault with fingerprint → private envelope key decrypted via `CryptoObject` → DEKs unwrapped in RAM → file opens. | Strict Mode enabled → app does not run MLS decrypt; outer E2EE ciphertext stages on disk; entire pipeline executes after next unlock. | No raw DEK ever stored on disk; locked vault receives files without weakening at-rest vault protection. |
| **UC-06 Edit & sync Personal Vault and Shared Vault** | Family Member(s) | Devices enrolled; vault unlocked for local editing | **Shared:** import file → encrypt once with fresh DEK into `.svblob` → distribute DEK/manifest in Family MLS group → peers download byte ranges and verify SHA-256. **Personal:** same flow inside member’s Self-Sync MLS group so only member’s devices receive DEKs. Concurrent edits create conflict branches for user resolution; versions and Trash retained per policy. | Offline peer syncs later → converges via version DAG; conflict branches never silently overwrite. Blob downloads interrupted → resume from contiguous byte interval. | Authorized devices converge; unauthorized scopes cannot decrypt DEKs. |
| **UC-07 Place and answer 1:1 call** | Caller, Callee | Both active members with active 1:1 MLS group | 1. Caller creates `callId`, SDP offer inside MLS 1:1 message + urgent UnifiedPush wake ticket (`TTL 30s`) → keeps ring-window foreground service. 2. Callee wakes, verifies ticket, reports incoming call via Telecom → user answers. 3. WebRTC in `:calls` negotiates ICE with STUN (and user TURN if configured) and DTLS-SRTP media → E2EE audio/video flows P2P. 4. Hangup disposes native resources and logs local encrypted call history only. | Push delayed → caller times out after ring window and marks missed/unreachable. NAT symmetric and no TURN → ICE fails with clear reason. GSM call interrupts → Telecom hold/pause flow. | No media plaintext on any third-party server; system `CallLog` untouched. |
| **UC-08 Hold small mesh group call inside a large family** | Host, Selected Participants | Family group has >4 members; host chooses subset within cap | 1. Host picks participants (`≤3` others for video total ≤4, or `≤5` others for audio total ≤6). 2. Host signs `CallSession` (random `callSessionId`, explicit admitted device list, expiry) sent in MLS. 3. Only admitted devices exchange MLS-carried SDP/ICE with `targetDeviceId` filters and DTLS fingerprint verification. 4. Concurrent small calls in same family stay isolated by `callSessionId`. | Another family member tries to send SDP with that `callSessionId` without being admitted → ignored/rejected. Participant count cap exceeded → UI blocks invite. | Mesh call includes only admitted participants; non-admitted family members cannot decrypt or inject media. |
| **UC-09 Revoke a lost phone (or remove a person)** | Admin | Lost phone’s `deviceId` known in roster; admin has own device | **Single device:** Admin → `Revoke this device` → biometric confirm → signed revocation record → sequencers commit MLS Remove of that leaf across Family group, applicable 1:1 groups, and its owner’s Self-Sync group → all remaining devices delete its push subscription from push targets. **Remove person:** `Remove person` → removes all leaves mapping to that `memberId` across all groups. | Revoked phone tries to connect with outer envelopes → origin transport key rejected by roster; MLS decrypt fails for new epochs. | Future messages, file keys, and epochs protected; old local data on revoked device acknowledged unrecoverable. |
| **UC-10 Recover access after biometric invalidation** | Locked-out Member | Keystore biometric key invalidated (e.g., fingerprint set changed) or biometric lockout; recovery passphrase previously set | 1. App detects `KeyPermanentlyInvalidatedException` and stops calling invalidated key. 2. User selects `Use recovery passphrase`. 3. Argon2id derives KEK (off main thread) → decrypts stored passphrase-wrapped Vault Envelope Private Key copy. 4. User generates new biometric Keystore AES key → re-wraps private envelope key under new key → unlocks vault. | Recovery passphrase forgotten and no other own device unlocked → local vault data on this phone cannot be unwrapped (by design); re-enroll device and pull Personal Vault from member’s other online device. | Vault access restored with new hardware key binding without plaintext exposure. |
| **UC-11 Perform local encrypted backup & restore onto replacement phone** | Member | Source device has app data and backup destination via SAF; user chooses strong backup passphrase | 1. User selects backup scope and destination USB/folder via SAF → enters passphrase → Argon2id + Tink `StreamingAead` writes encrypted stream with integrity trailer → post-write verify pass. 2. On replacement phone fresh install, user selects restore file → enters passphrase → verifies entire stream and hashes into staging before commit → re-seals DEKs to new device envelope public key → local data readable. 3. Admin approves replacement hardware device key in live family roster → new epochs/messages flow. | Wrong passphrase/corrupt backup → fail cleanly with zero partial overwrite of working DB. Restored roster snapshot older than current roster → never overrides newer revocations. | Local data recovered; new device hardware identity approved for future live sync. |
| **UC-12 Sync during total internet outage** | Two or more enrolled devices | Internet uplink disabled; devices physically nearby or USB cable/drive available | **Hotspot:** Device A starts LocalOnlyHotspot → shows Wi-Fi QR → others join via system Wi-Fi and run NSD → pinned TLS + MLS sequence sync with zero STUN/ntfy. **USB:** Device A exports `.svsync` bundle of pending outer-signed E2EE envelopes via SAF → carried to Device B → imported idempotently. | OEM hotspot blocks multicast → UI shows host local IP for manual address entry. Wrong bundle passphrase → rejected before parsing. | Offline messages/files synchronized using only local radios or physical media. |
| **UC-13 Trigger Panic Lock or Emergency Local Key Wipe** | Device User | App open or unlocked | **Panic Lock (one tap):** closes viewers/players/sockets, zeroizes RAM session keys/DEKs, locks vault (and DB in Strict Mode), replaces plaintext notifications → requires fingerprint/passphrase. **Local Key Wipe (destructive):** Settings → Security → `ERASE` typed + biometric → deletes SVAKA Keystore aliases first, then DB/blobs/files → fresh setup screen. | Wrong confirmation text or canceled biometric → no wipe occurs. | Panic Lock: data intact but locked. Wipe: local ciphertext cryptographically unreadable even with forensic access. |
| **UC-14 Handle lost all-admin scenario via Recovery Kit** | Remaining Family Members, User with offline Recovery Kit | All admin devices permanently lost; offline Family Recovery Kit + its passphrase available | 1. On a replacement/enrolled member phone, user opens `Admin recovery` and imports encrypted kit + enters passphrase. 2. App verifies Recovery Authority signature chain against genesis/policy → creates successor admin delegation for this phone’s hardware Keystore device key signed by Recovery Authority. 3. Broadcasts signed `ADMIN_RECOVERY_SUCCESSION` audit record to all active devices. 4. Existing devices validate genesis-bound Recovery Authority and update roster with prominent security alert; new admin assumes sequencer role with higher term. | Kit signature not anchored in genesis → rejected by all devices. Wrong passphrase → Argon2id tag fails. | Family governance restored without hidden backdoor; action is cryptographically signed and visible to every family device. |
| **UC-15 Enable offline privacy modes** | Privacy-focused Member | App unlocked | 1. User enables Strict App Lock, disables read receipts/typing globally or per chat, sets notification privacy to `Generic only`, enables disappearing messages timer. 2. Settings sync to user’s other own devices via Self-Sync group (notification device-local mute remains device-local). | User opens push diagnostics → notifications tested without exposing preview. | Privacy policies enforced locally and propagated only to own devices where appropriate. |
| **UC-16 Install, upgrade, or roll back application safely** | Maintainer, Family Member | Signed APK from trusted release location with matching signing cert; Android installer allows package source | 1. User verifies APK SHA-256 / cert digest via separate channel → installs via Android package installer. 2. Future upgrade installs over existing app preserving Keystore aliases and DB (Room tested migrations). 3. If migration check fails at startup → restore pre-migration internal snapshot or abort cleanly without destroying Keystore keys. | Signature mismatch → Android installer rejects automatically; user instructed never to uninstall to bypass signature mismatch (uninstall wipes data). | App version and signing identity remain consistent; user data survives upgrades. |

---

## 3. Functional Requirements (`FF-01` – `FF-20`)

Every `FF` group below is mandatory in v1.0.0 (`Must`). Statements use “The system shall…” convention.

### FF-01 — Local Family Genesis & No-Account Identity
The system **shall**:
- [ ] Allow family creation entirely offline on-device without account, email, phone number, SMS, server registration, or contacts permission.
- [ ] Generate non-exportable ECDSA P-256 Device Root Signing Keys inside Android Keystore (StrongBox preferred, TEE fallback only after local inspection confirms TEE/StrongBox security level).
- [ ] Generate a signed canonical Genesis Document containing `familyId` (random 128-bit), creation metadata, protocol version, initial family policy (role rules, quorum rules, sequencer priority), and founding admin hardware device public keys.
- [ ] Support optional **co-founder setup** of two hardware admin device keys at initial genesis creation via local signed QR exchange between two devices.
- [ ] Derive and display the canonical **Family Genesis Fingerprint** (`SHA-256` of canonical Genesis bytes) for out-of-band verification.

**Acceptance criteria:** Genesis creation succeeds in airplane mode; private key `getEncoded()` returns null or throws; genesis signature verifies against embedded founding key(s); all future delegations chain back to genesis keys.

### FF-02 — Invite-Only QR Enrollment & Hardware Attestation
The system **shall**:
- [ ] Provide two explicitly distinguished QR invite modes: `NEW_MEMBER` (fresh `memberId`, role `MEMBER` or `CO_ADMIN`) and `ADD_DEVICE_FOR_MEMBER` (existing `memberId`).
- [ ] Restrict invite creation to active admin/co-admin devices and require local biometric confirmation before displaying an invite QR.
- [ ] Generate single-use invites expiring in **5 minutes** containing `inviteId` (16B), `inviteSecret` (32B), genesis hash, mode, target/role, admin public key, one-time bootstrap public key, expiry, and fixed 64-byte ECDSA signature.
- [ ] Render QR black-on-white with adequate quiet zone, enable `FLAG_SECURE` on invite screen, and isolate countdown recomposition. Regenerating/canceling an invite burns the prior nonce.
- [ ] Camera QR scanner screen (`invite_scan`) shall provide a simple Torch toggle button (via CameraX `cameraControl.enableTorch`) when the device camera has a flash unit, with torch state observed lifecycle-aware and automatically switched off when leaving scanner/unbinding camera.
- [ ] Execute bootstrap enrollment over a QR-pinned TLS 1.3 channel with HMAC proofs derived from `inviteSecret` (no custom cipher suites; constant-time HMAC comparison).
- [ ] Require joiner to generate its own non-exportable hardware Device Root Key with challenge-bound attestation, local Vault Envelope KeyPair, OpenMLS KeyPackages, and UnifiedPush subscription, and authorize its local vault key via `BiometricPrompt.CryptoObject(Cipher)`.
- [ ] Perform local hardware key attestation verification on admin device (Google root anchors, chain signatures, CRL status/cached CRL age display, security level TEE/StrongBox, `verifiedBootState` policy display/warning, exact challenge, expiry).
- [ ] Display identical domain-separated **SAS ≥48 bits entropy** on both devices and require explicit user confirmation (`Codes match`); burn invite nonce on mismatch/cancel.
- [ ] Persist member, device, cross-cert, encrypted push subscription, delegation, and `inviteId = CONSUMED` in **one SQLCipher transaction**.

**Acceptance criteria:** Expired/replayed/forged/tampered-mode QR rejected without partial state; non-TEE or bad-attestation chain rejected or explicitly blocked by policy; SAS mismatch burns nonce; internet uplink disabled does not block enrollment over local Wi-Fi/hotspot.

### FF-03 — Biometric Unlock, Recovery Passphrase & Lock Modes
The system **shall**:
- [ ] Unlock biometric keys only via AndroidX `BiometricPrompt` with `CryptoObject(Cipher)` and `BIOMETRIC_STRONG` (optional device credential fallback policy if enabled by user and supported on device API level).
- [ ] Support configurable auto-lock (`30s`, `1m`, `2m`, `5m`, `15m`, `30m`, custom) driven by monotonic `SystemClock.elapsedRealtime()` while process runs and safe boot-aware expiry checks on restart, plus lock-on-background option.
- [ ] Support two selectable App Lock modes:
  - [ ] **Standard Mode (default):** SQLCipher DB key available to background Keystore policy so background push sync decrypts messages and delivers privacy-filtered notifications; vault private envelope key remains biometric-locked until vault unlock.
  - [ ] **Strict Mode:** App lock closes Room/SQLCipher handle and clears Rust in-memory decrypted state caches. Incoming outer already-MLS-encrypted envelopes write directly to app-private bounded **ciphertext staging files** (default cap 50 MB) **without MLS decryption**. On next unlock, staging imports transactionally through dedup ledger, verifies commit, and deletes staging files. If staging reaches cap, incoming connections are flow-closed **without delivery ack** so senders retain outbox items.
- [ ] Provide **Argon2id recovery passphrase** protecting a separate wrapped copy of the Vault Envelope Private Key, enabling re-wrap to a new biometric Keystore key after `KeyPermanentlyInvalidatedException` or lockout, plus a “Test recovery passphrase” action.

**Acceptance criteria:** Fingerprint-set change recovery succeeds via passphrase; wrong passphrase never unlocks; Strict staging full condition never drops unacknowledged sender messages; local timers unaffected by user moving system clock backward.

### FF-04 — Profiles, Device Labels, Safety Numbers & Key-Change Alerts
The system **shall**:
- [ ] Support signed member profile updates (`displayName`, optional encrypted avatar blob hash, monogram color) signed by an active device of that `memberId` and distributed inside MLS roster/profile messages.
- [ ] Support local-only member nickname overrides and per-device labels (e.g., `Mom’s Pixel`) stored encrypted locally.
- [ ] Display per-device audit metadata (`StrongBox`/`TEE` level, boot state, attestation date, CRL age, OS patch level) and last verified direct contact timestamp (never fake live online presence).
- [ ] Compute and verify:
  - [ ] Per-device key fingerprint (`SHA-256` of Keystore public key), and
  - [ ] **Member Safety Number** = `SHA-256` over canonical sorted list of active device public keys for `memberId` + `memberId` (changes whenever any device is added or removed).
- [ ] Support CameraX + ZXing in-app QR verification of peer safety numbers and persist local verification timestamp per verified key set.
- [ ] Raise persistent key-change/unverified-new-device banners in affected conversations and Family tab until reviewed and explicitly acknowledged; never auto-clear on app restart.

### FF-05 — Co-Admins, Role Delegations, Quorum & Admin Succession
The system **shall**:
- [ ] Support promotion of an existing member to co-admin and demotion of a co-admin to regular member without removing their chat membership, each backed by signed admin delegation records chained to founding admin keys.
- [ ] Support configurable **M-of-N admin quorum policy** for high-impact actions (removing/demoting another admin, changing quorum policy, modifying root governance policy). Default routine invites/single-device revocations allow 1 active admin; critical governance changes require configured quorum (recommend 2 admin signatures once ≥2 admins exist).
- [ ] Support **Family Recovery Kit** generation and management:
  - [ ] Generate a software **Family Recovery Authority Key** (ECDSA P-256) during optional guided setup; private key encrypted under Argon2id Recovery Kit Passphrase and cross-signed into genesis or an admin-quorum-signed root policy record so all devices can verify its authority offline.
  - [ ] Export encrypted kit file via SAF and/or offline recovery code string for print/sealed storage. The app never stores plaintext Recovery Authority private key on the phone after export (keeps only verification metadata).
  - [ ] Perform **Admin Succession Recovery** when all admin devices are lost: import kit + passphrase → create successor admin delegation for new phone’s hardware Keystore key signed by Recovery Authority → broadcast signed `ADMIN_RECOVERY_SUCCESSION` audit event to all active devices.
  - [ ] All active devices must verify kit signature against genesis/policy before accepting succession and display persistent security alert until user reviews the change. UI clearly documents that anyone possessing kit + passphrase can initiate this visible succession.

### FF-06 — Multi-Device Enrollment, Revocation, Self-Leave & Local Wipe
The system **shall**:
- [ ] Enroll multiple phones/tablets per `memberId` via admin `ADD_DEVICE_FOR_MEMBER` invites, each with distinct MLS leaf and push subscription.
- [ ] Execute **Revoke single device (`deviceId`)**: signed revocation record + MLS Remove of that leaf across Family group, all 1:1 groups containing it, and its owner’s Self-Sync group; remove its push subscription from all remaining devices’ push target tables; reject its outer transport signatures.
- [ ] Execute **Remove person (`memberId`)**: signed member removal + Remove **all** leaves mapping to that `memberId` across Family group and all relevant 1:1 groups; remove all push subscriptions of those devices.
- [ ] Support **voluntary self-leave**: local biometric confirmation → signed self-removal requests accepted by sequencers for only the requesting member’s own leaves (`memberId` self-leave removes all own leaves; optional leave-this-device-only removes just one leaf) → stops sharing push subscription with peers.
- [ ] Support **Emergency Local Key Wipe** (`FF-18`) and **demotion of admin role without device revocation** (`FF-05`) as separate operations.

**Acceptance criteria:** Revoking one phone never breaks other phones of the same person; Remove person never leaves a secondary tablet enrolled in an MLS tree; revoked devices cannot decrypt new epochs or receive new DEKs.

### FF-07 — Family Group Chat & Private Multi-Device 1:1 Chat
The system **shall**:
- [ ] Provide a **Family Group MLS group** containing all active device leaves of all active members, supporting 10+ human members and 20–40+ device leaves.
- [ ] Provide **1:1 Conversation MLS groups** per pair of human `memberId`s containing **all active device leaves of both members** so messages reach all current phones/tablets of sender and recipient while remaining private from other family members.
- [ ] Support Unicode/emoji/multiline text with enforced maximum of **16,000 characters** per text message (oversized content sent as file attachment), and `replyTo` quotes (`replyToMsgId` + bounded sanitized snippet inside MLS plaintext).
- [ ] Render URLs as non-auto-fetched text links; tapping a URL **shall** show a confirmation dialog containing the exact parsed host name before launching external browser.
- [ ] Order messages deterministically locally using causal/Lamport references + local receive time (sender timestamps informational only), with day separators and local pagination via Room Paging 3 inside SQLCipher.
- [ ] Provide Group Info screen showing participants collapsed by `memberId` (with device counts), roles, verification state, and **Group View Verification Code** derived from current MLS epoch authenticator + applied roster version for in-person cross-checking.

### FF-08 — Offline Outbox, Retry, Delivery Receipts & Sync Controls
The system **shall**:
- [ ] Persist outbound delivery items in an encrypted SQLCipher `outbox` table atomically with message creation, and retry using network connectivity callbacks + bounded exponential backoff with jitter (no tight timer loops).
- [ ] Display a local queue view with retry reason and **Cancel pending** only for items not yet handed off/delivered (never claim to unsend an already delivered message — offer best-effort delete tombstone instead).
- [ ] Track and display truthful delivery states only:
  - [ ] `Queued on this device` (sender local outbox only)
  - [ ] `Waiting via family peer` (cached by intermediary family relay, target device ack not received)
  - [ ] `Delivered to <Person>` (encrypted delivery ack received from at least one active target device; detail view can show `Delivered to X of Y devices` per privacy setting)
  - [ ] `Seen` (only when read receipts enabled and target read ack received)
- [ ] Provide manual **“Sync now”** action at Chats header and per-conversation menu, plus last successful sync timestamp.

### FF-09 — Message Deletion & Disappearing Messages (Best-Effort Honest)
The system **shall**:
- [ ] Support **Delete for me** on this device: delete message row, quoted text, FTS index row, and dereference non-saved attachments in one transaction (no remote signal by default).
- [ ] Support **Delete for everyone** (best-effort): emit signed MLS deletion tombstone referencing target `msgId`; compliant peers delete body/FTS locally and show `Message deleted by <Name>`. UI must label this as best-effort (cannot erase screenshots/copies or offline devices before sync).
- [ ] Support **per-chat disappearing message timers**: `Off`, `5 min`, `1 hour`, `24 hours`, `7 days` synchronized via encrypted signed chat-setting messages.
  - [ ] Sender embeds absolute `expiresAt` timestamp inside encrypted message envelope.
  - [ ] While running, deletion scheduled via monotonic delay; across restarts compute remaining wall-clock delay clamped so backward clock changes cannot extend lifetime beyond a bounded skew window (e.g., max 5 minutes tolerance; devices apply local delete immediately if expired at open).
  - [ ] On expiry, delete body/FTS/quotes/unreferenced non-vault-saved attachments and cancel corresponding notifications.
  - [ ] Explicit `Save to Vault` persists a separate vault manifest reference and notifies user that vault copy is exempt from chat timer.
  - [ ] Display plain best-effort limitation warning before first enable per chat.

### FF-10 — Voice Notes Recording & Playback
The system **shall**:
- [ ] Record voice notes in-app with runtime microphone permission and visible foreground recording UI: start, pause/resume, cancel (discard without send), stop-to-preview before send.
- [ ] Display recording duration and simple audio level indicator, handle audio focus interruptions and Bluetooth microphone routing, and never continue recording silently in background.
- [ ] Encode audio using verified Android `MediaCodec`/AAC-LC (or Opus if verified universally decodable across family devices in W0 — choose one baseline codec profile in W0) and stream-encrypt via Tink `StreamingAead` into an immutable `.svblob` with fresh 256-bit DEK delivered in MLS `VoiceNote` payload. Temporary encoder staging must stay app-private and be deleted/encrypted before completion.
- [ ] Play via **Media3 ExoPlayer** custom decrypting `DataSource` with seek bar, duration, `1× / 1.5× / 2×` speed control, headphone/Bluetooth routing, and audio-focus pause; stop playback and release decrypted stream resources on vault/app lock.

### FF-11 — Chat File, Image & Media Sharing
The system **shall**:
- [ ] Import arbitrary files via Android SAF (`ACTION_OPEN_DOCUMENT` multi-select) and optionally offer zero-permission **Android Photo Picker** (`ActivityResultContracts.PickVisualMedia` / `PickMultipleVisualMedia` capped to a safe selection count) for user-picked photos/videos; never request broad `READ_EXTERNAL_STORAGE` or `READ_MEDIA_*` permissions. Show filename/size before encryption and encrypt once per immutable version with fresh random DEK + Tink `StreamingAead` into `.svblob`.
- [ ] Distribute attachment DEK and encrypted manifest inside the conversation MLS group (`AttachmentKey` control record); transfer large bytes by resumable byte ranges with progress, pause, resume, and cancel.
- [ ] Render thumbnails from decrypt-on-demand streams and store only **encrypted thumbnails** on disk; if Coil is used, disable plaintext disk caching; downsample bitmaps safely before decode.
- [ ] Provide configurable auto-download rules: global/per-chat Wi-Fi-only auto-download of small images below threshold (default on Wi-Fi ≤2 MB, off cellular; manual download default on cellular and files >5 MB).
- [ ] Support `Save chat attachment to Vault` which links existing immutable ciphertext blob via reference count (no plaintext copy and no duplicate blob storage) and distributes vault manifest in Family Vault (or Personal Vault if chosen by user — for Personal Vault, create fresh Personal Vault manifest and re-wrap/share DEK inside Self-Sync group rather than leaking Personal scope into Family scope).

### FF-12 — Family Shared Vault & Personal Vault
The system **shall** provide two vault scopes:
1. **Family Shared Vault:** accessible to all active family members; DEKs and manifests distributed in Family MLS group.
2. **Personal Vault:** accessible **only to one human member’s enrolled devices**; DEKs and manifests distributed exclusively in that member’s Self-Sync MLS group.

Each vault scope **shall** support:
- [ ] Import via SAF; create/rename/move/delete folders (encrypted normalized logical path strings, never filesystem paths); tags; favorite/pin items.
- [ ] Local metadata search (filename, folder, tag, MIME category) — never a plaintext full-content search index on disk.
- [ ] Sorting by name, date, size, type; flat list or flat grid toggle using `Graphite` hairline layout.
- [ ] **Version history:** list prior versions (author device, date, size), open older version after unlock, and **Restore older version** by creating a new version node pointing to prior content (immutable history).
- [ ] **Conflict handling:** concurrent versions branching from same `parentVersionHash` retained as separate branches with comparison view and explicit resolution action (no silent last-write-wins overwrite).
- [ ] **Trash / soft-delete:** signed tombstones with configurable retention (default 7 days, options 1–30 days), restore-before-purge, and purge propagation; ciphertext GC performed only via verified reference counting (`FF-14`).
- [ ] Internal viewers (images with user-controlled zoom, PDF via seekable RAM/managed stream source, AV via Media3 stream source), no plaintext temp files on disk, encrypted thumbnails cleared on lock/cache clear, and explicit `Export decrypted copy` via SAF with warning and biometric confirmation.
- [ ] **Audience-expansion consent:** before distributing a DEK to a larger audience than the file’s original conversation (e.g., saving a file received in a private 1:1 chat or Personal Vault into the **Family Shared Vault**, which distributes its DEK inside the Family MLS group), the system **shall** show an explicit confirmation dialog naming the expanded audience (`This file came from a private chat with Bob. Saving to Family Vault shares it with all N family members.`) and require biometric confirmation. It shall never distribute a file’s DEK to a group outside its original authorized scope without that confirmation.

### FF-13 — Self-Sync MLS Groups for Personal Settings & Multi-Device State
The system **shall** maintain a **Self-Sync MLS group** per `memberId` containing **only active device leaves of that member** and use it to sync privately across that member’s devices:
- [ ] Personal Vault DEKs and manifests (`FF-12`).
- [ ] User preferences selected for sync: theme accent choice, UI list/grid preference, notification privacy level, default read-receipt/typing preference, preferred disappearing timer default, default auto-lock preference (if user opts to sync lock preference).
- [ ] Local member nickname preferences where marked syncable.

It **shall not** sync device-specific OS state (permission grants, device notification channel IDs, biometric Keystore keys, hardware key material). Membership policy for a Self-Sync group **shall** require every leaf’s `deviceId` map to the same `memberId` with valid family roster authorization; any device revocation removes that leaf from Self-Sync group as well.

### FF-14 — Local Search, History Backfill & Storage Management
The system **shall**:
- [ ] Provide local full-text search over message text and sender names inside SQLCipher (FTS5 if compiled in chosen SQLCipher build — verified in W0 — else FTS4), plus vault filename/folder/tag search:
  - [ ] Accessible only after user app unlock.
  - [ ] Filterable by conversation, member, and date range; tap result jumps to message context.
  - [ ] Atomically removes index entries on disappearing purge or Delete-for-me.
- [ ] Support **opt-in history backfill from own existing device(s)**:
  - [ ] Requires local biometric confirmation on new device and explicit approval on source device.
  - [ ] Range selection: `Last 7 days`, `Last 30 days`, `All local messages`, per conversation or all shared conversations.
  - [ ] Chunked MLS `HISTORY_BACKFILL` records carrying original `msgId` and original metadata; receiver deduplicates by original `msgId` (`INSERT OR IGNORE` / conflict check that identical IDs never carry conflicting bodies — if collision with different content, store conflict log and ignore forged duplicate). Progress bar, pause/resume, cancel; attachment ciphertext downloads remain lazy/resumable on demand.
- [ ] Provide a **Storage Manager** screen showing real local usage of `SQLCipher DB`, `Ciphertext blobs`, `Relay cache`, `Outbox/staging`, and `Encrypted thumbnails`, with safe actions:
  - [ ] Clear encrypted thumbnail cache,
  - [ ] Purge expired relay items,
  - [ ] Reference-counted orphan blob cleanup (only zero-ref blobs outside grace period and with no active transfer),
  - [ ] Per-conversation storage breakdown.

### FF-15 — Privacy Toggles & Notification Controls
The system **shall**:
- [ ] Provide global defaults and per-chat overrides for **read receipts (default Off)**, **typing indicators (default Off; throttled ≤1 encrypted signal per 2s and auto-expire ≤5s)**, and **delivery detail level** (`Summary` vs `Per-device count`, local rendering preference).
- [ ] Provide notification privacy levels globally and per-chat:
  - [ ] `Full preview` (local decrypted sender + text),
  - [ ] `Sender only`,
  - [ ] `Generic only` (`New activity in SVAKA`).
- [ ] Implement Android notification channels (`Messages`, `Calls`, `Vault & storage`, `Security & key alerts`), handle `POST_NOTIFICATIONS` permission denial gracefully, and support per-chat local mute (silences notification without stopping sync).
- [ ] Set lock-screen visibility to `PRIVATE`/`SECRET` by default unless user explicitly selects public visibility; build `MessagingStyle` notifications only from locally decrypted data (never from push payload), use `PendingIntent.FLAG_IMMUTABLE`, and route taps through app lock/unlock.

### FF-16 — Encrypted Local Backups, Restore & Recovery Kits
The system **shall**:
- [ ] Export user-selected scopes via SAF to USB/SD/user folder: Personal settings/Self-Sync data, Personal Vault, local Shared Vault copy, message history (all or selected chats), roster/delegation snapshot.
- [ ] Encrypt backups with **Argon2id** (bounded parameters) + **Tink `StreamingAead`** under user-chosen strong passphrase, with canonical record framing, explicit KDF parameter bounds on restore to prevent malicious-OOM headers, and authenticated integrity trailer/hashes. Include post-write verification pass and progress/cancel with staging cleanup.
- [ ] Provide optional local reminder notifications for backup hygiene (no automatic cloud backup).
- [ ] Support **restore** onto fresh install or replacement phone:
  - [ ] Verify passphrase, authentication tags, and record hashes **before** committing to live DB (restore into staging tables/temp blob directory and atomically swap/commit).
  - [ ] Re-seal restored DEKs to the new device’s freshly generated `VaultEnvelopePublicKey` and Keystore/biometric keys.
  - [ ] Treat restored roster only as historical snapshot — **never** overwrite newer revocation state; new hardware device key still requires live admin approval to receive future MLS epochs.

### FF-17 — Offline Emergency Hotspot Sync & USB Sync Bundles
The system **shall**:
- [ ] Provide **Offline LocalOnlyHotspot mode** for enrolled devices with zero internet:
  - [ ] Host starts `WifiManager.startLocalOnlyHotspot()` (or uses existing internet-less local Wi-Fi) and displays standard Wi-Fi join QR (`WIFI:T:WPA;...`) protected by `FLAG_SECURE`.
  - [ ] Peers join via system Wi-Fi and connect using NSD discovery plus manual host IP fallback (for OEM multicast restrictions).
  - [ ] Sync runs over mutually authenticated pinned TLS 1.3 + MLS sequence reconciliation and optional file transfer toggle (default on for local hotspot since it consumes no cellular data).
  - [ ] Auto-stops hotspot after configurable idle timeout (default 15 minutes) or on user exit.
- [ ] Provide **offline encrypted `.svsync` USB sync bundles**:
  - [ ] Export selected pending outer-signed `RelayEnvelope`s via SAF with optional additional passphrase-based Tink `StreamingAead` wrapper (Argon2id).
  - [ ] Import on another enrolled device with outer signature, active roster, quota, and dedup checks — never double-decrypt already-processed MLS ciphertext.

### FF-18 — Panic Lock, Emergency Local Key Wipe & Security Posture Alerts
The system **shall**:
- [ ] Provide a one-tap **Panic Lock** icon in top bar (and lock screen) that immediately closes viewers/players/open file handles, zeroizes RAM session keys/DEKs best-effort, locks vault keys (and closes SQLCipher DB in Strict Mode), dismisses or sanitizes active notifications, and closes interactive viewer network streams.
- [ ] Support lock-on-screen-off and lock-on-background policy toggles.
- [ ] Provide **Emergency Local Key Wipe** requiring typed `ERASE` + biometric (or recovery passphrase if biometric key invalid) that deletes SVAKA-owned Keystore aliases **first** (cryptographic erasure of wrapped keys) then deletes databases, blobs, staging, caches, and preferences, restarting to fresh setup screen.
- [ ] Display advisory banners for attestation/boot issues, revoked-root-policy changes, CRL staleness, or disabled push distributor — never claim advisory root checks are unbypassable proof of safety.

### FF-19 — 1:1 Audio/Video Calls & Small Mesh Group Calls
The system **shall** provide full 1:1 and small mesh group calling as specified in detail in Section 8.10 and Section 7:

- [ ] **1:1 calls:** audio and video P2P WebRTC DTLS-SRTP media, SDP/ICE inside MLS 1:1 group, urgent UnifiedPush ring ticket, caller ring-window service, self-managed `ConnectionService`/Core-Telecom + `CallStyle` incoming UI, mute, speaker/earpiece/Bluetooth routing, hold/resume via Telecom, camera on/off (actual capture stop/release on off), front/rear switch, mid-call switch video→audio-only, ICE restart on Wi-Fi↔cellular transitions, GSM interruption handling, real-time quality label from WebRTC stats, truthful `Direct P2P` vs `Via relay` encryption labels, and local SQLCipher-only call history **never written to Android `CallLog`**.
- [ ] **Small mesh group calls:** ad-hoc calls started from Family group or member picker with hard total-participant caps enforced in protocol and UI:
  - [ ] **Video mesh: ≤4 total participants** (host + up to 3).
  - [ ] **Audio mesh: ≤6 total participants** (host + up to 5; UI warns above 4).
  - [ ] Signed `CallSession` admission descriptor (`callSessionId`, host, explicit `participantDeviceIds` list, mode, join window expiry, signature) carried in MLS so concurrent small calls in a 10+ member family remain isolated and non-invited members cannot inject media/signaling.
  - [ ] Per-participant mute state synchronization, name/mic/camera status rows, low-rate (≤4 Hz) speaking indicator, `Leave call` and host-only `End call for everyone`.

### FF-20 — Security Center, Diagnostics, Notices & Offline Help
The system **shall**:
- [ ] Provide a **Security Center** screen displaying real local security posture:
  - [ ] Hardware Keystore level, boot state, last attestation verification and CRL age, biometric key and recovery-passphrase status, App Lock mode and auto-lock timer,
  - [ ] Family admins and active quorum policy, current roster version, unverified devices/key-change flags, and an append-only local **Security Audit Event Log** (device added/revoked, admin promotion/demotion, invites failed, admin recovery succession, local wipe events) signed by originating device keys where applicable.
- [ ] Provide **user-triggered diagnostics only** (zero background self-test loops):
  - [ ] `Run connectivity check` button → tests NSD discovery, local socket bind/connect, public STUN round-trip, and displays last P2P ICE outcome category and failure reason.
  - [ ] `Test push wake` button → app sends a signed self-test push ticket encrypted via RFC 8291 to **its own** push endpoint and measures end-to-end round-trip time.
  - [ ] Buttons to open system battery settings for SVAKA and for the UnifiedPush distributor app.
- [ ] Bundle an **offline plain-language guide** inside the app covering invites/SAS, device vs person removal, lock modes, vault backup, lost-phone steps, recovery kit trust model, disappearing/delete best-effort limits, offline hotspot/USB sync, and threat model limits — all externalized strings.
- [ ] Bundle and display **`THIRD_PARTY_NOTICES`** offline in `Settings → About → Open-source licenses`.

---

## 4. Non-Functional Requirements (`NFR`)

All NFRs apply to **release builds** (R8-minified, pinned dependencies, signed release configuration) on physical target family devices unless explicitly stated otherwise. Items labeled **Must** are hard pass/fail gates with no waiver; **Target** metrics must be measured and met on reference family devices (any measurement methodology adjustment documented before release, never relaxed to hide failure).

#### NFR-SEC — Security & Cryptography

- [ ] **NFR-SEC-01** — Standard MLS engine. **Target:** Uses unmodified upstream OpenMLS (`0.10.x` locked via `Cargo.lock`); zero custom ratchets or custom MLS extensions. **Verify:** Upstream checksum/diff check + code review
- [ ] **NFR-SEC-02** — Ciphersuite policy. **Target:** One IANA RFC 9420 AES-256 suite locked (`MLS_256_DHKEMP384_AES256GCM_SHA384_P384` candidate or benchmarked alternative); draft/provisional PQ suites disabled; capabilities pin prevents downgrade. **Verify:** OpenMLS capability inspection test
- [ ] **NFR-SEC-03** — Forward secrecy & PCS. **Target:** `maximum_past_epochs` bounded and tested; removal and update commits advance epochs; OpenMLS consumed-key deletion enabled. **Verify:** Key-schedule/state store tests
- [ ] **NFR-SEC-04** — Non-exportable hardware keys. **Target:** Device Root Keys and Biometric Vault AES Keys generated non-exportably in Android Keystore; StrongBox preferred, TEE fallback verified. **Verify:** Instrumented test asserts `PrivateKey.getEncoded() == null` / SecretKey non-exportable
- [ ] **NFR-SEC-05** — Biometric cryptographic binding. **Target:** Vault private envelope unwrap uses `BiometricPrompt.CryptoObject(Cipher)` with `BIOMETRIC_STRONG`; no callback-only decrypt path exists. **Verify:** Static review + callback-hook instrumentation test proves `Cipher.doFinal` fails without hardware auth token
- [ ] **NFR-SEC-06** — Attestation verification. **Target:** Verifies official Google roots, chain signatures, CRL status/freshness, security level, challenge, expiry; shows boot state honestly. **Verify:** Negative vector suite: wrong root, bad chain sig, CRL-revoked serial, software level, wrong challenge all rejected
- [ ] **NFR-SEC-07** — Identifier policy. **Target:** No IMEI, serial, MAC, phone number usage; `ANDROID_ID` never an auth factor. **Verify:** Manifest permission audit + source scan
- [ ] **NFR-SEC-08** — AEAD integrity. **Target:** All file/blob/DEK/backup/push payloads authenticated; single-bit tamper or truncation rejected. **Verify:** Deterministic tamper unit tests
- [ ] **NFR-SEC-09** — Locked-vault zero raw DEK. **Target:** While vault locked, raw DEK byte pattern never appears in SQLCipher tables, `.svblob` headers, logs, staging, or shared preferences. **Verify:** Automated locked-intake test scans raw database dump files for known random test DEK pattern (must find zero matches outside test harness memory)
- [ ] **NFR-SEC-10** — Zero persistent plaintext files. **Target:** Viewing, voice playback, PDF rendering, and exports leave zero plaintext temp files on flash/shared storage after close/lock. **Verify:** Filesystem snapshot diff before/during/after open+lock cycle
- [ ] **NFR-SEC-11** — Staged MLS transaction atomicity. **Target:** Policy-failing MLS commits cause **zero** state change in DB or Rust cache; state changes and message/outbox/FTS rows commit atomically under CAS version. **Verify:** Fault-injection crash matrix (Section 9) ≥10,000 runs with zero divergence
- [ ] **NFR-SEC-12** — IPC isolation. **Target:** Binder services for `:calls` / `:syncnet` are non-exported and verify `Binder.getCallingUid() == Process.myUid()` **inside active AIDL methods only** (never in `onBind`, never using `checkCallingOrSelfPermission`, never after `clearCallingIdentity()`), plus manifest signature permission, and never accept blob byte payloads over Binder. **Verify:** Static manifest check + cross-UID test app rejection test; IPC payload size cap test (<512 KB)

#### NFR-PRV — Privacy & Data Minimization

- [ ] **NFR-SEC-13** — Secrets excluded from OS-saved state Bundles. **Target:** Passphrases, recovery codes, SAS words, DEKs, private keys, message bodies, decrypted filenames, and vault plaintext never appear in `rememberSaveable`, `SavedStateHandle`, `onSaveInstanceState` Bundles, or `ClipData` without sensitive flag; saved-state restoration of any composition returns vault/app lock state to locked. **Verify:** `ActivityScenario.recreate()`, `StateRestorationTester` (scoped strictly to `rememberSaveable`), and real process-kill instrumentation Bundle inspection test.
- [ ] **NFR-SEC-14** — Constant-time MAC comparison. **Target:** All HMAC/MAC/tag comparisons use `MessageDigest.isEqual` (Kotlin/JVM) or `subtle::ConstantTimeEq` (`ct_eq`) in Rust — zero `==`/`contentEquals`/`memcmp` on MACs. **Verify:** source lint rule + constant-time bytecode/asm review on release optimization levels.
- [ ] **NFR-PRV-01** — No tracking/ads/auto-crash SDKs. **Target:** Zero Firebase Analytics, Crashlytics auto-upload, Advertising ID, Meta, Sentry auto-upload, or third-party telemetry in release APK. **Verify:** Dependency tree audit + DEX package scan + runtime network capture
- [ ] **NFR-PRV-02** — Backup exclusion. **Target:** `allowBackup=false` and `dataExtractionRules` exclude all data from Android cloud backup and uncontrolled transfer. **Verify:** `bmgr` / device transfer tests extract zero SVAKA files
- [ ] **NFR-PRV-03** — Local-only logs. **Target:** No automatic network log/crash upload; diagnostic export is manual, user-previewable, redacted, and opt-in per export. **Verify:** Network capture during induced test crashes → zero log uploads
- [ ] **NFR-PRV-04** — Push body privacy. **Target:** Push bodies are RFC 8291 `aes128gcm` ciphertext of fixed record size (Section 8.3) and inner tickets contain no plaintext body/filename/display name. **Verify:** Capture POST body at controlled test ntfy → constant size, no plaintext substrings
- [ ] **NFR-PRV-05** — Google Play Services independence. **Target:** Messaging, vault, enrollment, LAN, calls, and UnifiedPush/ntfy run without GMS installed/enabled. **Verify:** Test with Play Services disabled and on GMS-free test build environment
- [ ] **NFR-PRV-06** — No system call log writes. **Target:** Zero entries written to `CallLog.Calls` for SVAKA calls. **Verify:** Test reader with READ_CALL_LOG queries system provider after calls
- [ ] **NFR-PRV-07** — mDNS privacy. **Target:** NSD instance names/TXT fields carry no member names, `memberId`, family label, or group IDs. **Verify:** Wireshark/tcpdump capture of multicast DNS packets
- [ ] **NFR-PRV-08** — Privacy defaults. **Target:** Read receipts Off, typing Off, notification preview non-public default, no auto link preview, relay file seeding off by default. **Verify:** Fresh-install assertion tests

#### NFR-LIC — Closed-Source & License Compliance

- [ ] **NFR-LIC-01** — Copyleft-free tree. **Target:** Zero GPL/LGPL/AGPL/SSPL transitive dependencies in resolved Cargo or Gradle graphs (approved MPL-2.0 list only). **Verify:** `cargo-deny check licenses` and Gradle license gate fail CI on injected test violation
- [ ] **NFR-LIC-02** — Unmodified MPL crates. **Target:** All `hpke-rs*` crates byte-identical to published upstream `.crate` archives. **Verify:** Automated script compares extracted sources against `.crate` SHA-256
- [ ] **NFR-LIC-03** — Notices included. **Target:** `THIRD_PARTY_NOTICES` + full license texts present in APK assets/offline screen and release folder. **Verify:** Automated asset check + manual UI verification offline
- [ ] **NFR-LIC-04** — MPL source availability. **Target:** Exact unmodified upstream source archives with SHA-256 and upstream URLs ship alongside every release APK. **Verify:** Release gate script refuses publish if archives missing/hash mismatch
- [ ] **NFR-LIC-05** — SBOM & checksums. **Target:** CycloneDX SBOM for Rust and Android generated; Gradle dependency verification metadata committed; Cargo `--locked` used. **Verify:** CI artifact and verification report check

#### NFR-PERF — Performance & Latency

- [ ] **NFR-PERF-01** — Cold start. **Target:** Median **<600 ms**, p95 <1,000 ms from launch tap to interactive Lock/Home UI (30 cold runs with Baseline Profiles). **Verify:** Macrobenchmark
- [ ] **NFR-PERF-02** — List scroll. **Target:** Chat/vault list `p95` frame time within display refresh budget on 10,000-item Paging source. **Verify:** Macrobenchmark FrameTimingMetric
- [ ] **NFR-PERF-03** — Outgoing text crypto+persist. **Target:** p95 **<100 ms** for 1 KB text at 40-leaf group (excluding network). **Verify:** Instrumented benchmark
- [ ] **NFR-PERF-04** — Incoming text decrypt+persist. **Target:** p95 **<100 ms** for 1 KB text at 40-leaf group including atomic state update. **Verify:** Instrumented benchmark
- [ ] **NFR-PERF-05** — LAN delivery latency. **Target:** Established awake Wi-Fi session p95 **<1 s** (typical <500 ms) from send tap to recipient DB commit. **Verify:** Two-device trace timestamps
- [ ] **NFR-PERF-06** — Push-wake delivery distribution. **Target:** Best-effort median target **5–15 s** from push POST to decrypted receipt on healthy public ntfy networks (distribution measured and reported honestly; external infra not guaranteed). **Verify:** 500-trial log across Wi-Fi/cellular reporting median/p95/p99
- [ ] **NFR-PERF-07** — Streaming crypto throughput. **Target:** Sustained file encrypt/decrypt **≥50 MB/s** on midrange ARM AES hardware. **Verify:** 1 GB file benchmark
- [ ] **NFR-PERF-08** — Local FTS search. **Target:** Over 50,000 indexed local messages returns first page p95 **<150 ms** post-unlock. **Verify:** Instrumented query benchmark

#### NFR-MEM — Memory Footprint & Lifecycle

- [ ] **NFR-MEM-01** — Idle main process PSS. **Target:** **<80–100 MB PSS** after 5-minute idle settle on Chats screen (Standard Mode). **Verify:** `dumpsys meminfo` & Profiler median of 10 runs
- [ ] **NFR-MEM-02** — WebRTC excluded from idle main process. **Target:** Main process `/proc/self/maps` contains no WebRTC native `.so` outside active call/sync subprocesses. **Verify:** Automated instrumentation check
- [ ] **NFR-MEM-03** — Post-call/post-sync memory return. **Target:** `:calls` resources released and process exits within 15s of idle; `:syncnet` exits after batch; 20-call loop shows no monotonic main-process PSS growth. **Verify:** 20-call loop PSS/RSS measurements
- [ ] **NFR-MEM-04** — Bounded buffers & caches. **Target:** Relay cache ≤100 MB; Strict staging ≤50 MB; fixed-size stream buffers; large bitmaps downsampled. **Verify:** Full-quota tests + 5 GB media stress test
- [ ] **NFR-MEM-05** — Idle native worker threads. **Target:** No sustained post-work CPU or growing thread count from OpenMLS `rayon`/Tokio pools (Rust bridge uses synchronous OpenMLS calls without multi-thread Tokio runtime at idle). **Verify:** Thread count and CPU tick sampling for 10 min idle

#### NFR-BAT — Battery, CPU & Thermal Efficiency

- [ ] **NFR-BAT-01** — Standby drain. **Target:** 8-hour screen-off Wi-Fi Doze incremental drain **≤0.5%/hour** above same-device baseline with default Standard background policy. **Verify:** Battery Historian + charge counter A/B nights on ≥2 OEMs
- [ ] **NFR-BAT-02** — Idle CPU. **Target:** ~0% average CPU over 30-min screen-off window with no push activity. **Verify:** `simpleperf`/`cpuinfo` sampling
- [ ] **NFR-BAT-03** — No heartbeats. **Target:** Zero app heartbeat timers/pings below 15-minute floor when idle; native ICE handles WebRTC active consent without extra ping loops. **Verify:** Source review + 1-hour packet capture
- [ ] **NFR-BAT-04** — Push coalescing. **Target:** Burst of 100 messages triggers ≤1 immediate push + coalesced trailing wakes (≤1 push per 2s per target during active burst). **Verify:** Instrumented push sender queue test
- [ ] **NFR-BAT-05** — Call media power profile. **Target:** Default video ≤720p (540p cellular policy), hardware codecs negotiated where available, adaptive bitrate/downscale on thermal/battery-saver, camera fully released when turned off. **Verify:** WebRTC stats + OS camera indicator check

#### NFR-DUR — Reliability, Durability & Fault Tolerance

- [ ] **NFR-DUR-01** — Process kill resilience. **Target:** `kill -9` and simulated power loss at ≥50 instrumented points never corrupts SQLite or causes ratchet/DB divergence on restart. **Verify:** Automated restart state-verification harness
- [ ] **NFR-DUR-02** — Atomic blob writes. **Target:** Temp write → `fsync` → atomic rename for every complete blob/manifest/state file. **Verify:** Truncated/interrupted write tests
- [ ] **NFR-DUR-03** — Exactly-once visible delivery. **Target:** Chaos delivery (30% duplicates, 20% reorder, 10% delay) over 10,000 envelopes produces zero duplicate visible messages and zero double OpenMLS decrypts. **Verify:** Chaos property-test harness
- [ ] **NFR-DUR-04** — Backpressure over dropping. **Target:** Full Strict staging or full storage quota causes sender ack withheld so sender outbox retains envelopes; recovery after freeing space delivers all. **Verify:** Full-disk/quota integration test
- [ ] **NFR-DUR-05** — Reboot & Doze survival. **Target:** WorkManager fallback schedules exist after boot; push subscription recovers via connector lifecycle without heavy startup storm. **Verify:** Reboot and Doze forced tests
- [ ] **NFR-DUR-06** — WAL durability. **Target:** Room SQLite configured WAL + `synchronous=FULL` (or verified durability equivalent) for MLS state commit transactions. **Verify:** Crash/power-loss test confirms last committed group state survives

#### NFR-OFF — Offline & Infrastructure Independence

- [ ] **NFR-OFF-01** — Offline genesis & enrollment. **Target:** Genesis and QR/SAS invite enrollment complete on local hotspot/LAN with internet uplink disconnected. **Verify:** Field test with router WAN unplugged
- [ ] **NFR-OFF-02** — Offline hotspot sync. **Target:** 3 enrolled devices sync chat and selected files over LocalOnlyHotspot without internet/STUN/ntfy. **Verify:** 3-phone hotspot drill
- [ ] **NFR-OFF-03** — USB sync bundles. **Target:** `.svsync` round-trip syncs envelopes once; wrong passphrase rejected. **Verify:** SAF file interchange test
- [ ] **NFR-OFF-04** — Public endpoint outage. **Target:** Blocking public ntfy and STUN via firewall does not break LAN chat/vault/calls; UI labels remote internet sync degraded. **Verify:** Firewall block test
- [ ] **NFR-OFF-05** — Push portability. **Target:** Works with ntfy primary and custom ntfy server URL; standard UnifiedPush connector supports other distributors. **Verify:** ntfy custom URL + second distributor sanity test

#### NFR-STOR — Storage & Size Efficiency

- [ ] **NFR-STOR-01** — 16 KB native alignment. **Target:** 100% of release APK `.so` files have ELF `LOAD` segments aligned to 16 KB (`0x4000`). **Verify:** CI `llvm-readelf` script failing build on misalignment
- [ ] **NFR-STOR-02** — ABI splits. **Target:** Per-ABI release APKs (`arm64-v8a` primary); zero unused ABI or native test libraries packaged. **Verify:** APK analyzer CI check
- [ ] **NFR-STOR-03** — APK size budget. **Target:** `arm64-v8a` release APK target **≤60 MB** (final hard budget locked after W1 native binary measurement; enforced in CI). **Verify:** CI APK size report
- [ ] **NFR-STOR-04** — Blob dedup. **Target:** Identical immutable blob referenced by chat and vault occupies one `.svblob` file; reference-count GC only removes zero-ref blobs outside grace window. **Verify:** Reference-count property tests + file count check
- [ ] **NFR-STOR-05** — DB maintenance. **Target:** WAL checkpoint/compaction and expired-record cleanup run off UI thread with bounded batch sizes. **Verify:** 30-day simulated usage stress test

#### NFR-UX — Usability, Accessibility & Localization Readiness

- [ ] **NFR-UX-01** — Flat theme consistency. **Target:** All screens use `Graphite` tokens: flat surfaces, 0–2dp radius, 0dp elevation, hairlines, no blur/gradient. **Verify:** UI review + screenshot baseline tests
- [ ] **NFR-UX-02** — Touch target size. **Target:** 100% interactive controls ≥48×48dp touch bounds. **Verify:** Compose semantics bounds test on every screen
- [ ] **NFR-UX-03** — Contrast. **Target:** Text ≥4.5:1 (large text ≥3:1); interactive icon/border-only indicators ≥3:1. **Verify:** Automated token contrast calculation in CI
- [ ] **NFR-UX-04** — Font scaling. **Target:** Fully operable at 200% font scale with no clipped critical controls or overlapping SAS codes. **Verify:** Screenshot/UI tests at scale 1.0, 1.3, 2.0
- [ ] **NFR-UX-05** — TalkBack & scanner. **Target:** All icon controls labeled; SAS, QR mode banners, confirmations, call controls accessible; Accessibility Scanner reports zero critical errors. **Verify:** TalkBack manual pass + scanner reports
- [ ] **NFR-UX-06** — Non-color cues & motion. **Target:** Lock, delivery, error, and verify states use text/icon; motion respects system Reduce Animations. **Verify:** Accessibility tests + review
- [ ] **NFR-UX-07** — String externalization. **Target:** 100% user-visible strings in `strings.xml` (zero hardcoded UI strings) — ready for future language translations. **Verify:** Android Lint `HardcodedText` fatal

#### NFR-MAIN — Maintainability & Build Quality

- [ ] **NFR-MAIN-01** — Layer boundaries. **Target:** UI has no JNI calls; `mls-api` exposes safe Kotlin DTOs; pure policy modules unit-testable without Android framework. **Verify:** Architecture tests (Konsist/custom lint)
- [ ] **NFR-MAIN-02** — Reproducible locked builds. **Target:** Cargo `--locked`, Gradle dependency locking + SHA-256 dependency verification committed; pinned Rust/AGP/NDK versions. **Verify:** Clean offline-cache build verification
- [ ] **NFR-MAIN-03** — Coverage hygiene. **Target:** ≥80% branch coverage on pure policy/state modules (`roster` quorum/delegation, MLS policy diff, reconciliation, quota logic, invite machine); 100% pass on vectors. **Verify:** Kover/JaCoCo report in CI
- [ ] **NFR-MAIN-04** — Release-mode tests. **Target:** JNI, SQLCipher, Paging, push, vault, and UI smoke tests execute on R8-minified release APK. **Verify:** CI connectedRelease test task
- [ ] **NFR-MAIN-05** — Static analysis. **Target:** Zero Android Lint `Error` issues; ktlint/detekt clean; `cargo clippy -- -D warnings` clean; `unsafe` confined to reviewed JNI glue with safety comments. **Verify:** CI static analysis jobs

#### NFR-REL — Compatibility, Soak & Production Readiness

- [ ] **NFR-REL-01** — Physical family device matrix. **Target:** Every target family phone model passes install, Keystore/biometric behavior, QR scan, NSD, push, vault viewers, and calls. **Verify:** Executed per-model release candidate checklist
- [ ] **NFR-REL-02** — Android version span. **Target:** Tested on `minSdk` through latest target Android version (including Android 14+ FGS, Android 13+ notifications, Android 15+ 16 KB pages). **Verify:** OS matrix test log with build fingerprints
- [ ] **NFR-REL-03** — 14-day soak. **Target:** ≥4 real enrolled devices run 14 days of continuous automated+manual family traffic with **zero** unrecovered crash loops, ratchet desync, or unbounded disk/RSS growth. **Verify:** Soak report with RSS/storage/crash curves
- [ ] **NFR-REL-04** — External security audit. **Target:** Independent audit on frozen release candidate source hash completed; **zero open Critical/High or security-invariant Medium findings**; other Medium/Low disposition documented. **Verify:** Audit report + fix verification evidence
- [ ] **NFR-REL-05** — Release integrity. **Target:** `versionName="1.0.0"`, `versionCode=1`, production package ID, pinned offline signing key; SHA-256 manifest, SBOM, notices, and MPL sources verified. **Verify:** Independent clean-machine verification script

---

## 5. Requirements Analysis, Feasibility & Non-Goals

### 5.1 Feasibility analysis

| Dimension | Assessment | Evidence & implications |
|---|---|---|
| **Technical feasibility** | **Feasible with engineering risk concentrated in P2P MLS state/consistency and background reachability — not core encryption.** | OpenMLS is MIT, pure-Rust-compatible with Android NDK cross-compilation, and RFC 9420 compliant. Tink and SQLCipher have mature Android support. WebRTC low-level API is proven. Custom risk is integration: staged MLS persistence, KeyPackage allocation without server, sequencer fencing, and peer relay dedup — addressed by LLD transactional design and W1 non-shipping proofs. |
| **Operational feasibility for families** | **Feasible for guided in-person enrollment; ongoing remote edge cases require honest UX.** | In-person QR + attestation + SAS is reliable and private. Non-technical members need plain screens and clear distinction between member invites and device invites. Public ntfy and public STUN are third-party dependencies with rate limits/outages; custom ntfy URL support and offline hotspot/USB sync mitigate. Hard CGNAT can still block direct calls without user TURN — must be communicated honestly in UI. |
| **Economic / infrastructure cost** | **Zero recurring server cost required for core design.** | No company VPS, database, push gateway, or cloud storage required at runtime. Public ntfy instances may impose rate limits or acceptable-use policies (hence configurable ntfy base URL). Optional user-configured TURN runs on family-chosen VPS only if family elects it. Build/audit costs are engineering time and external security review. |
| **Legal / license feasibility (closed source)** | **Feasible if libsignal/GPL stacks are excluded.** | `libsignal` is AGPL-3.0 → incompatible with closed-source distribution. OpenMLS is MIT; `hpke-rs*` sub-crates are MPL-2.0, which permits proprietary larger works when MPL files are unmodified and source/notices obligations are met. UnifiedPush connector is Apache-2.0 (POM verified); Tink Apache-2.0; SQLCipher BSD-style community; Media3/Room/Compose/OkHttp Apache-2.0; WebRTC BSD. CI license gates mandatory. |
| **Android platform feasibility** | **Feasible on modern Android with strict lifecycle compliance.** | StrongBox API 28+ (fallback TEE via attestation), `BiometricPrompt` `CryptoObject` widely supported, TLS 1.3 standard. Android 14+ foreground service types and while-in-use mic/camera rules require Telecom-integrated call startup tested on OEM devices. WorkManager 15-minute floor and Doze make continuous polling unsuitable — confirming push-wake + bounded sync design. Native 16 KB ELF alignment mandatory for all `.so` files. |
| **Schedule / team feasibility** | **Full-feature single release requires completing all 10 workstreams (`W0`–`W9`) before family deployment.** | Single-developer effort estimated at ~8–11 months of focused engineering plus external audit scheduling, varying with Rust/JNI familiarity and device test breadth. No timeline estimate justifies skipping a release gate. |

### 5.2 Infrastructure options analysis (why Option B is locked)

| Option | Runtime infrastructure | Strengths | Limitations | Decision |
|---|---|---|---|---|
| **A. Literal zero-server infrastructure** | LAN only / manual endpoints / manual NAT exchange | Maximum independence from third parties | Cannot traverse most CGNAT without manual effort; no background wake; offline messages undeliverable unless peer or sender reachable; poor incoming calls | Rejected as sole mode (its local offline capabilities **are included** inside SVAKA via hotspot/LAN/USB sync for internet outages). |
| **B. No developer-owned server, public wake/STUN allowed** | Public UnifiedPush/ntfy + public STUN + P2P/peer-assisted relays | Good battery; instant background wake without Firebase; no developer server to maintain; E2EE payloads | Public push/STUN see timing/IP/size metadata; public ntfy rate limits; hard CGNAT direct calls still need optional user TURN | **Selected (locked).** |
| **C. Family-owned blind home node** | Family Raspberry Pi / VPS running relay/signaling/`coturn` | Highest reachability and offline queue reliability | Technically a server (user-owned) requiring administration and patching | Out of v1.0.0 scope; user-configured external TURN URL in FF-19 provides partial benefit without owning full stack. |

### 5.3 Architecture Decision Records (ADRs)

| ADR | Decision | Alternatives considered & rejected rationale | Consequences / constraints |
|---|---|---|---|
| **ADR-01** | Use **OpenMLS (RFC 9420)** for all E2EE group/conversation crypto | `libsignal` (AGPL-3.0 breaks closed-source; pairwise fanout/prekey directory heavier for 20–40+ leaves); `mls-kmp` pure Kotlin (too young 2026); custom ratchet (prohibited) | Must implement AS policy, Delivery sequencing, KeyPackage pools, and transport ourselves; multi-device scales to many leaves cleanly. |
| **ADR-02** | Build **custom narrow Rust JNI bridge** with `jni` crate | UniFFI (MPL-2.0 tooling/generated bindings), JNA (`kotlin-mls` community wrapper), pure JNI manual C++ | Smaller dependency surface, explicit panic/zeroize/handle control, clean proprietary bridge code; requires disciplined handle ownership and buffer caps. |
| **ADR-03** | Three MLS group classes: **Family**, **1:1 (all devices of both members)**, **Self-Sync (one member’s devices)** | Separate 2-leaf per-device groups (combinatorial explosion and messy history sync); inner-recipient-only encryption inside one group (breaks separation) | Clean multi-device message reach and private Personal Vault sync; group membership updates must remove/add leaves consistently across groups. |
| **ADR-04** | **One MLS leaf per device; never clone MLS state** | Exporting leaf key material to link a phone like desktop session clone | Second phone enrolled via its own QR/hardware key; opt-in `HISTORY_BACKFILL` from member’s own device fills past messages without cloning ratchets. |
| **ADR-05** | **Sequencer-ordered commits** with `sequencerTerm` and quorum-signed epoch grants | Pure P2P gossip commits (simultaneous Add/Remove forks); single static committer forever (single point of availability failure) | Chat app messages continue during sequencer unavailability in current epoch; membership changes pause briefly until valid higher-term grant issued (consistency prioritized over split-brain). |
| **ADR-06** | **Single-use KeyPackage pools allocated only by group sequencer** | Reusing static QR prekeys/packages (violates single-use forward secrecy); public global KeyPackage server (requires server) | Disjoint batches to sequencer; atomic SQL pop in same transaction as Add commit; last-resort packages explicit, rate-limited, rotated on use. |
| **ADR-07** | **Staged MLS processing + single SQLCipher CAS transaction** | Direct mutation of cached live OpenMLS group before DB write (crash divergence); full snapshot deserialize every message without measuring (CPU cost) | Buffered Rust storage overlay or snapshot staged per W1B benchmark; commit overlay to canonical state only after SQL commit; cache keyed by `storageVersion`. |
| **ADR-08** | **Vault DEKs sent inside MLS application messages**, fresh random DEK per file version | Standard MLS Exporter-derived long-term vault key (RFC 9420 §8.5 `exporter_secret` persists — no per-use forward secrecy); static shared group password (poor revocation/FS) | Per-file random keys, forward-secret delivery, per-device sealed storage, clean epoch-based future revocation. |
| **ADR-09** | **Immutable `.svblob` ciphertext once + byte-range resume** | Streaming re-encryption on reconnect from mid-stream state | Trivial seekable resume of ciphertext offsets; encrypt once and serve multiple recipients; verify full ciphertext SHA-256 before atomic commit. |
| **ADR-10** | **Sealed DEK envelopes to local public envelope key** for locked intake | Biometric prompt on every background file receive (impossible UX); storing raw DEKs unprotected in SQLCipher when vault locked (weakens vault) | Background locked sync encrypts DEKs to public key immediately and discards raw DEKs; private envelope key sits encrypted under biometric Keystore AES key (plus passphrase-recovery copy). |
| **ADR-11** | **Standard and Strict App Lock modes** | Only Standard Mode (locked DB unavailable for background sync) or forced Strict (no background message decrypt) | Gives user informed choice between background convenience and deeper lock; Strict Mode stages only already-E2EE outer ciphertext with backpressure on overflow. |
| **ADR-12** | **UnifiedPush/ntfy with RFC 8291 direct peer POST** (fixed record size) | FCM without backend (requires embedded service-account secret); embedded app server (violates no-server); unencrypted push bodies (violates UP receiver checks) | Peer POSTs directly to other peer’s push endpoint capability; fixed `rs=3072` record prevents push-body length fingerprinting; tuple treated as secret. |
| **ADR-13** | **Cooperative family peer relay caches** (outer-signed, TTL/quota bound) | Central relay server (violates no-server); sender-only outbox (poor delivery when sender offline and another peer has message) | Offline messages can arrive via other online family phones holding ciphertext; relays see traffic timing/size/origin metadata, not plaintext. |
| **ADR-14** | **Low-level WebRTC in `:calls` and `:syncnet` isolated processes** | Main-process persistent WebRTC DataChannels (large idle native RSS); high-level LiveKit/Daily room SDK (server-oriented, heavy) | Idle chat process never loads WebRTC native code; subprocess exit returns native memory cleanly; mesh calls use low-level `PeerConnection` directly. |
| **ADR-15** | **Mesh small group calls** capped ≤4 video / ≤6 audio with signed participant list | SFU for 10+ calls (requires media server and violates Option B); unconstrained family group call invites (cross-connection and CPU explosion) | Explicitly bounded group call feature inside large family group; concurrent small calls isolated by `callSessionId` and admitted device list. |
| **ADR-16** | **Distributed hardware trust + independent co-admin keys + offline Recovery Kit** | One shared family root private key copied to phones (exportable secret duplication); no recovery for sole-admin loss (brick risk); hidden backdoor key (unacceptable) | Root trust anchor = founding hardware admin keys in genesis; recovery kit uses separate passphrase-encrypted authority key anchored in genesis and emits visible succession alerts. |
| **ADR-17** | **No analytics, no auto cloud backup, no auto crash upload, no system CallLog writes** | Convenient standard Android/Google integrations | Manual encrypted SAF backups, local-only redacted diagnostic export, local call history; privacy verified by network capture. |
| **ADR-18** | **Flat `Graphite` theme**, simple single-column mobile navigation | Desktop tiling/TUI metaphors, decorative Material card elevation/blur/gradients | Low GPU/composition cost, accessible touch sizes, high readability for non-technical family members. |

### 5.4 Technology stack & closed-source license compliance

| Layer | Selected component / coordinate | License (verify locked release in CI) | Usage notes |
|---|---|---|---|
| UI & app | Kotlin, Jetpack Compose, Material 3 primitives, Lifecycle/ViewModel, Navigation Compose, Coroutines/Flow | Apache-2.0 | Manual constructor DI; MVVM/UDF state flow pattern. |
| List pagination | **AndroidX Paging 3** with Room `PagingSource` | Apache-2.0 | Prevents loading 50,000 message rows into Compose memory. |
| Local DB | Room + **`net.zetetic:sqlcipher-android`** (current 4.x with 16 KB support — verify exact release) | Apache-2.0 / BSD-style | Never use deprecated `net.zetetic:android-database-sqlcipher`. Verify FTS4/FTS5 enabled in chosen native build during W0. |
| Bulk & hybrid crypto | **Google Tink** `com.google.crypto.tink:tink-android` (1.24.x line) | Apache-2.0 | `StreamingAead` (`AES256_GCM_HKDF_*`), `AEAD`, `HybridEncrypt`/`HybridDecrypt`. |
| Group E2EE | **OpenMLS** (`openmls` crate pinned `0.10.x`, MIT) + `openmls_rust_crypto` (MIT) preferred candidate (benchmark `openmls_libcrux_crypto`) | MIT | Select explicit minimal Cargo features; avoid unused provider compilation. |
| HPKE transitive crates | `hpke-rs`, `hpke-rs-crypto`, `hpke-rs-rust-crypto` (and `hpke-rs-libcrux` on libcrux provider) | **MPL-2.0** | Used **byte-for-byte unmodified**; notices + unmodified source archives bundled with every release. |
| Rust JNI & utils | Custom proprietary Rust bridge with **`jni`** crate (0.22.x), `zeroize`, `serde` | MIT / Apache-2.0 | No UniFFI or JNA in production. |
| Passphrase KDF | Rust **`argon2`** crate (Argon2id) in bridge | Expected MIT OR Apache-2.0 — `cargo-deny` verifies | Parameters benchmarked on midrange Android so LMK never kills process; run off main thread. |
| Constant-time compare | Rust **`subtle`** crate (`ConstantTimeEq`) in bridge | MIT (expected — `cargo-deny` verifies) | Constant-time equality for MAC/HMAC/tag buffers in Rust; Kotlin side uses `MessageDigest.isEqual`. |
| Property/fuzz test tooling (test-only, never packaged in release APK) | `proptest` (Rust `svaka-core` tests), `jqwik` (JVM unit tests), `libfuzzer-sys` + `arbitrary` (isolated `fuzz/` crate) | Verify MIT / MIT OR Apache-2.0 via license gates | Keep `fuzz/` crate excluded from production Cargo workspace so libFuzzer/sanitizer runtimes are never linked into Android `.so` and never enter production Cargo graph. |
| AV playback | **AndroidX Media3 ExoPlayer** (`androidx.media3:media3-exoplayer` + required modules) | Apache-2.0 | Custom decrypting `DataSource` over Tink `StreamingAead` random access; disk cache disabled. |
| PDF rendering | Android `PdfRenderer` over seekable RAM `memfd` FD (API 30+ via minimal bridge) — locked (ADR 0001) | Apache-2.0 / permissive library checked in W0 | Must leave zero persistent plaintext PDF files and close on lock; chosen library added to license gate. |
| Attestation ASN.1 | Android `CertificateFactory` + fuzz-tested Android-compatible ASN.1 parser (BouncyCastle lightweight current version only if verified Android-compatible) | Platform / permissive license | Never pull BouncyCastle 1.70 via Web Push libraries. |
| QR | CameraX + **ZXing `core`** | Apache-2.0 | Offline invite QR, Wi-Fi hotspot QR, and safety-number QR. |
| Wire format | Canonical CBOR (RFC 8949 §4.2 core deterministic encoding) — locked in W0 (ADR 0001); deterministic Protobuf rejected | Apache-2.0 | Canonical byte rule for all signed blobs. |
| Push receiver | **`org.unifiedpush.android:connector`** (`3.3.x` line) | **Apache-2.0** (POM verified) | IPC only to separate distributor app (ntfy primary); never embed ntfy source. |
| Push sender HTTP | Proprietary RFC 8188/8291 encoder using Tink + **OkHttp** | Apache-2.0 | Avoid `nl.martijndwars:web-push:5.1.2` (drags BC 1.70 + Apache/Netty HTTP stacks). |
| WebRTC | Low-level **`io.github.webrtc-sdk:android`** maintained prebuilt (verify Chromium milestone); `io.getstream:stream-webrtc-android` only if native core milestone is current | BSD core / wrapper license in POM | Never `org.webrtc:google-webrtc` (2020 `1.0.32006`); avoid room SDKs tied to LiveKit/Daily servers. |

**Closed-source compliance rules:**
- [ ] Enforce CI license allowlist: MIT, MIT OR Apache-2.0, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode (SPDX verified), plus reviewed `MPL-2.0` allowlist containing **only `hpke-rs*`**.
- [ ] Fail CI builds on any GPL, LGPL, AGPL, SSPL, or unknown license in resolved Cargo (`cargo-deny`) or Android/Gradle dependency trees.
- [ ] Keep all MPL-covered `hpke-rs*` source files **byte-for-byte unmodified** and isolated from proprietary code in separate crates/files.
- [ ] Bundle `THIRD_PARTY_NOTICES` and full license texts inside APK assets (offline screen) and release distribution folder.
- [ ] Publish exact unmodified upstream `.crate` archives for MPL crates (with SHA-256 hashes and upstream URLs) alongside every release APK.
- [ ] Generate and publish CycloneDX SBOM (Rust + Android) with every release.
- [ ] Enable Cargo `--locked`, Gradle dependency locking, and SHA-256 dependency verification metadata.

### 5.5 Non-goals and architectural boundaries (v1.0.0)

| Non-goal | Rationale |
|---|---|
| Account/login, cloud sync, company backend mailbox, phone-number/email signup | Violates core privacy and no-server requirements. |
| 10+ simultaneous group video calls without server | Requires SFU media server. v1.0.0 fully supports small mesh calls up to 4 video / 6 audio total participants and concurrent isolated small calls inside larger family groups. |
| Guaranteed delivery/call reach when zero device holding envelope/endpoint is reachable, or hard CGNAT blocking direct ICE with no user TURN | Physical network limit. Mitigated by family relays, offline hotspot/USB sync, optional user TURN URLs, and honest UI labels. |
| Remotely erasing plaintext/DEKs/screenshots already saved on a removed device | Fundamental information-theoretic limit; stated plainly in UI and threat guide. |
| Guaranteed erasure against malicious clients or rooted compromised OS | Disappearing/delete-for-everyone are honest-client best-effort features with explicit labeling. |
| Non-Android clients in v1.0.0 (iOS, desktop) | Scope is native Android Kotlin; versioned standard MLS/wire envelopes allow future clients. |
| Tor onion routing transport | Consciously excluded: persistent Tor circuits conflict with battery targets and real-time WebRTC media; outside v1.0.0 threat model requirements. |
| Screen sharing, PSTN bridging, bots, cloud AI transcription, automatic URL unfurling | Outside agreed private feature set or introduces privacy/server dependencies. |

---

## 6. System Analysis, Domain Model & Threat Analysis

### 6.1 Actors, trust boundaries, and data visibility matrix

| Boundary / actor | Trusted with plaintext? | Trusted with private keys? | Sees metadata? | Notes |
|---|---|---|---|---|
| **This device’s Android Keystore / TEE / StrongBox** | No plaintext (performs key ops only) | Holds hardware private keys (non-exportable) | Operation timing | Hardware root of device key security |
| **SVAKA unlocked app process (RAM)** | Yes (only while relevant scope unlocked) | Yes (session/leaf keys in memory) | Local data | Protected by Android sandbox; compromised OS out of scope |
| **SVAKA SQLCipher DB & `.svblob` files** | At-rest only as ciphertext/encrypted pages | Yes (encrypted at rest) | Sizes, counts | DB key wrapped by Keystore; blobs individually AEAD-encrypted |
| **Another enrolled family device** | Only plaintext of scopes it belongs to (Family Vault yes; Personal Vault of another member **no**) | Own keys only | Origin device/timing/size in relay cache | Untrusted relay, trusted group endpoint |
| **Removed/revoked device** | **No future plaintext or DEKs** (old synced data remains) | Own old keys only | May see old local records | Removed from MLS trees and push targets |
| **ntfy server (public or user-configured)** | **Never** | **Never** | Source IP, timing, body size, topic push resource | Body RFC 8291 encrypted, fixed size; sees POST timestamps and IPs |
| **UnifiedPush distributor app (ntfy on phone)** | Sees push body after decrypting RFC 8291 per connector/UP design — our inner ticket is additionally signed/opaque with no message plaintext | No MLS/vault private keys | Push arrival times, inner wake ticket if inner ticket unencrypted inside RFC 8291 layer | Inner ticket contains only routing hints/signatures — never chat text or filenames; keep inner ticket minimal so distributor sees nothing sensitive |
| **Public STUN operator** | Never | Never | Client public/reflexive IP, NAT discovery timing | Minimal stateless requests |
| **Optional user-supplied TURN relay** | **Never** (relays DTLS-SRTP packets) | Never | Peer IPs, relayed packet volume/timing | Used only if user configures TURN URLs; E2EE media still encrypted |

> **Refinement for inner push ticket:** To minimize exposure toward the on-phone distributor process, inner push tickets carry only random opaque `ticketId`, `kind` (chat/call/wake hint), short expiry, and origin transport signature — **omit display names, group IDs, and IP endpoint hints from push body where avoidable**. Receiver pulls endpoint/call details over authenticated direct/relay sync after wake; if `CALL_INVITE` needs faster direct ICE start, endpoint candidates can be included in ticket (still encrypted from push server, visible only transiently in distributor memory like any UnifiedPush payload). Default mode keeps endpoint hints optional.

### 6.2 Logical domain model

```text
FamilyGenesis 1──────* Member 1──────* Device 1────1 DeviceKeyAttestation
     │                   │               │
     │                   │               ├──────* PushSubscription
     │                   │               ├──────* TransportKeyCert
     │                   │               └──────* DeviceDelegation
     │                   │               └──────* RoleDelegation (admin)
     │                   └──────< ConversationMember (conversationId, memberId)
     │                                  │
     │                           Conversation 1──────1 MlsGroupState
     │                                  │               │
     │                                  ├──────* Message 1────* MessageReceipt
     │                                  │      │
     │                                  │      └────* AttachmentRef ────> CiphertextBlob
     │                                  └──────* VaultManifest ──> FileVersion ──> CiphertextBlob
     │
     ├──────* InviteNonce (single-use state machine)
     ├──────* SequencerLease (term, grant signatures)
     ├──────* CommitLogEntry (groupId, commitSeq, hash chain)
     ├──────* KeyPackageRecord (pool allocation state)
     ├──────* RelayEnvelopeCache (originSeq, TTL, signature)
     ├──────* OutboxItem (retry, ack state)
     └──────* SecurityAuditEvent (append-only)
```

| Entity | Key attributes (logical) | Primary key / uniqueness | Core invariants |
|---|---|---|---|
| `FamilyGenesis` | `familyId`, canonicalBytes, `genesisHash`, foundingAdminPubkeys[], policyDefaults | PK `familyId`; UNIQUE `genesisHash` | Exactly 1 per installation/family membership; immutable |
| `Member` | `memberId`, role, status (`ACTIVE`/`REMOVED`), displayName, avatarBlobId, profileDelegationBytes | PK `memberId` | `REMOVED` members cannot own `ACTIVE` devices; role changes backed by signed delegation |
| `Device` | `deviceId` (=SHA-256 of pubkey), `memberId`, keystorePubKey, transportPubKeyCert, securityLevel, bootState, attestedAt, status (`ACTIVE`/`REVOKED`) | PK `deviceId`; UNIQUE keystorePubKey | `deviceId == SHA256(keystorePubKey)`; `memberId` must exist; status REVOKED excluded from all active MLS trees |
| `PushSubscription` | `deviceId` FK, endpointUrl, p256dhPub, authSecretEnc, updatedAt, valid | UNIQUE `deviceId` (active row) | Stored only encrypted at rest; deleted on device/member removal; never in logs |
| `InviteNonce` | `inviteId`, secretHashOrWrapped, mode, targetMemberId, role, expiry, state, boundAdminDeviceId | PK `inviteId` | Single transition out of `ACTIVE`; terminal states (`CONSUMED`/`BURNED`/`EXPIRED`) never return to `ACTIVE` |
| `RoleDelegation` / `DeviceDelegation` | `delegationId`, issuerDeviceId, subjectMemberId/DeviceId, role/scope, parentDelegationId, canonicalBytes, signature | PK `delegationId` | Signature chain verifies to founding genesis or valid quorum policy; no cycles in parent links |
| `Conversation` | `conversationId` (UUID), type (`FAMILY`, `DIRECT`, `SELF_SYNC`), directMemberA/B or ownerMemberId, groupId MLS bytes, readReceiptPref, typingPref, disappearingDurationSec, notificationPref | PK `conversationId`; UNIQUE `groupId` | `DIRECT` maps to exactly 2 distinct `memberId`s; `SELF_SYNC` maps to exactly 1 owner `memberId` |
| `MlsGroupState` | `groupId`, conversationId FK, snapshotBytes or KV state, `storageVersion`, `epoch`, `lastCommitSeq`, `lastCommitHash`, sequencerTerm | PK `groupId`; UNIQUE `(groupId, storageVersion)` via monotonic counter | `storageVersion` increments by exactly 1 per committed state update; `lastCommitSeq` never decreases |
| `Message` | `msgId` (16B UUID), conversationId, senderDeviceId, senderMemberId, lamport, causalParent, localReceivedAt, bodyPlainProtectedAtDb, expiresAt, deletedTombstoneType, status | PK `msgId` (plus UNIQUE `(conversationId, senderDeviceId, innerMsgCounter)` for duplicate defense) | `senderDeviceId` must have mapped to `senderMemberId` at sender verification; expired rows absent along with FTS rows |
| `MessageReceipt` | `msgId`, recipientDeviceId, recipientMemberId, type (`DELIVERED`/`READ`), ackTimestamp, ackSignatureProof | PK `(msgId, recipientDeviceId, type)` | `READ` stored/displayed only if chat read-receipt pref enabled at receipt handling time |
| `OutboxItem` | `outboxId`, msgId, targetKind, targetDeviceIdOrRelay, envelopeBytes, nextAttemptAt, attemptCount, lastErrorCode, ackedAt | PK `outboxId`; INDEX `(ackedAt, nextAttemptAt)` | Deleted only after durable target ack or explicit user local cancel before delivery |
| `RelayEnvelopeCache` | `envelopeHash`, groupTag, originDeviceId, originSeq, expiryUnixSec, mlsCiphertextBytes, transportSignature, cachedAt | PK `envelopeHash`; UNIQUE `(originDeviceId, groupTag, originSeq)` | `originSeq` uniqueness per sender/group prevents sequence replay duplicates |
| `KeyPackageRecord` | `keyPackageHash`, targetDeviceId, memberId, wrapperBlob, state (`AVAILABLE`/`ISSUED_LOCAL`/`EXPIRED`), expiresAt, batchId | PK `keyPackageHash` | Non-last-resort transitions `AVAILABLE → ISSUED` irreversibly in same SQL transaction as Add commit |
| `CiphertextBlob` | `blobId`, cipherSha256, sizeBytes (ciphertext bytes), committedAt | PK `blobId`; UNIQUE `cipherSha256` | Physical `.svblob` deleted only when live `blob_references` COUNT == 0 and grace elapsed and no active partial transfer |
| `FileManifest` / `FileVersion` | `fileId`, `fileVersionId`, `blobId`, `parentVersionHash`, `scope`, `folderPath`, `filename`, `mimeType`, `plainSizeBytes`, `cipherSizeBytes`, `cipherSha256`, writerDeviceId, tombstone, purgeAfter, signature | PK `fileVersionId`; INDEX `(fileId, parentVersionHash)` | `scope == FAMILY` manifests accepted only from Family MLS group; `scope == PERSONAL:<memberId>` accepted only from that member’s Self-Sync group |
| `SealedDekEnvelope` | `fileVersionId`, sealedDekBytes, manifestHash, sealedAt | PK `fileVersionId` | Never contains raw DEK bytes; AAD binds `fileVersionId || manifestHash` |
| `CallSession` | `callSessionId`, hostDeviceId, mode (`P2P_AUDIO`, `P2P_VIDEO`, `MESH_AUDIO`, `MESH_VIDEO`), participantDeviceIds[], admissionExpiry, state | PK `callSessionId` | Participant count caps enforced: video ≤4 total, audio mesh ≤6 total; DTLS fingerprint bound per peer |
| `SecurityAuditEvent` | `eventId`, timestamp, eventType, actorDeviceId, targetId, canonicalEventBytes, signature, acknowledgedAt | PK `eventId` | Append-only in normal operation (purged only on explicit local wipe); quorum/recovery events require user acknowledgement |

### 6.3 State machine specifications

#### 6.3.1 Invite nonce state machine

| Current state | Event / guard | Next state | Atomic side effects |
|---|---|---|---|
| — | Admin biometric OK → `CreateInvite` | `ACTIVE` | Generate `inviteId`/`inviteSecret`, insert row with expiry `now+5m`, render QR |
| `ACTIVE` | Timeout reached OR user taps Cancel/Regenerate OR joiner SAS mismatch | `BURNED` / `EXPIRED` | Mark state terminal in SQL transaction; close bootstrap listener for that nonce |
| `ACTIVE` | Clock now > expiry at bootstrap HMAC verification | `EXPIRED` | Reject handshake, mark `EXPIRED`, burn nonce (no reactivation) |
| `ACTIVE` | Admin & joiner SAS confirmed AND attestation passed AND valid PoP | `CONSUMED` | One Room transaction: roster upsert + signed delegation + push tuple + `state=CONSUMED` |
| `CONSUMED` / `BURNED` / `EXPIRED` | Any subsequent bootstrap attempt with same `inviteId` | Same terminal state | Reject immediately without network callback to OpenMLS |

#### 6.3.2 App & vault lock state machine

| State | Meaning | Transitions |
|---|---|---|
| `FULLY_UNLOCKED` | User unlocked vault within session; DB open; private envelope key or session key in RAM | Auto-lock timer → `VAULT_LOCKED`; Panic Lock → `VAULT_LOCKED` (Standard) or `STRICT_LOCKED` (Strict); background timer → configured lock state |
| `VAULT_LOCKED` (Standard Mode) | Vault DEKs/private envelope key not in RAM; biometric-wrapped private key sealed; DB open for background Standard sync | Biometric success → `FULLY_UNLOCKED`; Passphrase recovery → `FULLY_UNLOCKED`; Mode switch to Strict + lock → `STRICT_LOCKED` |
| `STRICT_LOCKED` | SQLCipher handle closed; Rust plaintext caches cleared; incoming outer ciphertext staged only | Biometric/passphrase unlock → open DB → verify integrity → import staging in batches → `VAULT_LOCKED` or `FULLY_UNLOCKED` per unlock scope |
| `PANIC_LOCKING` | Transient synchronous lock action (target completes <300 ms UI block) | Executed on high-priority lock path: close viewers/handles first → wipe RAM keys → close DB if Strict → transition to `VAULT_LOCKED` or `STRICT_LOCKED` |

#### 6.3.3 Outgoing message delivery state machine

| Current state | Event / guard | Next state | UI label derived |
|---|---|---|---|
| `DRAFT_LOCAL` | User taps Send; SQL transaction inserts Message + Outbox | `QUEUED_LOCAL` | `Queued on this device` |
| `QUEUED_LOCAL` | Outer envelope delivered to ≥1 online relay cache peer and relay receipt confirmed, no target device ack | `CACHED_RELAY` | `Waiting via family peer` |
| `QUEUED_LOCAL` / `CACHED_RELAY` | Encrypted delivery ack verified from ≥1 active recipient device (excluding sender’s own other devices unless policy counts sender sync separately) | `DELIVERED` | `Delivered to <Name>` (with X/Y device detail) |
| `DELIVERED` | Verified read ack from target member device AND chat read-receipt setting enabled | `SEEN` | `Seen` |
| `QUEUED_LOCAL` | User taps Cancel pending while still `QUEUED_LOCAL` and no relay/target ack recorded | `CANCELLED_LOCAL` | Removed locally (no delete tombstone needed) |
| Any non-terminal | User taps Delete for everyone / timer expires | `PURGED` or tombstone marker | Removed or `Message deleted by …` |

> Delivery status `DELIVERED` never regresses to `CACHED_RELAY` on UI display even if relay acks arrive late. `SEEN` disabled in settings never computed.

### 6.4 STRIDE threat model by subsystem

| Subsystem | STRIDE threats | Mitigations (design sections) | Residual risk / accepted limit |
|---|---|---|---|
| **Enrollment / QR** | **S:** forged admin QR or spoofed admin key → pinned genesis hash, admin signature, ephemeral QR bootstrap TLS key, SAS transcript binding. **T:** modified `targetMemberId` or role → covered by canonical admin signature and signed transcript. **R:** admin denies inviting → signed roster delegation logged with inviteId in `SecurityAuditEvent`. **I:** inviteSecret leaked via screenshot → 5-min expiry + single-use + `FLAG_SECURE`. **D:** replayed QR or repeated bad HMAC attempts → nonce burn on failure and single-use state. **E:** regular member creates invite → policy restricts invite signing keys to active admin role in roster. | Section 8 enrollment LLD, Section 2.3 (`UC-02`) | Shoulder surfing of QR within 5 min still requires physical proximity/SAS mismatch — human SAS verification is final check. |
| **Keystore & biometrics** | **S:** UI callback spoof → hardware `CryptoObject` enforcement. **T:** DB wrapper blob swap → AEAD IV/tag integrity + AAD binding key alias/purpose. **I:** hardware key export → non-exportable Keystore attributes. **D:** biometric lockout → passphrase recovery path. **E:** local attacker escalates via exported service → all non-UI components non-exported + UID checks. | Section 8.5, 8.6 | Rooted compromised live OS can call unlocked keys via hooking — advisory only. |
| **MLS state bridge** | **S:** unauth sender leaf → OpenMLS signature + roster mapping checks. **T:** rollback `group_states` to older snapshot → monotonic `storageVersion` CAS + handshake chain check; DB file rollback at rest protected by SQLCipher HMAC. **R:** commit source ambiguity → commit chain hash + sequencer signatures in `commit_log`. **I:** raw DEK/message in native heap → zeroize buffers, wipe caches on lock, bound lifetimes. **D:** malformed huge frames/native panics → pre-allocation length caps, `catch_unwind` on every JNI call. **E:** non-admin sneaks Add leaf → staged diff policy check before SQL commit. | Section 8.6 | Physical flash rollback of entire app data directory requires rooted OS (out of scope). |
| **Peer relay & sync** | **S:** spoofed `originDeviceId` → outer transport signature cross-certified by hardware device key. **T:** bit-flip ciphertext → outer signature + inner MLS AEAD integrity. **R:** origin denial → origin signature on outer envelope; sender membership record. **I:** relay reads chat → MLS ciphertext never decrypted for relay forwarding. **D:** relay storage/CPU exhaustion, ack-withholding → 72h TTL, 100 MB cap, per-origin quotas, sender keeps outbox until target ack (availability not dependent on single relay), sequence reconciliation from any peer. **E:** removed device injects envelopes → roster status check + transport key revocation. | Section 8.6 | Family relays observe origin/size/timing metadata. |
| **UnifiedPush / push sender** | **S:** stranger pushes wake spam → receiver accepts inner wake tickets only with valid active transport signature (ignored pushes still consume tiny system wake cost inherent to knowing endpoint). **T:** payload tamper → RFC 8291 GCM tag + inner ticket signature. **R:** wake origin ambiguity → signed `originDeviceId` inside ticket. **I:** push provider reads text → RFC 8291 + constant `rs=3072` size + minimal opaque ticket. **D:** push provider drops/delays → WorkManager fallback, peer poll on user foreground, multiple peer relays. **E:** leaked push tuple lets attacker wake → inner signature filter prevents arbitrary network scans; rotate endpoint on suspected leak. | Section 8.3, 8.6 | Endpoint URL leakage alone (without `p256dh`/`auth`) cannot produce valid RFC 8291 push on compliant distributor. |
| **Vault & backups** | **S:** forged manifest from non-scope group → manifest `scope` cross-checked against receiving MLS group type (Personal only in matching Self-Sync group) and writer signature. **T:** blob swap between versions → AAD binds `fileVersionId` + metadata hash; ciphertext SHA-256 verified. **R:** writer denies file version → signed manifest bytes. **I:** raw DEK leak when locked → immediate public-key sealed envelope intake. **D:** malicious restore KDF params cause OOM → strict bounds on Argon2 memory/iterations before running KDF. **E:** decompression/path traversal via filename → files stored by UUID `.svblob`, logical paths normalized/length-capped, never joined into filesystem paths. | Section 8.6 | Offline/un-synced removed devices retain old copies. |
| **Calls & WebRTC** | **S:** fake caller or MITM DTLS → SDP carried in MLS with verified sender + DTLS fingerprint match. **T:** signaling modification → MLS authentication. **I:** TURN reads media → SRTP encrypted end-to-end. **D:** call flood via push → inner signed ticket, Telecom rate policies, ring TTL 30s. **E:** non-invitee joins mesh call → signed `CallSession` participant allowlist + per-peer fingerprint verification. | Section 8.10 | Call metadata (who calls whom and when) visible locally to participants and partially to push timing observers. |
| **IPC (`:calls`, `:syncnet`)** | **S/E:** another Android app sends Binder commands → `android:exported="false"` + explicit signature permission + `Binder.getCallingUid()` equals own app UID check. **D:** oversized Binder transaction crashes app → never send media/files over Binder, only IDs/SDP, enforce payload cap and catch `TransactionTooLargeException` handled as structured error. **R/D:** crashed `:calls` leaves UI thinking mic live → Binder `linkToDeath` triggers immediate UI call state teardown and audio focus release. | Section 8.7 | Physical debugger/root attach out of scope. |

---

## 7. High-Level Design (HLD)

### 7.1 System context & process architecture

```text
                        INTERNET / WIDE AREA NETWORK
       ┌───────────────────────────────────────────────────────────┐
       │  Public ntfy push server (HTTPS; RFC 8291 opaque bodies)   │
       │  Public STUN server(s) (NAT binding discovery)            │
       │  Optional user-configured external TURN server (if set)    │
       └─────────▲──────────────────────────▲──────────────────────┘
                 │ HTTPS POST/WS            │ ICE/STUN/(TURN)
                 │                          │
   ┌─────────────┴──────────────────────────┴──────────────────────────────┐
   │ OTHER ENROLLED FAMILY DEVICES (each runs its own SVAKA instance)       │
   │  Reachable via LAN NSD, direct TCP/TLS, WebRTC ICE DataChannel,        │
   │  peer-assisted RelayEnvelope caches, offline hotspot, or USB bundle   │
   └─────────▲──────────────────────────▲──────────────────────────────────┘
             │ P2P E2EE / TLS 1.3 pinned│ LAN NSD / hotspot / SAF USB
┌────────────┴──────────────────────────┴─────────────────────────────────┐
│ THIS ANDROID DEVICE                                                     │
│                                                                         │
│  ┌─────────────────────── UnifiedPush Distributor App (ntfy) ─────────┐ │
│  │ Separate Android package/process · holds shared push socket ·      │ │
│  │ communicates with SVAKA via UnifiedPush IPC API only               │ │
│  └───────────────────────────────────▲────────────────────────────────┘ │
│                                      │ UnifiedPush IPC                  │
│  ┌───────────────────────────────────┴────────────────────────────────┐ │
│  │ SVAKA MAIN PROCESS (default package process)                       │ │
│  │  UI (Compose Graphite MVVM/UDF) ↔ ViewModels ↔ Domain Services     │ │
│  │  Roster/Keystore/Attestation · MLS Bridge API · Sync Engine        │ │
│  │  Vault Engine · Push-Up (RFC 8291) · Room + SQLCipher · Blobs      │ │
│  │  NO WebRTC native library loaded here during normal chat/vault use │ │
│  └───────────────▲────────────────────────────────────▲───────────────┘ │
│                  │ Binder IPC (non-exported, own UID) │ Binder IPC      │
│  ┌───────────────┴──────────────────┐  ┌──────────────┴────────────────┐ │
│  │ :calls PROCESS                   │  │ :syncnet PROCESS (transient)  │ │
│  │ WebRTC PeerConnection(s) for     │  │ WebRTC PeerConnection for     │ │
│  │ 1:1 and mesh calls · audio/video │  │ DataChannel sync bursts only  │ │
│  │ capture, codecs, DTLS-SRTP       │  │ STUN/ICE + DTLS · exits after │ │
│  │ exits/releases after call end    │  │ bounded batch (~10–60s)       │ │
│  └──────────────────────────────────┘  └───────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────┐
│ Proprietary Rust JNI Bridge (.so loaded by main process only for MLS/KDF)│
│  OpenMLS (Rust, synchronous calls) · Staged KV overlay · zeroize · Argon2id│
└─────────────────────────────────────────────────────────────────────────┘
```

### 7.2 Module decomposition and dependency rules

| Module (planned) | Responsibilities | Depends on | Must NOT depend on |
|---|---|---|---|
| `app` | Compose screens, navigation, ViewModels, manual DI graph, notification builders, `FLAG_SECURE` window controller, work scheduling | `mls-api`, domain facades from `sync`, `vault`, `calls`, `roster`, `auth-device` | Rust JNI directly, raw SQL, WebRTC native classes in main process |
| `auth-device` | Keystore key generation/attestation self-check, hardware attestation chain verifier on admin, `BiometricPrompt` controllers, recovery passphrase KDF wrapper, Family Recovery Kit generator/verifier, SAS derivation | `mls-api` (for Argon2id bridge only or dedicated KDF JNI), Tink, `strings.xml` resources | UI screens, Room DAOs outside injected repository interface |
| `roster` | Genesis canonicalization/verification, delegation & quorum chain validation, member/device records, invite nonce state machine, safety numbers, security audit log | Room (own DAOs via interfaces), Tink/JCA signatures, Kotlinx/Wire serializers | Network sockets, WebRTC |
| `mls-api` | Pure Kotlin data classes, sealed error types, safe opaque `GroupHandle` IDs, interfaces (`MlsEngine`, `StagedStorageTx`) | Kotlin stdlib, `kotlinx.coroutines` | Android UI, JNI classes, native pointer `Long` exposed publicly |
| `mls-bridge` | Two-crate Rust workspace split: **`svaka-core`** (pure Rust library: OpenMLS execution, staged KV overlay provider, canonical wire codecs, SAS/HKDF helpers, `zeroize`, Argon2id — no `jni` dependency, host-testable/fuzzable on macOS) + **`svaka-jni`** (thin `cdylib` JNI adapter + Kotlin loader: `JNIEnv` conversion and `catch_unwind` boundary only) | `svaka-core` used by `svaka-jni`; `mls-api` (Kotlin), OpenMLS crates, `jni` crate (only in `svaka-jni`) | `jni` dependency inside `svaka-core`; Android Activity/Context or file paths passed into Rust; direct SQL writes from Rust (SQLite transactions owned by Kotlin Room for atomicity) |
| `sync` | Family/1:1/Self-Sync group orchestration, commit sequencer & `commit_log`, KeyPackage pools, outbox, relay cache, sequence reconciliation, dedup ledgers, backfill, disappearing timers, FTS search, `.svsync` bundles | `mls-api`, `roster`, `transport`, Room, Paging 3 | WebRTC `PeerConnection` classes directly (uses `transport` interface so `:syncnet` remains isolated) |
| `transport` | `Transport` interface, LAN NSD + pinned TLS 1.3 sockets, `:syncnet` IPC client to DataChannel worker, offline LocalOnlyHotspot manager and Wi-Fi QR builder | `roster` device keys interface (pinned pubkey lookup), Android network APIs | Room DB schema details (passes byte frames to callbacks/repository interfaces) |
| `push-up` | UnifiedPush connector registration, subscription tuple store (encrypted DAO), RFC 8188/8291 encoder, HTTP POST client, inner ticket sign/verify + replay table, self-test | `roster` transport cert lookup, Tink, OkHttp, UP connector | Chat message contents, vault filenames, Firebase classes |
| `vault` | `.svblob` store, reference counting, Tink `StreamingAead` pipelines, sealed DEK envelopes, manifests/version DAG/trash, byte-range downloader, encrypted thumbnail store, Media3 `DataSource`, PDF RAM seek adapter, SAF export, encrypted backup/restore | Tink, Media3, Room, `mls-api` (DEK delivery message types via domain callback) | Direct OpenMLS state mutation (sends requests via `sync` facade) |
| `calls` | **Only module packaged/loaded in `:calls` process** — WebRTC `PeerConnection` factory, 1:1 and mesh peer management, audio device module, stats collector, IPC Binder service | WebRTC prebuilt library, IPC parcel types | Room DB access from `:calls` (main process persists call history via IPC results — keeps DB single-owner) |

> **Single-writer principle:** Only the main process opens Room/SQLCipher. `:calls` and `:syncnet` **never open the database directly** — they receive already-authenticated configuration/signaling and return byte envelopes/results over Binder IPC, and main process persists atomically. This avoids SQLite multi-process lock contention and key-passphrase sharing.

### 7.3 Subsystem architecture (high-level)

#### A. Identity, Roster, and Authentication Service (AS)
- [ ] **Genesis root of trust:** Founding hardware Keystore public key(s) embedded in canonical signed Genesis. Every `Device` authorization traces via signed delegations to genesis founding key(s) and active role/quorum policy.
- [ ] **Role & quorum engine:** Pure deterministic verifier function `verifyActionAuthority(action, rosterState, signatures): VerificationResult` shared by local admin UI and remote peer commit policy checks so local UI cannot promise an action peers will reject.
- [ ] **Safety numbers & transparency:** Append-only signed roster version log with monotonic `rosterVersion` and `previousRosterHash`. Each device verifies monotonic chain; forks or version rollback trigger security alert and halt automatic trust of new devices until manually reviewed.

#### B. MLS Messaging (OpenMLS) & Group Topology
Three group classes with explicit membership policy predicates executed on staged diffs:

| MLS group class | Member leaves allowed | Policy predicate on staged tree diff | Sequencer authority |
|---|---|---|---|
| `FAMILY` (one per family) | All active `deviceId`s of all `ACTIVE` members | Added leaves must be `ACTIVE` roster devices with valid device delegation; removals must match signed device revocation / complete person removal / authorized self-leave; non-admin cannot add/remove others | Active family admin sequencer per group policy lease |
| `DIRECT` (one per unordered pair of human `memberId`s) | All active `deviceId`s of member A + all active `deviceId`s of member B (A ≠ B) | Leaf `memberId` set after diff must equal exact set `{memberA, memberB}` intersected with active members; no third `memberId` ever admitted; removals only of revoked devices of A or B (or voluntary leave rules) | Active sequencer role assigned in signed group creation parameters (default initiating admin / designated member device priority list agreed at group creation) |
| `SELF_SYNC` (one per `memberId`) | Only active `deviceId`s belonging to one `memberId` | Every resulting leaf’s mapped `memberId` equals fixed owner `memberId` and device is `ACTIVE` in roster; removed leaves only owner’s devices | Sequencer among owner `memberId`’s own active devices ordered by roster device priority |

> **Group creation consistency:** `groupId` MLS identifier is random 32 bytes generated by group creator and embedded in signed `ConversationDescriptor` carrying `conversationId`, participant `memberId` set (for `DIRECT`/`SELF_SYNC` ownership scope), cipher suite, roster version at creation, and creator signature. Peers reject a ConversationDescriptor whose declared scope conflicts with its members.

**Deterministic sequencer defaults & group bootstrap ordering:**
- [ ] `ConversationDescriptor` carries an explicit `sequencerPriorityDeviceIds` list fixed at creation (not dependent on current network state): for `FAMILY`, ordered active founding/co-admin device IDs; for `DIRECT(A,B)`, member A’s active device IDs sorted by roster join order followed by member B’s active device IDs sorted by roster join order; for `SELF_SYNC(M)`, owner M’s active device IDs sorted by roster join order. Any active device in this list may request/claim the sequencer lease via valid `SequencerGrant` (`INIT` grant signed at group creation for the first listed active device). Timeout alone never self-promotes without a valid grant (`Algorithm B`).
- [ ] Group `DIRECT` and `SELF_SYNC` membership additions can be proposed by any current participant device belonging to the target `memberId` (add/remove of own `memberId`’s devices requires only that owner’s authorization plus valid family device delegation); the group’s current sequencer still orders the commit into canonical `commit_log`.
- [ ] **Mandatory post-enrollment group-join sequence:** a newly enrolled device first receives and verifies **signed roster versions + all applicable `ConversationDescriptor`s** (over enrollment-authenticated channel or bootstrap group) → only then uploads its fresh single-use KeyPackage pools to the listed `sequencerPriorityDeviceIds` of each group → then sequencers build Add commits and deliver `Welcome` messages. No device is added to a group before it has the verified `ConversationDescriptor` for that group, so an unsolicited `Welcome` can be validated against a known group scope.

#### C. Commit Sequencing & KeyPackage Delivery Plane
- [ ] Separates **sequenced epoch transitions** (commits) from **epoch-tolerant application messages** (chat text/files keys).
- [ ] Sequencer orders commits in canonical `commit_log` chain; staged policy diff runs before any local DB commit.
- [ ] Single-use KeyPackages allocated from sequencer pools with atomic SQL pop; last-resort fallback explicit and rotated.

#### D. Transport, Outbox & Peer-Assisted Relay Plane
- [ ] `Transport` abstraction exposes `connect(peerHint): PeerSession`, `send(frame)`, `incomingFrames(): Flow<VerifiedFrame>`, `close()`, and `capabilities` (LAN, direct TCP, DataChannel, offline hotspot).
- [ ] Outer `RelayEnvelope` transport format decouples routing/retry from inner MLS message format.
- [ ] Store-and-forward via family peer caches plus sender outbox with target acknowledgments.
- [ ] Offline internet-outage transports: LocalOnlyHotspot + NSD/IP + pinned TLS, and `.svsync` file bundles via SAF.

#### E. Push Wake Plane (UnifiedPush/ntfy)
- [ ] Replaces server push with peer-originated RFC 8291 POSTs to receiver’s push endpoint.
- [ ] Pushes carry only small signed opaque wake tickets — content is always pulled over P2P afterward.
- [ ] Endpoint rotation and revocation cleanup integrated with roster lifecycle.

#### F. Vault & Backup Plane
- [ ] Two vault scopes (`FAMILY` in Family MLS group, `PERSONAL` in Self-Sync MLS group) sharing one cryptographic blob engine.
- [ ] Immutable content-addressed-ish ciphertext blobs with per-version random DEKs, sealed DEK storage, version DAG, conflict branches, and tombstones.
- [ ] Media playback and PDF viewing operate without persistent plaintext files.
- [ ] Passphrase-encrypted portable backups with staged restore and hardware re-wrapping.

#### G. Calling Plane (`:calls` process)
- [ ] Isolated WebRTC engine; main process orchestrates MLS signaling, push ringing, Telecom integration, and encrypted call history persistence.
- [ ] 1:1 and participant-admitted small mesh sessions; DTLS fingerprint bound to MLS-verified peer device key.

#### H. UI Architecture (`Graphite` MVVM / Unidirectional Data Flow)
- [ ] Each screen has a ViewModel exposing immutable `StateFlow<UiState>` and accepting sealed `UiAction` intents.
- [ ] Repository flows combine Room Paging flows (messages/files), connection state flows, and roster verification state; `flatMapLatest` for selected conversation avoids stale emissions.
- [ ] **Security lock state is authoritative synchronous state, never a losable one-shot event:** Panic Lock, auto-lock timeout, Strict lock, and member revocation clear RAM keys and update a `StateFlow<LockState>` **synchronously inside the lock controller on trigger** (`NonCancellable` for the brief RAM key wipe) — UI renders from that `StateFlow`. Transient non-critical side effects (snackbar confirmations, benign navigation prompts) use a bounded `Channel(BUFFERED)` (never `DROP_OLDEST` for security-relevant notices; for notices that must survive a paused collector, store pending items with unique IDs in RAM/DB and `acknowledge(id)` after handling). Never wrap `Flow`/`StateFlow` collectors in broad `catch (e: Exception)` without rethrowing `CancellationException`.
- [ ] WorkManager only for deferrable background reconciliation and maintenance; active sync on push callback uses connector-supported short execution scope plus expedited WorkManager fallback when needed (verified in W1C on target API levels).

### 7.4 End-to-end sequence flows (high-level)

#### Sequence 1 — Secure Enrollment (`UC-02`)

```text
Admin App                 Joiner App                 Android Keystore / Local Services
   │                          │                                   │
   │─ BiometricPrompt OK ────────────────────────────────────────►│
   │─ Create inviteId, inviteSecret, K_bootstrap (ephemeral P-256) │
   │─ Sign canonical QRInvite ─► Render QR (FLAG_SECURE, 5m)        │
   │                          │                                   │
   │   ◄──────── QR scan (CameraX + ZXing) ────────────────────────│
   │                          │─ Verify admin sig, expiry, genesisHash
   │                          │─ Generate Keystore Root Key(challenge=H(inviteId||joinNonce)) + attestation chain
   │                          │─ Generate SQLCipher key, VaultEnvelopeKeyPair, MLS KeyPackages, UP subscription
   │                          │─ BiometricPrompt CryptoObject seals VaultEnvelopePrivateKey
   │                          │                                   │
   │  ◄── TLS 1.3 pinned to QR K_bootstrap_pub ────────────────────│
   │  ◄── HMAC proof(joiner, inviteSecret, transcriptHash) ────────│
   │  ─── HMAC proof(admin,  inviteSecret, transcriptHash) ───────►│
   │  ◄── Attestation chain, PoP sig, MLS bindings, SignedKeyPackages, PushTuple (inside encrypted TLS) ─│
   │                          │                                   │
   │─ Verify attestation chain (roots, CRL, level, boot, challenge) │
   │─ Both compute SAS = F(transcriptHash, pubkeys) ───────────────►│ (Joiner screen shows same SAS)
   │─ User A taps Codes match ─┤─ User B taps Codes match ─────────┤ (Either mismatch/cancel -> BURN nonce both sides)
   │─ One SQL TX: consume inviteId, insert Member/Device/Delegations/PushTuple, append SecurityEvent
   │─ Signed roster version + ConversationDescriptors fanout/sync ─► all devices + joiner first
   │─ Joiner uploads fresh KeyPackage pools to group sequencers of known groups
   │─ Sequencers build MLS Add commits (Commit -> existing members only; Welcome -> joiner only)
```

#### Sequence 2 — Chat Send / Offline Relay / Delivery Ack

```text
Sender                 Family Relay Peer(s)            Recipient Device               Push Provider
  │                          │                                │                           │
  │─ MLS encrypt (staged) ──►│                                │                           │
  │─ SQL TX: Message + FTS + Outbox + Outbox relay copies      │                           │
  │─ Direct P2P send (if target online) ──────────────────────►│                           │
  │─ Send outer signed RelayEnvelope to reachable family relays│                           │
  │                          │─ Verify outer sig, quota, TTL ──┤                           │
  │                          │─ Store exact bytes (NO MLS decrypt for relay)               │
  │─ POST RFC 8291 coalesced PushTicket (TTL short) ──────────────────────────────────────►│─ push ─►│
  │                          │                                │◄─ UnifiedPush wake ────────┤
  │                          │◄─ Sequence reconciliation request / pull missing originSeq ranges
  │                          │── Deliver exact RelayEnvelope bytes ─►│                     │
  │                          │                                │─ Dedup ledger check (skip if processed)
  │                          │                                │─ MLS decrypt (staged) -> SQL TX insert
  │                          │                                │─ Encrypted delivery ack ─► Sender
  │◄── Delivery ack ─────────┼────────────────────────────────┤ Sender updates UI `Delivered`
```

#### Sequence 3 — Vault Locked Intake and Biometric Open

```text
Background Sync (Standard Mode)             User (later unlock)
  │ MLS decrypt VaultFileKey in RAM          │
  │ Extract raw DEK (byte[])                 │
  │ sealed = Tink.HybridEncrypt(pubEnvelopeKey, DEK, AAD=fileVersionId||manifestHash)
  │ SQL insert sealed_dek_envelopes(sealed)  │
  │ DEK.fill(0); zero native copies          │
  │ (Optional) byte-range download .svblob (still encrypted, no DEK written)                 │
  │                                          │
  │                               BiometricPrompt(Cipher wrapped by Keystore BiometricKey)
  │                                          │─ onAuthenticationSucceeded(cipher.authenticated)
  │◄── privateEnvelopeKey = cipher.doFinal(storedEncryptedPrivateKey) (RAM only) ───────────┤
  │ DEK = Tink.HybridDecrypt(privateEnvelopeKey, sealedDek, AAD) → RAM session cache         │
  │ Open file via Media3 custom DataSource / image stream / PDF RAM seek FD (no disk plaintext)│
  │ Auto-lock timer fires (or Panic Lock) → close streams/players/FDs → zero RAM session → Vault Locked │
```

#### Sequence 4 — Revoke Device / Remove Person

```text
Admin UI (biometric confirm) → Roster Revocation Record signed by Admin Keystore key
  → Local SQL transaction updates Device/Member status and removes push_targets rows
  → Gossip signed Revocation Record + new RosterVersion to all active peers via MLS control
  → For each affected MLS group (Family, relevant 1:1, owner Self-Sync):
        Group sequencer builds MLS Remove proposals covering target leaf indices
        Group sequencer commits ordered MLS Commit on commit_log chain
        All online/offline peers fetch missing commit chain and apply via Stage→PolicyDiff→SQL TX
  → Revoked device’s subsequent envelopes rejected at outer signature/MLS epoch checks
```

---

## 8. Low-Level Design (LLD)

### 8.1 Module API contracts (Kotlin interfaces & Rust JNI boundary)

> Signatures below are normative interface contracts for implementation (minor type/package renames allowed in code review without changing semantics). All `Result` returns use explicit domain errors — no bare exceptions across module boundaries for expected failures.

#### 8.1.1 MLS bridge API (`mls-api`)

```kotlin
@JvmInline
value class MlsClientHandle(val id: Long)   // Opaque bridge session handle — NEVER stored in Room

@JvmInline
value class StagedTxToken(val token: Long) // Single-use staged operation token owned by bridge, ≤60s TTL in memory

data class GroupMeta(
    val groupId: ByteArray,          // 32B
    val epoch: ULong,
    val storageVersion: Long,
    val lastCommitSeq: Long,
    val lastCommitHash: ByteArray,   // 32B
    val leafDeviceIds: List<ByteArray>
)

data class DecodedAppMessage(
    val groupId: ByteArray,
    val senderLeafIndex: UInt,
    val senderDeviceId: ByteArray,   // resolved via leaf credential identity + verified binding
    val plaintextBytes: ByteArray,
    val mlsCiphertextHash: ByteArray // SHA-256 of exact serialized MLS ciphertext processed
)

data class OutboundMlsArtifact(
    val kind: ArtifactKind,          // COMMIT, WELCOME, PROPOSAL, APPLICATION, EXTERNAL_COMMIT
    val wireBytes: ByteArray,        // exact OpenMLS serialized MLSMessage bytes
    val targetDeviceIds: List<ByteArray> // routing hint (empty = broadcast to group members)
)

enum class ArtifactKind { COMMIT, WELCOME, PROPOSAL, APPLICATION }

data class KeyPackageBatch(
    val publicPackagesTls: List<ByteArray>,
    val lastResortPublicTls: ByteArray
)

data class StagedOutcome(
    val txToken: StagedTxToken,
    val baseStorageVersion: Long,
    val nextEpoch: ULong,
    val commitSeqIfCommit: Long?,
    val commitHashIfCommit: ByteArray?,
    val beforeDeviceIds: List<ByteArray>,
    val afterDeviceIds: List<ByteArray>,
    val decodedAppMessages: List<DecodedAppMessage>,
    val outboundArtifacts: List<OutboundMlsArtifact>,
    val statePayloadBytes: ByteArray   // Self-describing encoded KV overlay delta produced by Rust staged provider
)

interface MlsEngine {
    // CONTRACT: all methods below are SYNCHRONOUS (non-suspend) blocking JNI calls.
    // They MUST be invoked via withContext(mlsDispatcher) from coroutines — never on Main.
    // Running them synchronously inside database.runInTransaction { } allows Room transaction + Rust
    // commit/abort to execute on the SAME thread with zero suspension points between SQL commit and cache publish.

    fun createClient(deviceId: ByteArray, initialStateBlob: ByteArray?): Result<MlsClientHandle>
    fun closeClient(handle: MlsClientHandle)
    fun generateKeyPackages(count: Int): Result<KeyPackageBatch>
    fun lastResortKeyPackage(): Result<ByteArray>

    // Local group creation (group_states does NOT exist yet -> baseStorageVersion == 0, newGroup = true)
    fun stageCreateGroup(
        groupId: ByteArray,
        initialMembersSignedKeyPackages: List<ByteArray>,
        conversationId: ByteArray
    ): Result<StagedOutcome>

    // Joining a brand-new group from Welcome (no group_states row exists yet -> baseStorageVersion == 0)
    fun stageJoinFromWelcome(welcomeMlsBytes: ByteArray): Result<StagedOutcome>

    // Staged operations on existing groups (baseStorageVersion = current committed version)
    fun stageOutgoingApplication(groupId: ByteArray, plaintext: ByteArray): Result<StagedOutcome>
    fun stageProcessIncoming(groupId: ByteArray, mlsMessageBytes: ByteArray): Result<StagedOutcome>
    fun stageAddMembers(groupId: ByteArray, signedKeyPackagesCanonical: List<ByteArray>): Result<StagedOutcome>
    fun stageRemoveDevices(groupId: ByteArray, targetDeviceIds: List<ByteArray>): Result<StagedOutcome>
    fun stageSelfUpdate(groupId: ByteArray): Result<StagedOutcome>

    // Post-SQL-commit / rollback pairing (called on mlsDispatcher on the same thread, no suspension between).
    // For local committer outcomes, commitStaged merges the local PendingCommit (OpenMLS merge_pending_commit)
    // exactly once. Callers also insert commit_hash into commit_log and processed_mls_ciphertext_hashes in
    // the same SQL TX so later relay echoes of our own commit hit dedup before calling OpenMLS.
    fun commitStaged(txToken: StagedTxToken): Result<GroupMeta>
    fun abortStaged(txToken: StagedTxToken)

    fun reloadGroupFromStorage(groupId: ByteArray, storageVersion: Long, statePayload: ByteArray): Result<GroupMeta>
    fun inspectTreeDeviceIds(groupId: ByteArray): Result<List<ByteArray>>
    fun currentGroupAuthenticator(groupId: ByteArray): Result<ByteArray> // MLS epoch authenticator
}
```

**`StagedOutcome` additional required fields (extend data class above):**
- [ ] Add `val newGroup: Boolean` (`true` only for `stageCreateGroup` and `stageJoinFromWelcome` results, where `baseStorageVersion == 0`) and `val groupId: ByteArray` (derived from OpenMLS group context, never trusted from outer hint alone) and `val conversationId: ByteArray` (verified from our already-accepted `ConversationDescriptor` mapping, never invented by an untrusted Welcome).
- [ ] Add `val consumedKeyPackageHashes: List<ByteArray>` (KeyPackages consumed by Welcome join so OpenMLS deletes private init keys and local `issued_key_package_log`/pool cleanup updates consistently in the same transaction) and `val localCommitPendingMerged: Boolean` (`true` for local committer `stageCreateGroup`/`stageAddMembers`/`stageRemoveDevices`/`stageSelfUpdate` outputs once committed), `val selfCommitCiphertextHash: ByteArray` (SHA-256 of local committer’s serialized commit MLS bytes — recorded in `processed_mls_ciphertext_hashes` inside commit TX), and `val selfCommitWireBytes: ByteArray?` (exact serialized local commit MLS bytes for `commit_log` and outbox fanout).

**`private external` Kotlin JNI boundary rules (`svaka-jni` crate):**
- [ ] Declare raw `external` methods **`private`** on an internal `NativeMlsJni` object annotated `@Keep` (`androidx.annotation.Keep`) plus explicit R8 `-keep class **NativeMlsJni { *; }` rules verified in release-mode tests. Expose public non-suspend Kotlin wrappers (`SvakaMlsBridge`) that validate non-empty arrays and enforce maximum byte lengths (`≤16 MiB` absolute cap; per-call tighter caps: e.g. `≤1 MiB` MLS frame, `≤4 MiB` state snapshot/delta, `≤256 KiB` KeyPackage wrapper) **before** calling JNI.
- [ ] Inside every native Rust JNI function, check `jbyteArray` non-null and `GetArrayLength` bounds **again before copying** (never trust caller length parameters blindly). Use `jni` crate’s region-copy API (`env.convert_byte_array(&arr)` which performs `GetByteArrayRegion`-style copying into an owned `Vec` — **never** pin Java arrays with `get_byte_array_elements` and never `into_raw()` unpinned pointers).
- [ ] Never return binary or untrusted text bytes via `NewStringUTF` (raw bytes are not Modified UTF-8 safe and embedded NULs truncate strings). Return `jbyteArray` via `env.byte_array_from_slice(&out)` (or typed Java `ByteArray`/`Bundle` of primitives/strings only after validating UTF-8 string content) and check `jni` `ExceptionCheck` after every JNI operation before calling further JNI functions; release local references before returning on pending exceptions so JVM exceptions propagate cleanly to public wrapper which converts them into typed `ErrorCode` results.
- [ ] Never store `JNIEnv` or local `JObject`/`JByteArray` references in Rust `static` or global state (`jni` crate lifetime types enforce local scope — never `mem::forget` a `JObject`). If Rust ever spawns threads that call back into JVM (avoid in `svaka-core` design — bridge is strictly synchronous Kotlin-caller-driven on `mlsDispatcher`), cache only `JavaVM` and promote objects to `GlobalRef` under a `Mutex`, use `AttachCurrentThread`/`DetachCurrentThread` symmetrically, and never call JNI while an exception is pending. Keeping bridge strictly synchronous eliminates cross-thread callback and pending-exception hazards entirely.
- [ ] **No file path strings across JNI:** `svaka-jni` and `svaka-core` never open file paths passed from Kotlin (`jstring` paths never passed to `File::open`) — all Rust MLS/storage operations take and return bounded byte arrays. Kotlin/Tink handles all `.svblob` and SAF file I/O using `ParcelFileDescriptor`/`InputStream`/`OutputStream` on Kotlin threads, eliminating native file-path TOCTOU races.
- [ ] Rust native handle registries in `svaka-jni` behind `Mutex<HashMap<u64, Entry>>` keyed by random non-sequential 64-bit IDs (`rng.next_u64()`, never sequential counters that allow handle guessing within JNI callers; collision loop until unique). **Never** pass raw Rust pointers (`Box::into_raw`) as Kotlin `Long` handles (prevents stale-pointer UAF from forged/stale handles). Handles own their resources via RAII `Drop` — `closeClient` removes entry and drops it; `Drop` zeroizes transient key buffers via `zeroize`.
- [ ] Wrap every JNI export body in `jni_guard` using `std::panic::catch_unwind(AssertUnwindSafe(...))` (Rust profile `panic = "unwind"` — `panic=abort` would kill process instead of returning structured error; W1A benchmark impact recorded). Convert caught panics into structured `E-3009 NATIVE_BRIDGE_PANIC` byte-array error envelopes with no secret material in error text. Do not hold any `Mutex` lock across a fallible operation that could poison it unrecoverably — handle `PoisonError` by recovering inner map and forcing cache reload from SQLCipher on next call.
- [ ] **Native symbol hardening & CI symbol gate:** build `svaka-jni` `cdylib` with hidden default symbol visibility (`.cargo/config.toml` target rustflags `-C link-arg=-fvisibility=hidden` and `-C link-arg=-Wl,--exclude-libs,ALL` — verify Rust `#[no_mangle] extern "system"` JNI functions remain exported by explicit visibility/link attributes; test on actual NDK clang/lld). Add CI check using NDK `llvm-nm -D --defined-only` on the release `.so` asserting exported dynamic symbols are **only** the expected `Java_*` JNI entry points (no OpenMLS or Rust internal symbols exported — shrinks attack surface and symbol footprint).
- [ ] Approved Rust zeroization primitives only: `zeroize::Zeroize::zeroize()` and `zeroize::Zeroizing<T>` (drop-based) and `#[derive(ZeroizeOnDrop)]` — never plain `memset`/`ptr::write_bytes` (subject to compiler dead-store elimination; zeroize crate uses volatile writes + compiler fence). Use `&[u8]` borrowed slices when passing to OpenMLS APIs instead of unnecessary `.to_vec()`/`clone()` copies; where OpenMLS necessarily allocates internal `Vec`s, drop them promptly and never assert that third-party OpenMLS heap allocations are all wiped — document scope of bridge zeroization honestly in zeroize-audit reports.

#### 8.1.2 Roster & authority API

```kotlin
data class EnrollmentRequest(
    val qrInviteBytes: ByteArray,
    val bootstrapTranscriptBytes: ByteArray,
    val joinerAttestationChainDer: List<ByteArray>,
    val joinerKeystorePubSec1: ByteArray,
    val joinerPopSignatureRaw: ByteArray,
    val signedKeyPackages: List<ByteArray>,
    val pushSubscription: PushCapability,
    val transcriptHash: ByteArray
)

sealed interface AuthorityVerdict {
    data object Allowed : AuthorityVerdict
    data class Denied(val code: ErrorCode, val detail: String) : AuthorityVerdict
}

interface RosterService {
    fun genesis(): FamilyGenesis
    suspend fun issueInvite(mode: InviteMode, targetMemberId: ByteArray?, role: MemberRole): Result<QrInvite>
    suspend fun burnInvite(inviteId: ByteArray): Result<Unit>
    suspend fun verifyAndStageEnrollment(req: EnrollmentRequest): Result<VerifiedEnrollment>
    suspend fun commitVerifiedEnrollment(verified: VerifiedEnrollment): Result<CommitResult> // single Room TX
    suspend fun computeSasWords(transcriptHash: ByteArray, joinerKeystorePub: ByteArray, joinerMlsPub: ByteArray): List<String>

    fun verifyMemberSafetyNumber(memberId: ByteArray): ByteArray
    suspend fun recordSafetyVerification(memberId: ByteArray, expectedPubkeysHash: ByteArray): Result<Unit>

    // Pure deterministic policy verification (no side effects) — shared by UI and staged MLS diff validator
    suspend fun evaluateMembershipDiff(
        groupId: ByteArray,
        conversationType: ConversationType,
        beforeDeviceIds: List<ByteArray>,
        afterDeviceIds: List<ByteArray>,
        commitSignerDeviceId: ByteArray,
        authorizationsPresent: List<ByteArray> // signed revocations/invites/delegations referenced in commit context
    ): AuthorityVerdict

    suspend fun revokeDevice(deviceId: ByteArray): Result<Unit>
    suspend fun removeMember(memberId: ByteArray): Result<Unit>
    suspend fun demoteAdmin(memberId: ByteArray, quorumSignatures: List<ByteArray>): Result<Unit>
    suspend fun createSequencerTermGrant(groupId: ByteArray, newTerm: ULong, quorumSignatures: List<ByteArray>): Result<ByteArray>
}
```

#### 8.1.3 Transport, Sync & Push interfaces

```kotlin
data class PeerEndpointHint(val host: String, val port: Int, val kind: HintKind) // LAN_IP, MANUAL_IP, HOTSPOT_IP

interface PeerTransport {
    val transportType: TransportType // LAN_TLS, REMOTE_DATA_CHANNEL, HOTSPOT_TLS
    suspend fun startListening(onFrame: suspend (VerifiedPeerFrame) -> Unit): Result<Unit>
    suspend fun connectTo(peer: DeviceDescriptor, timeoutMs: Long): Result<PeerSession>
    suspend fun closeAll(): Unit
}

interface PeerSession {
    val remoteDeviceId: ByteArray
    suspend fun sendFrame(frameBytes: ByteArray): Result<Unit> // bounded ≤ maxFrameBytes; length-prefixed
    suspend fun close(): Unit
}

data class VerifiedPeerFrame(
    val originDeviceId: ByteArray,      // authenticated during session handshake via cross-certified transport key
    val payload: ByteArray
)

interface PushSender {
    suspend fun sendPush(capability: PushCapability, ticketBytes: ByteArray, isCall: Boolean): Result<Unit>
}

interface VaultService {
    suspend fun importFileToVault(sourceUri: Uri, scope: VaultScope, folderPath: String, displayName: String): Flow<VaultProgress>
    suspend fun lockVaultNow(): Unit
    suspend fun panicLock(): Unit
    suspend fun clearEncryptedThumbnailCache(): Result<Long> // bytes freed
    suspend fun computeStorageBreakdown(): StorageBreakdown
}
```

### 8.2 Error model & error code registry

Expected failures return typed results with stable numeric codes so UI strings and retry behavior never depend on exception message text. Codes persist in diagnostic logs (never payload bytes).

| Code | Symbol | Meaning | Retryable? | Required user/system action |
|---|---|---|---|---|
| `E-1001` | `WIRE_MALFORMED` | Invalid CBOR/Protobuf, trailing bytes where forbidden, non-canonical encoding | No | Drop packet; count origin strike for rate limit |
| `E-1002` | `FRAME_TOO_LARGE` | Declared length exceeds layer maximum before allocation | No | Close frame stream immediately (anti-OOM) |
| `E-1003` | `PROTOCOL_VERSION_UNSUPPORTED` | Major version outside supported range | No | Prompt `Update SVAKA` if remote newer |
| `E-2001` | `INVITE_SIGNATURE_INVALID` | QR admin signature fails | No | Reject QR; show invalid invite |
| `E-2002` | `INVITE_EXPIRED` | Current time > invite expiry (beyond 60s skew tolerance) | No | Burn nonce; ask admin for fresh QR |
| `E-2003` | `INVITE_ALREADY_USED` | Nonce in terminal state | No | Reject silently at protocol; log audit event |
| `E-2004` | `INVITE_NONCE_BURNED` | Prior SAS mismatch/cancel burned nonce | No | Request new QR |
| `E-2005` | `BOOTSTRAP_PSK_PROOF_FAILED` | HMAC mismatch during bootstrap | Burn nonce (anti-online-guessing) | Close channel immediately |
| `E-2006` | `ATTESTATION_CHAIN_UNTRUSTED` | Root/signature/CRL revocation/security-level check fails | No | Block enrollment; show exact failed check |
| `E-2007` | `ATTESTATION_CRL_STALE` | Offline CRL age exceeds policy warning threshold | Policy decision | Show CRL age warning on admin screen; require admin override confirmation or block per setting |
| `E-2008` | `SAS_MISMATCH_OR_CANCELLED` | User tapped mismatch or canceled SAS | Burn nonce | Show cancelled; do not write roster |
| `E-2009` | `TARGET_MEMBER_MISMATCH` | Device claims memberId inconsistent with admin invite target | No | Reject enrollment |
| `E-2010` | `QUORUM_INSUFFICIENT` | M-of-N signatures < required threshold or invalid signer role | No | Prompt to gather required co-admin approvals |
| `E-3001` | `MLS_DECRYPT_AUTH_FAILED` | OpenMLS authentication/tag failure | Do not re-feed same ciphertext | Record ciphertext hash? **Do not** mark as processed in `processed_mls_ciphertext_hashes` unless duplicate confirmed — store hash in `rejected_ciphertext_quarantine` with count cap so repeated attacks do not repeatedly run crypto, without blocking legitimate future bytes (bytes immutable hash → if bytes identical and failed auth once, deterministic fail → safe to quarantine by hash). |
| `E-3002` | `MLS_EPOCH_GAP_MISSING_COMMITS` | Message references epoch not yet reached | Retry after commit fetch | Fetch missing `commit_log` range from peers then retry |
| `E-3003` | `MLS_POLICY_REJECTED` | Staged diff fails roster/policy check | No | Abort staged token; audit event; alert security log |
| `E-3004` | `MLS_COMMIT_CHAIN_MISMATCH` | `commitSeq` or `previousCommitHash` mismatch | Sync chain then retry | Pull missing canonical commits from other peers |
| `E-3005` | `MLS_SEQUENCER_TERM_STALE` | Commit lease `sequencerTerm` below highest accepted term | No | Reject commit; update local highest term from valid grant |
| `E-3006` | `KEY_PACKAGE_POOL_EMPTY` | Sequencer available pool exhausted | Yes (after fetch) | Request fresh batch from target online or last-resort policy path |
| `E-3007` | `CAS_VERSION_CONFLICT` | `group_states.storageVersion` changed concurrently | Internal retry once under lock | Re-read committed row, discard old staged token |
| `E-3008` | `STORAGE_TX_ABORTED` | Room transaction threw/rolled back | Internal | Call `abortStaged(txToken)`; never publish Rust cache |
| `E-3009` | `NATIVE_BRIDGE_PANIC` | Rust panic caught at JNI boundary | No | Mark bridge unhealthy, reload from last committed DB snapshot; show diagnostic |
| `E-4001` | `PEER_UNREACHABLE` | Connect timeout/refused/ICE failure | Yes (network callback/backoff) | Keep outbox item; route to family relay cache if available |
| `E-4002` | `PEER_CERT_PIN_MISMATCH` | TLS peer certificate/SPKI differs from roster binding | No | Refuse connection; security alert log |
| `E-4003` | `PUSH_ENDPOINT_HTTP_FAIL` | Push POST non-2xx or network error | Yes with jitter | Do not block message DB commit; peers/outbox still carry delivery |
| `E-4004` | `PUSH_TICKET_REPLAY_OR_EXPIRED` | Ticket nonce already seen or expired | No (silent drop) | Drop ticket; zero sync network side effects |
| `E-5001` | `VAULT_LOCKED` | Operation requires biometric unlock | After unlock | Show lock UI |
| `E-5002` | `KEYSTORE_BIOMETRIC_INVALIDATED` | Key permanently invalidated by enrollment change | Passphrase flow | Route to recovery passphrase screen |
| `E-5003` | `DEK_SEAL_FAILED` | Tink HybridEncrypt failed | No | Abort DEK persistence; retain MLS message for retry without acking target |
| `E-5004` | `BLOB_HASH_MISMATCH` | Downloaded byte length or SHA-256 mismatch | Re-fetch bad ranges once then fail | Quarantine partial blob; do not rename into committed store |
| `E-5005` | `BACKUP_AUTH_FAILED` | Wrong passphrase or corrupted backup record tag/trailer | No | Discard restore staging completely; live DB untouched |
| `E-5006` | `BACKUP_KDF_PARAMS_UNSAFE` | Restore header Argon2 memory/iterations exceed hard safety bounds | No | Reject before running KDF (anti-OOM) |
| `E-6001` | `CALL_SESSION_NOT_ADMITTED` | Device not in signed `CallSession` participant list | No | Ignore SDP/ICE silently |
| `E-6002` | `CALL_PARTICIPANT_CAP` | Mesh invite exceeds 4 video / 6 audio total cap | No | UI prevents selection; protocol rejects overflow |
| `E-6003` | `DTLS_FINGERPRINT_MISMATCH` | WebRTC remote DTLS fingerprint differs from MLS SDP fingerprint | No | Abort PeerConnection immediately; security alert |
| `E-7001` | `STORAGE_QUOTA_FULL` | Strict staging 50 MB or disk floor threshold reached | After space freed | Withhold acks; preserve sender outbox |
| `E-7002` | `MIGRATION_PRECHECK_FAILED` | Room migration verification failed on startup | Restore pre-migration snapshot | Never open un-migrated corrupted schema |

### 8.3 Wire formats, canonicalization, and domain separation

#### 8.3.1 Canonical serialization rules

- [x] Chosen encoding: **CBOR canonical (RFC 8949 §4.2 core deterministic encoding)** — locked in W0 (ADR 0001); Protobuf is not used. Rules that apply regardless:
  1. Signed byte sequences are serialized **once** in canonical form and signed directly (`Signature.update(exactBytes)`); verification checks signature over the **exact received byte slice**, then parses into typed struct and rejects non-canonical encodings on critical signed objects (e.g., QR, delegations, manifests).
  2. Every signed byte blob is prefixed with a **domain separation tag** before hashing/signing so a signature from one context can never be replayed in another context.
  3. All byte array fields carrying hashes/IDs have **exact byte lengths** checked (`deviceId` = 32B, `memberId` = 16B, SHA-256 = 32B, raw ECDSA P-256 `r||s` = 64B).
  4. All floating-point values forbidden in canonical signed structures (timestamps are integer epoch seconds or millis with explicit unit suffix; counters integers).
  5. Lists of identifiers included in signatures are sorted by unsigned lexicographic byte order (e.g., device public keys sorted in Member Safety Number) so list order differences never cause signature mismatch.

**Domain separation tags (ASCII UTF-8 constants):**

| Context | Domain tag prefix prepended to hashed/signed payload |
|---|---|
| Genesis document | `"SVAKA/v1/genesis\x00"` |
| QR invite | `"SVAKA/v1/invite\x00"` |
| Keystore device PoP signature | `"SVAKA/v1/device-pop\x00"` |
| Attestation challenge | `"SVAKA/v1/attest-challenge\x00"` |
| `SignedKeyPackage` wrapper | `"SVAKA/v1/keypackage-wrap\x00"` |
| Transport key cross-cert | `"SVAKA/v1/transport-cert\x00"` |
| Role/admin delegation | `"SVAKA/v1/role-delegation\x00"` |
| Revocation record | `"SVAKA/v1/revocation\x00"` |
| Sequencer term grant | `"SVAKA/v1/sequencer-grant\x00"` |
| Sequenced commit outer envelope | `"SVAKA/v1/sequenced-commit\x00"` |
| Outer relay envelope | `"SVAKA/v1/relay-envelope\x00"` |
| Push ticket signature | `"SVAKA/v1/push-ticket\x00"` |
| Vault manifest / version | `"SVAKA/v1/vault-manifest\x00"` |
| Group `ConversationDescriptor` | `"SVAKA/v1/conversation-descriptor\x00"` |
| Call session admission descriptor | `"SVAKA/v1/call-session\x00"` |
| Security audit event | `"SVAKA/v1/security-event\x00"` |
| SAS derivation (hash input, not signature) | `"SVAKA/v1/enroll-sas\x00"` |
| Transport session handshake proof | `"SVAKA/v1/transport-session-proof\x00"` |

#### 8.3.2 `QrInvite` canonical CBOR/Protobuf schema

| Field # | Name | Type | Bytes / constraint | Notes |
|---|---|---|---|---|
| 1 | `version` | uint | 1 (`=1` for v1.0.0) | Reject others unless minor compatible flag |
| 2 | `mode` | uint | `1 = NEW_MEMBER`, `2 = ADD_DEVICE_FOR_MEMBER` | Explicit |
| 3 | `familyGenesisHash` | bytes(32) | `SHA-256(canonicalGenesis)` | Joiner pins trust anchor |
| 4 | `inviteId` | bytes(16) | SecureRandom 16B | Primary nonce key |
| 5 | `inviteSecret` | bytes(32) | SecureRandom 32B | Bootstrap HMAC PSK — high entropy |
| 6 | `targetMemberId` | bytes(16) or null | Required for mode=2; MUST be absent/null for mode=1 | Cross-checked at commit |
| 7 | `role` | uint | `1 = MEMBER`, `2 = CO_ADMIN` | Signed; joiner cannot self-select role |
| 8 | `adminDeviceId` | bytes(32) | SHA-256 of admin Keystore pubkey | Identifies signer |
| 9 | `adminPublicKeySec1` | bytes(33) | Compressed P-256 point (`0x02`/`0x03` prefix) | Direct signature verification key — no lookup needed |
| 10 | `bootstrapTlsPubKeySec1` | bytes(33) | Compressed ephemeral P-256 key for this invite’s TLS server | TLS SPKI pin during bootstrap |
| 11 | `bootstrapHostHint` | text or null | IPv4/IPv6 literal or LAN hostname ≤64 chars | Convenience only (TLS pin secures) |
| 12 | `bootstrapPort` | uint | 1024–65535 | Local ephemeral TCP port |
| 13 | `issuedAtUnixSec` | uint64 | Seconds | Audit info |
| 14 | `expiryUnixSec` | uint64 | `issuedAt + 300` max (`≤ issuedAt + 300` enforced on verify — rejects 1-hour QR tampering!) | **Important:** verifier enforces `expiry - issuedAt ≤ 300` so attacker cannot modify extension without breaking sig, and policy never issues longer |
| 15 | `adminSignature` | bytes(64) | Raw `r (32B big-endian) || s (32B big-endian)` ECDSA P-256 signature over `domainTag || canonicalFields1..14` | Low-S normalized encoding enforced (reject high-S malleable signatures if canonical requirement — either normalize on sign and verify low-S, or sign fixed 64B raw which verification accepts over exact bytes; low-S enforcement prevents malleability) |

Expected size: ~230–300 bytes binary depending CBOR overhead and compressed points → encodes into QR version ~10–13 at medium error correction (`M`), readable at 15–25 cm on modern cameras. W0 prototype tests scan reliability at versions/error levels; if needed, trim host hint (`bootstrapHostHint` omitted by default, discovered via NSD using `inviteId` tag) to keep payload smaller.

#### 8.3.3 Bootstrap transcript and HMAC proof specification

Over TLS 1.3 socket pinned to `bootstrapTlsPubKeySec1` from QR (self-signed cert generated on admin for this invite only; public key in TLS cert SPKI must equal `bootstrapTlsPubKeySec1`):

- [ ] Joiner generates `joinClientNonce` = 32 random bytes and sends `BootstrapHello { inviteId, joinClientNonce, joinerKeystorePubSec1(65B), joinerPopSig(64B) }`.
  - [ ] Joiner PoP signature: `Sig_JoinerKeystore( SHA256("SVAKA/v1/device-pop\x00" || inviteId || joinClientNonce || joinerKeystorePubSec1) )` — proves possession of hardware private key bound to invite and nonce.
- [ ] Transcript hash:
  `transcriptHash = SHA-256( "SVAKA/v1/bootstrap-transcript\x00" || canonical(QrInviteBytes) || TLS_exporter_secret_32B || canonical(BootstrapHelloWithoutSigBytes) || joinerPopSig )`
  - [ ] **Use TLS 1.3 Exporter (`SSLParameters`? JSSE on Android support check in W0):** Android Conscrypt/JSSE support for `SSLSession` TLS exporter varies by API version — **W0 must verify `SSLSession` exporter availability**; portable alternative avoiding reliance on JSSE exporter is hashing the **exact DER-encoded TLS server certificate bytes + server ephemeral bootstrap pubkey + random server nonce `adminServerNonce(32B)`** exchanged inside TLS:
    `transcriptHash = SHA-256( domainTag || SHA256(exactQrInviteBytes) || SHA256(exactServerCertDer) || adminServerNonce || SHA256(canonicalHelloFields) )`. Bind both channel and invite deterministically without non-standard JSSE APIs. Use this portable formula as normative LLD.
- [ ] Proof keys derived via HKDF-SHA-256:
  - [ ] `PRK = HKDF-Extract(salt = inviteId, IKM = inviteSecret)`
  - [ ] `K_proof_joiner = HKDF-Expand(PRK, "SVAKA/v1/bootstrap/proof/joiner", 32)`
  - [ ] `K_proof_admin  = HKDF-Expand(PRK, "SVAKA/v1/bootstrap/proof/admin", 32)`
- [ ] Proof messages:
  - [ ] `proofJoiner = HMAC-SHA256(K_proof_joiner, transcriptHash)` (32B)
  - [ ] `proofAdmin  = HMAC-SHA256(K_proof_admin, transcriptHash)` (32B)
  - [ ] Verify with `MessageDigest.isEqual(expected, received)`. Any failure burns nonce in SQLCipher immediately and closes socket. After mutual proofs, all application records inside TLS additionally carry sequence numbers (`uint64` strictly incrementing per direction) to reject record replay within the session.

#### 8.3.4 SAS derivation (48 bits, canonical)

Inputs: `transcriptHash` (32B), `joinerKeystorePubSec1` (65B), `joinerMlsIdentityPub` (from signed MLS binding).
1. `sasSeed = SHA-256( "SVAKA/v1/enroll-sas\x00" || transcriptHash || joinerKeystorePubSec1 || joinerMlsIdentityPub )`
2. Take first **6 bytes** of `sasSeed` → `b0..b5`, each `0..255`.
3. Map each byte as index into **`SasWordListV1`**: fixed bundled list of **exactly 256 lowercase ASCII words**, each 3–8 letters, distinct first three letters, phonetically distinct (no minimal pairs like *ship/sheep*), version pinned (`wordlistVersion = 1` committed in repo and hashed in protocol spec so all builds produce identical words).
4. Display 6 words in fixed order with two-digit position prefix (`01 word … 06 word`) on both devices so transposition is obvious.
Entropy: `log2(256^6) = 48 bits`. Combined with 5-minute expiry and **nonce burn on a single mismatch/cancel**, online brute-force guessing is impractical.

#### 8.3.5 `SignedKeyPackage` canonical structure

`domainTag("SVAKA/v1/keypackage-wrap\x00")` applied over canonical encoding of fields 1–5:

| Field | Type | Size / rule |
|---|---|---|
| `version` | uint16 | `1` |
| `mlsKeyPackageTls` | bytes | Exact OpenMLS TLS-encoded KeyPackage bytes (unmodified) |
| `keystoreDevicePubSec1` | bytes | 65 bytes uncompressed P-256 (`0x04` prefix) — full uncompressed key on wire avoids point conversion bugs |
| `deviceId` | bytes(32) | Must equal `SHA-256(keystoreDevicePubSec1)` |
| `memberId` | bytes(16) | Target human member ID |
| `deviceSignature` | bytes(64) | Raw `r||s` low-S ECDSA signature by `keystoreDevicePrivateKey` over domain-tagged canonical fields 1–5 |

#### 8.3.6 Inner MLS application envelope (`AppEnvelope`)

Serialized deterministically inside MLS `PrivateMessage` plaintext:

| Field | Type | Rule |
|---|---|---|
| `version` | uint16 | `1` |
| `msgId` | bytes(16) | Random 128-bit UUID per logical message (unique across devices) |
| `conversationId` | bytes(16) | UUID matching MLS group’s `ConversationDescriptor` |
| `senderDeviceId` | bytes(32) | Must match MLS sender leaf’s verified `deviceId` — receiver asserts equality after OpenMLS returns sender leaf index |
| `senderMemberId` | bytes(16) | Must match roster mapping of `senderDeviceId` |
| `lamportClock` | uint64 | `max(lastSeenLamport + 1, localLogicalCounter + 1)` persisted in SQL |
| `replyToMsgId` | bytes(16) nullable | Optional |
| `expiresAtUnixMs` | int64 nullable | Disappearing deadline (checked on receipt — if already expired, drop before inserting visible message, still update ratchet state atomically!) |
| `kind` | uint16 | `1 TEXT`, `2 FILE_META`, `3 FILE_KEY`, `4 VOICE_NOTE_META`, `5 RECEIPT`, `6 DELETE_TOMBSTONE`, `7 CHAT_SETTING`, `8 HISTORY_BACKFILL`, `9 CALL_SIGNAL`, `10 CALL_SESSION`, `11 ROSTER_UPDATE`, `12 KEY_PACKAGE_BATCH`, `13 SEQUENCER_GRANT`, `14 SEQUENCED_COMMIT`, `15 VAULT_MANIFEST`, `16 VAULT_FILE_KEY` |

**Receipt confidentiality routing rule (`kind = 5 RECEIPT`):** receipt bodies contain `{originalMsgId, originalConversationId, recipientDeviceId, receiptType, receiptTimeMs}`. In a Family group, broadcasting a receipt inside the Family MLS group would expose Mom’s read/delivery timing to *every* family member. Therefore, for any receipt about a message sent by member S to recipient member M, the sender side (`M` sending ack about `S`’s message) MUST encrypt and route the `RECEIPT` message inside the **`DIRECT(S, M)` 1:1 conversation MLS group** (which contains only S’s and M’s device leaves) with `originalConversationId` identifying the originating Family chat. Receiver of that `RECEIPT` applies it only to local `messages` rows where `(msg_id == originalMsgId && is_outgoing == 1)` exists — ignoring receipts for conversations/messages the receiver does not possess. For 1:1 chats where sender/recipient are S and M, receipts can travel inside `DIRECT(S, M)` directly (already private). This ensures third family members never see who read whom.
| `bodyBytes` | bytes | Kind-specific canonical payload (length capped per kind — e.g., TEXT ≤64 KB UTF-8 bytes to bound worst-case encoding, logical text cap 16,000 chars; FILE_KEY small; large ciphertext never inline) |

**Important ratchet rule for expired/duplicate messages:** If OpenMLS decrypts a valid MLS message successfully, its ratchet state **has advanced**. Even if `AppEnvelope.expiresAt` is already past or `msgId` already exists in DB, you **must still commit the advanced MLS state** in the same SQL transaction (recording its ciphertext hash in `processed_mls_ciphertext_hashes`) while simply skipping insertion into the visible `messages` table. Never call `abortStaged` after a successful cryptographic decrypt merely because application content is expired or duplicate — that would desynchronize the ratchet from real peers! This rule is explicitly encoded in pseudocode in Section 8.6.

#### 8.3.7 Outer `RelayEnvelope` structure

`domainTag("SVAKA/v1/relay-envelope\x00")` signed by origin’s software transport key (`transportSignature` raw 64B ECDSA or 64B Ed25519 depending W0 choice — standardize **Ed25519 software transport key** for fast deterministic 64-byte signatures, cross-certified by hardware P-256 Keystore key):

| Field | Type | Max / rule |
|---|---|---|
| `version` | uint16 | `1` |
| `groupTag` | bytes(16) | Rotated per group epoch window; local SQL table `group_tags(groupTag PRIMARY KEY, groupId, validFromEpoch, validUntilEpoch)` maps tag → local `groupId` without exposing group identity in cleartext |
| `originDeviceId` | bytes(32) | Active transport key owner at send time |
| `originSeq` | uint64 | Strictly increasing per `(originDeviceId, groupTag)` — origin DB assigns inside transaction incrementing `local_send_counters(groupTag)` (local device’s own outgoing counter only, reset on groupTag rotation) |
| `expiryUnixSec` | uint64 | Receiver clamps to `min(receivedWallNow + 72h, expiryUnixSec)`; negative/zero past TTL rejected |
| `mlsCiphertextBytes` | bytes | Serialized MLS message (≤256 KB relay cache cap; direct session larger cap configurable but bounded) |
| `transportSignature` | bytes(64) | Ed25519 signature over domain tag + canonical fields 1–6 |

#### 8.3.8 RFC 8188 / RFC 8291 push encryption (exact formulas & fixed record sizing)

Verified directly from RFC 8291 §3.3–§4 and RFC 8188 §2:

- [ ] Inputs per receiver subscription: `ua_public` = receiver’s `p256dh` uncompressed P-256 public key (**65 bytes**, `0x04 || X(32) || Y(32)`), `auth_secret` = 16-byte `auth`, and receiver `endpointUrl`.
- [ ] Per push message: generate fresh ephemeral sender ECDH P-256 keypair (`as_private`, `as_public` uncompressed 65B) and 16-byte random `salt`.

Exact HKDF steps (RFC 8291 §3.4):
```text
ecdh_secret = ECDH(as_private, ua_public)                  // 32-byte X coordinate
PRK_key     = HMAC-SHA-256(key = auth_secret, msg = ecdh_secret)
key_info    = ASCII("WebPush: info") || 0x00 || ua_public(65B) || as_public(65B)
IKM         = HMAC-SHA-256(key = PRK_key, msg = key_info || 0x01)   // first 32B = all 32B
PRK         = HMAC-SHA-256(key = salt, msg = IKM)
cek_info    = ASCII("Content-Encoding: aes128gcm") || 0x00
CEK         = first_16_bytes( HMAC-SHA-256(key = PRK, msg = cek_info || 0x01) )
nonce_info  = ASCII("Content-Encoding: nonce") || 0x00
NONCE       = first_12_bytes( HMAC-SHA-256(key = PRK, msg = nonce_info || 0x01) )
```
- [ ] Single record (`seq = 0`, so RFC 8188 nonce XOR sequence number leaves `NONCE` unchanged). Encryption uses **AES-128-GCM with `CEK` (16B) and `NONCE` (12B)** and **no AAD** per RFC 8188 (verify `Cipher.getInstance("AES/GCM/NoPadding")` with `GCMParameterSpec(128, NONCE)` — Tink `AesGcm` or JCA/Conscrypt tested against Appendix A vector; Tink `AES128_GCM` primitive uses random nonce internally on encrypt, so for RFC 8188 deterministic derived nonce use JCA `Cipher.getInstance("AES/GCM/NoPadding")` backed by Conscrypt on Android with explicit `SecretKeySpec`/`IvParameterSpec`→`GCMParameterSpec` and zeroize `CEK` afterward). **Important LLD correction:** Tink’s `Aead` interface generates its own random nonce, so it **cannot** be used for RFC 8188 where nonce is derived via HKDF — use Tink for HKDF/HMAC (`Hmac`/`Hkdf` primitives or JCA `Mac`/`javax.crypto`), JCA `Cipher` for the single AES-128-GCM record with derived `CEK`/`NONCE`, and implement/test exact RFC 8291 Appendix A vectors. JCA `Mac.getInstance("HmacSHA256")` with `SecretKeySpec` is standard Android Conscrypt (fast, hardware/optimized). This detail prevents an implementation trap.

- [ ] **Fixed `rs` and body size (prevents plaintext length fingerprinting):**
  - [ ] Choose constant **`rs = 3072`** (`0x00000C00` big-endian uint32).
  - [ ] Header (`aes128gcm` RFC 8188 §2.1):
    - [ ] `salt` (16 bytes)
    - [ ] `rs` (4 bytes, big-endian = 3072)
    - [ ] `idlen` (1 byte = `65`, `0x41`)
    - [ ] `keyid` (`as_public` = 65 bytes uncompressed SEC1 point)
    - [ ] Total header size = **16 + 4 + 1 + 65 = 86 bytes**.
  - [ ] Plaintext ticket length `P` must satisfy `P ≤ rs - 17 = 3055` bytes (our tickets target 100–700 bytes).
  - [ ] Record plaintext input to AES-GCM = `ticket(P) || 0x02 (final-record delimiter) || zero_padding(Z)` where **`Z = rs - 17 - P` bytes of `0x00`**.
  - [ ] AES-128-GCM output = `(P + 1 + Z) + 16 tag = rs` bytes = **3072 bytes** exactly.
  - [ ] Final HTTP body = `header(86) || encryptedRecord(3072)` = **3,158 bytes every time** (under common 4096-byte push body limits).
  - [ ] Receiver connector decrypts and returns plaintext containing `0x02` followed by zero octets (or strips padding per its RFC implementation); UnifiedPush connector handles RFC 8188 removal on receipt — our sender only needs to produce spec-compliant output verified end-to-end in W1C.

- [ ] HTTP request headers sent to `endpointUrl`:
  - [ ] `Content-Encoding: aes128gcm`
  - [ ] `Content-Type: application/octet-stream`
  - [ ] `TTL: 30` for `CALL_INVITE`, `TTL: 120` for `CHAT_WAKE`, `TTL: 30` for `SELF_TEST`
  - [ ] `Urgency: high` for `CALL_INVITE`, `Urgency: normal` otherwise
  - [ ] No cookies, no User-Agent containing app version/build fingerprint (use standard minimal or omit if OkHttp allows — default OkHttp UA harmless, strip custom identifiers).
- [ ] VAPID optional (`Authorization: vapid t=<jwt>, k=<base64url-pubkey>` per RFC 8292) using local per-install keypair only if selected distributor requires it.

#### 8.3.9 Inner `PushTicket` structure (inside RFC 8291 ciphertext)

| Field | Type | Constraint |
|---|---|---|
| `version` | uint8 | `1` |
| `ticketId` | bytes(16) | SecureRandom 16B — replay DB key |
| `kind` | uint8 | `1 CHAT_WAKE`, `2 CALL_INVITE`, `3 SELF_TEST`, `4 ENDPOINT_ROTATION_NOTICE` |
| `originDeviceId` | bytes(32) | Must be active roster device |
| `callSessionId` | bytes(16) nullable | Present only for `CALL_INVITE` |
| `createdAtUnixSec` | uint64 | Receiver checks `abs(localNow - createdAt) ≤ ticketLifetime` (chat ≤180s, call ≤45s, self-test ≤60s) |
| `endpointHints` | bytes | ≤512 bytes compact binary hints (optional, default empty unless immediate direct connect needed) |
| `signature` | bytes(64) | Ed25519 transport signature by origin over domain tag + fields 1–7 |

#### 8.3.10 Vault and offline file formats

**Immutable ciphertext blob (`.svblob`) and key-lookup model (one `blob_id` ↔ one DEK ↔ one `aadBytes`):**
- [ ] `blob_id` is a canonical lowercase 36-character UUID `TEXT` string identifying **one immutable encrypted `.svblob` file and its single 256-bit DEK**. `VaultFileKey` (MLS `kind=16`) and `AttachmentKey` (`kind=3`) payloads are identical key-delivery records: `{blobId: String(36), dekBytes: ByteArray(32), aadBytes: ByteArray, cipherSha256: ByteArray(32), cipherSizeBytes: ULong}`.
- [ ] `aadBytes` is generated once at encryption time as canonical `BlobAAD { domainTag, blobId, creatorDeviceId, formatVersion }` and stored alongside the sealed DEK in `sealed_dek_envelopes(blob_id PK, sealed_dek, aad_bytes, ...)` — **not** derived from a vault manifest hash that could later change or have multiple versions. Every encryption and decryption of that `.svblob` uses `sealed_dek_envelopes.aad_bytes` for `StreamingAead` associated data.
- [ ] `sealed_dek_envelopes` is keyed by **`blob_id`**, not by `file_version_id` or `manifest_hash`, and has **no cascading FK to `vault_manifests`** — because multiple chat messages and vault manifests can reference the same `blob_id`, deleting/unlinking one manifest must never cascade-delete a DEK still needed by others. DEK envelope rows are deleted only when their `blobs` row is garbage-collected (zero live `blob_references` links, outside grace window, no active partial transfer).
- [ ] `sealed_dek_envelopes.blob_id` also has no foreign key requiring `blobs` row to exist yet, because a DEK envelope can arrive and be sealed before its ciphertext `.svblob` has finished downloading. `sealed_dek_envelopes` GC runs only inside the same GC transaction that removes zero-ref `blobs` rows.
- [ ] **Ciphertext size vs plaintext size separation:** `vault_manifests` stores both `plain_size_bytes` (UI display metadata) and `cipher_size_bytes` (exact length of encrypted `.svblob` on disk — always larger than plaintext because Tink `StreamingAead` adds header and per-segment authentication tags). `blobs.size_bytes` equals exact **ciphertext byte length** and must equal `cipherSizeBytes`. All byte-range requests, `partial_blobs.expected_size`, and completion interval `[0, expectedSize)` use **ciphertext byte length** (`cipherSizeBytes`), never plaintext size.
- [ ] **Deduplication semantics:** because Tink `StreamingAead` headers contain random salt/nonce material, encrypting the *same plaintext twice* produces different ciphertext bytes and different `cipher_sha256`. Deduplication is achieved by **linking the same `blob_id`** (for example `Save to Vault` referencing the existing chat `blob_id`, after its DEK is authorized in target scope — for Personal Vault link within Self-Sync scope; for Family Vault expansion first pass audience-expansion consent in `FF-12`), never by assuming identical plaintext yields identical `cipher_sha256`. `blobs.cipher_sha256` is a `UNIQUE` integrity index on immutable ciphertexts only.

**`.svsync` offline USB sync bundle format:**
```text
Header (unencrypted, fixed magic, canonical):
  magic[6]           = "SVSYN1"
  flags[1]           = bit0 = passphraseEncrypted (1 = yes, 0 = raw envelope list)
  headerLength[2]    = uint16 BE length of following header fields
  envelopeCount[4]   = uint32 BE (capped ≤ 50,000 per bundle)
  manifestHash[32]   = SHA-256 of canonical envelope digest list (for verification)
  [optional KDF params block if flags bit0: salt(16B), argon2MemoryKiB(4B), argon2Iterations(4B), parallelism(1B)=1]
Payload:
  if flags bit0 == 0:
      repeated length-prefixed canonical OuterEnvelope records (4B BE length + bytes)
  else:
      one Tink StreamingAead ciphertext stream over the repeated length-prefixed canonical OuterEnvelope records
      using Argon2id KEK derived with domain-separated salt label "SVAKA/v1/svsync-kdf"
```
- [ ] Import caps: bundle file size hard cap (e.g., ≤2 GB), `envelopeCount` cap, per-record size cap, `argon2MemoryKiB` bounds (`≥8 MiB` and `≤256 MiB`, iterations `≥2` and `≤10`) checked **before** KDF execution.

**Encrypted backup container (`.svbackup`) format:**
```text
Outer clear header (canonical, length-capped):
  magic[8]            = "SVABKP10"
  formatVersion[2]    = uint16 BE = 1
  argon2Salt[16]
  argon2MemoryKiB[4]  (bounds 16 MiB..512 MiB enforced pre-KDF)
  argon2Iterations[4] (bounds 2..10 enforced pre-KDF)
  argon2Parallelism[1]= 1
  backupScopeFlags[2]
  recordCount[4]      = uint32 BE
  plaintextLength[8]  = uint64 BE (expected total framed plaintext bytes — bounds maximum decompression/allocation)
  headerSignature[64] = Ed25519 signature by exporting device transport key over header bytes (origin provenance)
Body:
  Tink StreamingAead ciphertext (AAD = SHA-256 of all outer clear header fields) encrypting:
     repeated BackupRecord { recordType(u16), recordLength(u32 BE ≤64MB per blob record, inline chunks for blobs),
                             itemId(32B), payloadBytes, recordSha256(32B) }
     followed by BackupTrailer { recordCount, totalPlaintextBytes, merkleOrSha256OfCanonicalRecordHashes[32] }
```
- [ ] Stream processing on restore: never load whole backup plaintext into RAM. Stream records one at a time into restore staging DB tables / `.part` blob files while updating running SHA-256 of record hashes. Commit staging into live DB only after `StreamingAead` reaches authenticated EOF **and** trailer `recordCount`, `totalPlaintextBytes`, and final hash match computed values and `headerSignature` verifies (or if restoring from an unknown sender device’s backup on personal device, `headerSignature` optional warning if exporting device key no longer in roster — passphrase AEAD already authenticates content against forgery without password knowledge).

#### 8.3.11 ECDSA P1363/DER conversion, low-S normalization, and constant-time rules

- [ ] Keystore ECDSA signatures: Android `Signature.getInstance("SHA256withECDSA")` returns ASN.1 DER. Wire format uses fixed 64-byte IEEE P1363 (`r[32] big-endian || s[32] big-endian`). Implement a strict, fuzz-tested pure Kotlin pair `p1363ToDer(raw64)` and `derToP1363Strict(derBytes)`:
  - [ ] `derToP1363Strict` parses SEQUENCE length and two INTEGER tags strictly (reject trailing bytes, non-minimal DER length encodings, negative INTEGERs where first byte has top bit set without leading `0x00`, zero-length INTEGERs, integer byte length >33 or >32 non-zero bytes after stripping a single leading `0x00`, `r == 0`, `s == 0`, or `r >= n`/`s >= n` where `n` is `secp256r1` order (verified in Python by scalar multiplication `[n]G = ∞` and primality test) `0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`). Left-pad positive `r` and `s` to exactly 32 bytes each.
  - [ ] Low-S normalization: compute `halfN = n.shiftRight(1)`; since `s` is a **public signature scalar** (not a secret key), software `BigInteger` comparison and `if (s > halfN) s = n.subtract(s)` are safe. Normalize on signing before emitting P1363 and enforce `s <= halfN` on verification (`E-1001` or signature invalid on high-S signatures to eliminate ECDSA signature malleability). Keep constant-time comparisons rule below for MACs (ECDSA public signature verification itself uses provider ECDSA verifier, not secret comparisons).
  - [ ] Unit & cross-language test vectors: `r` or `s` values `< 2^248` (31-byte value needing left-zero padding), values with top bit `0x80` (needing DER leading zero), `r = n-1` boundaries, `s = halfN` accepted and `s = halfN + 1` normalized/rejected appropriately; cross-verify Kotlin P1363↔DER converter signatures against Rust `p256` crate verification (`p256` ECDSA verify accepts fixed P1363 or DER consistently) and physical Android Keystore keys (`TC-ENC-01`).

- [ ] **Constant-time MAC/tag comparison rule:**
  - [ ] Kotlin/JVM compares HMAC, authentication tag, challenge proof, and key-hash equality using `java.security.MessageDigest.isEqual(a, b)` (or `androidx` / Tink constant-time byte comparison verified on Android) — **never** Kotlin `==` on `ByteArray` (structural `Arrays.equals` with early exit), `contentEquals`, or manual loop returning on first mismatch. Add custom Detekt/Android Lint check banning `.contentEquals(` or `==` inside files under `auth/`/`crypto/`/`push/` where variable names contain `mac`, `hmac`, `proof`, `tag`, or `authTag` (allowlist review enforced).
  - [ ] Rust compares MAC/tag buffers using `subtle::ConstantTimeEq::ct_eq(&self, other).into()` — never `a == b` on secret-derived tags (`subtle` crate added to Cargo allowlist after `cargo-deny` license check). Check `.choice`/`bool` conversion only after `ct_eq` result, never branch on partial prefix.
  - [ ] Secret-dependent branching / division rule (from constant-time skill triage guidance): flag and triage any `/` or `%` whose operands derive from secret keys, seeds, or nonces — public lengths/counts (`data_len / 16`, loop bounds from public sizes) are false positives and recorded as triaged; secret-indexed array lookups (`sbox[secret_byte]`, wordlist lookup indexed by raw secret key bits) must not appear in custom code (MLS/OpenMLS and Tink handle crypto tables internally — our custom HKDF uses JCA `Mac`/`HmacSHA256`, never custom S-box code).

- [ ] **Static bytecode & assembly review workflow (matching tools verified on this machine):**
  - [ ] Use the installed `constant-time-analysis` skill’s bundled language guides (`references/kotlin.md`, `references/vm-compiled.md`, `references/compiled.md`) — single-skill `skills.sh` installs do not include the plugin-level `ct_analyzer/` script, so use compiler output directly: Gradle `compileReleaseKotlin` producing `.class` files inspected with `javap -c` (`javap` present at `/opt/homebrew/opt/openjdk@17/bin/javap`; no standalone `kotlinc` required) and `cargo rustc --lib --release -- --emit=asm` on host `svaka-core` library.
  - [ ] Inspect multiple optimization levels for Rust (`-C opt-level=1`, `3`, `s`, `z`) and both host `x86_64` (`aarch64-apple-darwin` host is Apple Silicon — inspect host `aarch64` and cross-check `x86_64-apple-darwin` where applicable) noting JIT compiler on Android ART can still introduce variable-time native code beyond static bytecode/asm. Always record toolchain, architecture, and optimization level in review notes; report `WARN`-class early-exit comparisons separately (warnings do not turn status to FAILED in scanner tools, so explicit manual triage checklist required).

### 8.4 Database low-level schema (SQLite / Room + SQLCipher)

All tables live in **one Room `RoomDatabase`** so any multi-table invariant can commit in a single `@Transaction` / `withTransaction` block. SQLCipher opens with:
```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA secure_delete = ON;   -- overwrite deleted SQLite cell content within pages (mitigates plaintext remnants in free pages on device)
```
> `PRAGMA secure_delete = ON` adds disk write overhead on message deletions — enable at minimum on `messages`/`message_fts` deletions or globally after benchmark in W0 to confirm NFR-PERF impact acceptable. Keeping `secure_delete = ON` helps disappearing/delete-for-me hygiene on flash-backed SQLite pages (note flash wear-leveling still prevents absolute guarantees, documented in threat guide). Auto-checkpoint WAL periodically (`wal_autocheckpoint` default 1000 pages) and explicitly checkpoint before Strict Mode DB close so stale pages do not remain in unmerged `-wal` file after close (SQLCipher encrypts WAL pages too, so pages remain ciphertext either way — DB key protection still holds).

Core DDL (representative complete subset — every table referenced by LLD algorithms defined here):

```sql
CREATE TABLE family_meta (
    family_id BLOB PRIMARY KEY,          -- 16B
    genesis_hash BLOB NOT NULL UNIQUE,   -- 32B
    genesis_cbor BLOB NOT NULL,          -- canonical signed genesis bytes
    roster_version INTEGER NOT NULL,     -- monotonic highest verified applied roster version
    current_roster_hash BLOB NOT NULL    -- 32B hash of applied roster head
);

CREATE TABLE members (
    member_id BLOB PRIMARY KEY,          -- 16B
    role INTEGER NOT NULL,               -- 1 MEMBER, 2 CO_ADMIN, 3 FOUNDING_ADMIN
    status INTEGER NOT NULL,             -- 1 ACTIVE, 2 REMOVED
    display_name TEXT NOT NULL,
    avatar_blob_id TEXT,
    profile_delegation BLOB NOT NULL,    -- signed canonical profile binding
    removed_at_ms INTEGER
);

CREATE TABLE devices (
    device_id BLOB PRIMARY KEY,          -- 32B = SHA256(keystore_pubkey)
    member_id BLOB NOT NULL REFERENCES members(member_id) ON DELETE RESTRICT,
    keystore_pubkey_sec1 BLOB NOT NULL UNIQUE, -- 65B uncompressed P-256
    transport_pubkey BLOB NOT NULL,      -- 32B Ed25519
    transport_key_cert BLOB NOT NULL,    -- cross-cert signed by keystore key
    security_level INTEGER NOT NULL,     -- 1 TEE, 2 STRONGBOX, 0 UNKNOWN/OTHER
    boot_state INTEGER NOT NULL,         -- 0 VERIFIED, 1 SELFSIGNED, 2 UNVERIFIED, 3 FAILED, 4 UNKNOWN
    attested_at_ms INTEGER NOT NULL,
    crl_checked_at_ms INTEGER NOT NULL,
    status INTEGER NOT NULL,             -- 1 ACTIVE, 2 REVOKED
    revoked_at_ms INTEGER,
    last_contact_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_devices_member ON devices(member_id, status);

CREATE TABLE push_targets (
    device_id BLOB PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE,
    endpoint_url TEXT NOT NULL,
    p256dh_pub BLOB NOT NULL,            -- 65B
    auth_secret BLOB NOT NULL,           -- 16B (inside SQLCipher encrypted DB)
    vapid_pubkey BLOB,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE conversations (
    conversation_id BLOB PRIMARY KEY,    -- 16B UUID
    kind INTEGER NOT NULL,               -- 1 FAMILY, 2 DIRECT, 3 SELF_SYNC
    member_a BLOB,                       -- non-null for DIRECT
    member_b BLOB,                       -- non-null for DIRECT; member_a < member_b byte order
    self_sync_owner BLOB,                -- non-null for SELF_SYNC
    family_group INTEGER NOT NULL DEFAULT 0, -- 1 for singleton Family group (partial unique index below)
    read_receipts_enabled INTEGER NOT NULL DEFAULT 0,
    typing_enabled INTEGER NOT NULL DEFAULT 0,
    disappearing_sec INTEGER NOT NULL DEFAULT 0,
    notif_privacy INTEGER NOT NULL DEFAULT 2, -- 0 FULL, 1 SENDER, 2 GENERIC
    muted INTEGER NOT NULL DEFAULT 0,
    group_descriptor BLOB NOT NULL       -- signed canonical ConversationDescriptor
);
CREATE UNIQUE INDEX idx_conv_direct_pair ON conversations(member_a, member_b) WHERE kind = 2;
CREATE UNIQUE INDEX idx_conv_self_sync ON conversations(self_sync_owner) WHERE kind = 3;
CREATE UNIQUE INDEX idx_conv_family_singleton ON conversations(family_group) WHERE family_group = 1;

CREATE TABLE group_states (
    group_id BLOB PRIMARY KEY,           -- MLS group ID (32B)
    conversation_id BLOB NOT NULL UNIQUE REFERENCES conversations(conversation_id),
    storage_version INTEGER NOT NULL,    -- monotonic, increments +1 per committed TX
    epoch INTEGER NOT NULL,
    last_commit_seq INTEGER NOT NULL,
    last_commit_hash BLOB NOT NULL,      -- 32B
    sequencer_term INTEGER NOT NULL DEFAULT 0,
    state_encoding INTEGER NOT NULL,     -- 1 FULL_SNAPSHOT, 2 KV_MAP_BLOB
    state_payload BLOB NOT NULL          -- self-describing snapshot or canonical KV map
);

CREATE TABLE commit_log (
    group_id BLOB NOT NULL REFERENCES group_states(group_id),
    commit_seq INTEGER NOT NULL,
    epoch_from INTEGER NOT NULL,
    previous_commit_hash BLOB NOT NULL,
    commit_hash BLOB NOT NULL,
    sequencer_term INTEGER NOT NULL,
    envelope_bytes BLOB NOT NULL,        -- full signed sequenced commit envelope incl raw MLS commit
    PRIMARY KEY (group_id, commit_seq),
    UNIQUE (group_id, commit_hash)
);

CREATE TABLE sequencer_grants (
    group_id BLOB NOT NULL,
    term INTEGER NOT NULL,
    grant_cbor BLOB NOT NULL,
    signatures_blob BLOB NOT NULL,
    PRIMARY KEY (group_id, term)
);

CREATE TABLE available_key_packages (
    key_package_hash BLOB PRIMARY KEY,   -- SHA256 of public KeyPackage hash ref bytes (or OpenMLS hash ref)
    target_device_id BLOB NOT NULL,
    member_id BLOB NOT NULL,
    wrapper_bytes BLOB NOT NULL,
    expires_at_sec INTEGER NOT NULL,
    batch_id BLOB NOT NULL
);
CREATE INDEX idx_kp_pool_expiry ON available_key_packages(target_device_id, expires_at_sec);

CREATE TABLE issued_key_package_log (
    key_package_hash BLOB PRIMARY KEY,
    used_in_commit_hash BLOB,            -- NULL until commit TX inserts commit_log entry
    issued_at_ms INTEGER NOT NULL
);

CREATE TABLE processed_mls_ciphertext_hashes (
    cipher_hash BLOB PRIMARY KEY,        -- 32B SHA256 of exact processed MLS wire bytes
    group_id BLOB NOT NULL,
    processed_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_processed_gc ON processed_mls_ciphertext_hashes(processed_at_ms);

CREATE TABLE local_send_counters (
    group_tag BLOB PRIMARY KEY,          -- 16B groupTag — ONLY this device's outgoing sequence counter
    group_id BLOB NOT NULL,
    last_origin_seq INTEGER NOT NULL,    -- incremented by 1 inside sender's own TX for outgoing envelopes
    valid_from_epoch INTEGER NOT NULL,
    valid_until_epoch INTEGER            -- NULL if current active tag
);
CREATE INDEX idx_local_send_group ON local_send_counters(group_id);

CREATE TABLE origin_seq_floors (
    group_tag BLOB NOT NULL,             -- 16B groupTag
    origin_device_id BLOB NOT NULL,      -- peer sender device we are tracking for sequence reconciliation
    first_available_seq INTEGER NOT NULL DEFAULT 1, -- sequences < floor were delivered long ago or evicted past 72h TTL
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (group_tag, origin_device_id)
);

CREATE TABLE relay_envelopes (
    envelope_hash BLOB PRIMARY KEY,      -- SHA256 of canonical outer RelayEnvelope
    group_tag BLOB NOT NULL,
    origin_device_id BLOB NOT NULL,
    origin_seq INTEGER NOT NULL,
    expiry_unix_sec INTEGER NOT NULL,
    cached_at_ms INTEGER NOT NULL,
    outer_wire_bytes BLOB NOT NULL,      -- exact bytes forwarded unchanged
    is_relay_copy INTEGER NOT NULL,      -- 1 relay cache, 0 local delivery outbox/inbox staging
    acked INTEGER NOT NULL DEFAULT 0,
    UNIQUE (group_tag, origin_device_id, origin_seq)
);
CREATE INDEX idx_relay_expiry ON relay_envelopes(is_relay_copy, expiry_unix_sec);

CREATE TABLE messages (
    msg_id BLOB PRIMARY KEY,             -- 16B inner AppEnvelope msgId
    conversation_id BLOB NOT NULL REFERENCES conversations(conversation_id),
    sender_device_id BLOB NOT NULL,
    sender_member_id BLOB NOT NULL,
    lamport INTEGER NOT NULL,
    local_received_at_ms INTEGER NOT NULL,
    reply_to_msg_id BLOB,
    expires_at_ms INTEGER,
    kind INTEGER NOT NULL,
    text_body TEXT,                      -- NULL if non-text or purged/deleted
    payload_cbor BLOB,                   -- non-text small structured payload (DEK refs/manifests/call meta); large content in vault
    delivery_state INTEGER NOT NULL,     -- 0 QUEUED_LOCAL, 1 CACHED_RELAY, 2 DELIVERED, 3 SEEN, 4 TOMBSTONE, 5 PURGED
    is_outgoing INTEGER NOT NULL DEFAULT 0,
    deleted_marker INTEGER NOT NULL DEFAULT 0 -- 1 = show "Message deleted by ..." placeholder, 2 = fully hidden
);
CREATE INDEX idx_messages_conv_time ON messages(conversation_id, lamport, local_received_at_ms);
CREATE INDEX idx_messages_expiry ON messages(expires_at_ms) WHERE expires_at_ms IS NOT NULL;

-- Standalone (non-external-content) FTS table so plain SQL DELETE works without special 'delete' commands.
-- Stores its own copy of searchable text INSIDE the SQLCipher-encrypted database (still fully encrypted at rest).
-- Verified in W0 whether chosen SQLCipher build compiles FTS5; fallback is identical columns with fts4:
CREATE VIRTUAL TABLE message_fts USING fts5(msg_id_hex UNINDEXED, text_body);
-- No PRIMARY KEY declared inside CREATE VIRTUAL TABLE (FTS5 rejects column constraints).
-- DAO rule inside the SAME Room transaction as messages row write/delete:
--   upsertFts(msgIdHex, text): DELETE FROM message_fts WHERE msg_id_hex = :msgIdHex; then INSERT (only if text != null);
--   deleteFts(msgIdHex):       DELETE FROM message_fts WHERE msg_id_hex = :msgIdHex;
-- FTS queries select msg_id_hex from message_fts WHERE text_body MATCH :escapedQuery then join messages via Room Relation/subquery.

CREATE TABLE message_receipts (
    msg_id BLOB NOT NULL REFERENCES messages(msg_id) ON DELETE CASCADE,
    recipient_device_id BLOB NOT NULL,
    recipient_member_id BLOB NOT NULL,
    receipt_type INTEGER NOT NULL,       -- 1 DELIVERED, 2 READ
    received_at_ms INTEGER NOT NULL,
    PRIMARY KEY (msg_id, recipient_device_id, receipt_type)
);

CREATE TABLE outbox (
    outbox_id BLOB PRIMARY KEY,          -- 16B UUID
    target_delivery_key BLOB NOT NULL,   -- msg_id for user message or dedup ID for control artifact
    target_group_id BLOB NOT NULL,
    target_kind INTEGER NOT NULL,        -- 1 DIRECT_PEER, 2 FAMILY_RELAY, 3 ALL_GROUP_MEMBERS_CONTROL
    target_device_id BLOB,               -- non-null when target_kind=1
    outer_envelope_bytes BLOB NOT NULL,  -- complete RelayEnvelope to send (exact retry bytes)
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at_ms INTEGER NOT NULL DEFAULT 0,
    last_error_code INTEGER,
    created_at_ms INTEGER NOT NULL,
    acked_at_ms INTEGER,
    cancelled INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_outbox_pending ON outbox(cancelled, acked_at_ms, next_attempt_at_ms);

CREATE TABLE blobs (
    blob_id TEXT PRIMARY KEY,            -- 36-char lowercase UUID — identity of one committed .svblob on local disk
    cipher_sha256 BLOB NOT NULL UNIQUE,  -- 32B SHA-256 of CIPHERTEXT bytes (random salt -> unique per encryption)
    size_bytes INTEGER NOT NULL,         -- >0, exact CIPHERTEXT byte length (never plaintext length)
    -- Deliberately no mutable reference-counter column: reference count is computed live via COUNT(*)
    -- over blob_references so counter drift is impossible by construction.
    committed_at_ms INTEGER NOT NULL
);

CREATE TABLE partial_blobs (
    blob_id TEXT PRIMARY KEY,            -- 36-char UUID of target immutable ciphertext blob
    expected_cipher_sha256 BLOB NOT NULL, -- 32B expected CIPHERTEXT hash from signed manifest/key record
    expected_cipher_size INTEGER NOT NULL, -- expected CIPHERTEXT byte count (cipherSizeBytes)
    temp_file_name TEXT NOT NULL,        -- UUID only (no user filename), inside app-private partial dir
    last_active_ms INTEGER NOT NULL
);

CREATE TABLE partial_blob_intervals (
    blob_id TEXT NOT NULL REFERENCES partial_blobs(blob_id) ON DELETE CASCADE,
    start_offset INTEGER NOT NULL,
    end_offset_exclusive INTEGER NOT NULL,
    PRIMARY KEY (blob_id, start_offset, end_offset_exclusive)
);

CREATE TABLE vault_manifests (
    file_version_id BLOB PRIMARY KEY,    -- 16B random per version
    file_id BLOB NOT NULL,               -- 16B logical document family
    scope_type INTEGER NOT NULL,         -- 1 FAMILY, 2 PERSONAL
    scope_owner_member_id BLOB,          -- required iff scope_type == 2
    parent_version_hash BLOB,            -- 32B hash of parent manifest bytes
    folder_path TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    plain_size_bytes INTEGER NOT NULL,   -- informational UI plaintext size
    cipher_size_bytes INTEGER NOT NULL,  -- exact expected CIPHERTEXT byte count for byte-range transfer
    cipher_sha256 BLOB NOT NULL,         -- expected ciphertext SHA-256 (verified before linking to committed blob)
    blob_id TEXT NOT NULL,               -- 36-char UUID immutable .svblob identity (sealed DEK also keyed by this); soft link to blobs.blob_id (no SQL FK so manifests exist before ciphertext download)
    writer_device_id BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    tombstone INTEGER NOT NULL DEFAULT 0,
    purge_after_ms INTEGER,
    manifest_cbor BLOB NOT NULL,         -- exact signed canonical manifest (hash = SHA256(manifest_cbor))
    manifest_hash BLOB NOT NULL UNIQUE
);
CREATE INDEX idx_vault_file ON vault_manifests(file_id, created_at_ms);
CREATE INDEX idx_vault_tombstone ON vault_manifests(tombstone, purge_after_ms);

CREATE TABLE sealed_dek_envelopes (
    blob_id TEXT PRIMARY KEY,            -- 36-char UUID of immutable .svblob — ONE DEK per blob_id
    sealed_dek BLOB NOT NULL,            -- Tink HybridEncrypt output (AAD = keyEnvelopeAad(blob_id))
    aad_bytes BLOB NOT NULL,             -- exact AAD passed to StreamingAead for this .svblob
    sealed_at_ms INTEGER NOT NULL
    -- Deliberately NO foreign key to blobs (DEK can arrive before ciphertext) and NO cascade FK to
    -- vault_manifests (deleting one manifest reference must never delete a shared DEK).
    -- Deleted only by GC transaction when corresponding blobs row is deleted (zero blob_references rows past grace).
);

CREATE TABLE blob_references (
    owner_kind INTEGER NOT NULL,         -- 1 MESSAGE_ATTACHMENT, 2 VAULT_VERSION, 3 AVATAR
    owner_id BLOB NOT NULL,              -- msgId, fileVersionId, or profileId
    blob_id TEXT NOT NULL,               -- 36-char UUID (soft link — intentionally NO FK to blobs so links
                                         -- can be recorded BEFORE ciphertext finishes downloading)
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (owner_kind, owner_id, blob_id)
);
CREATE INDEX idx_blob_refs_blob ON blob_references(blob_id);
-- Live link count for a committed blob = SELECT COUNT(*) FROM blob_references WHERE blob_id = ?.
-- Links insert in the same Room TX as message/vault_manifest creation (when blobId is known) and
-- delete in the same TX that purges the owning message/manifest link.

CREATE TABLE invite_nonces (
    invite_id BLOB PRIMARY KEY,          -- 16B
    state INTEGER NOT NULL,              -- 1 ACTIVE, 2 CONSUMED, 3 BURNED, 4 EXPIRED
    mode INTEGER NOT NULL,
    target_member_id BLOB,
    role INTEGER NOT NULL,
    expiry_unix_sec INTEGER NOT NULL,
    secret_enc BLOB NOT NULL,            -- inviteSecret wrapped by Keystore AES key for pending use; zeroized/deleted on terminal
    bootstrap_priv_key_pkcs8_enc BLOB NOT NULL, -- ephemeral TLS key wrapped by Keystore AES key while pending
    bound_joiner_pubkey BLOB,            -- set after Hello proof verified (binds nonce to one joiner device)
    created_at_ms INTEGER NOT NULL,
    terminal_at_ms INTEGER
);

CREATE TABLE seen_push_tickets (
    ticket_id BLOB PRIMARY KEY,          -- 16B
    processed_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_seen_push_gc ON seen_push_tickets(processed_at_ms);

CREATE TABLE call_history (
    call_session_id BLOB PRIMARY KEY,    -- 16B
    peer_member_id BLOB,                 -- NULL or group summary for mesh
    mode INTEGER NOT NULL,               -- 1 P2P_AUDIO, 2 P2P_VIDEO, 3 MESH_AUDIO, 4 MESH_VIDEO
    direction INTEGER NOT NULL,          -- 1 OUTGOING, 2 INCOMING, 3 MISSED, 4 DECLINED
    started_at_ms INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    relay_used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE safety_verifications (
    member_id BLOB NOT NULL,
    pubkeys_set_hash BLOB NOT NULL,      -- SHA256(canonical sorted active device pubkeys for that member)
    verified_at_ms INTEGER NOT NULL,
    PRIMARY KEY (member_id, pubkeys_set_hash)
);

CREATE TABLE security_events (
    event_id BLOB PRIMARY KEY,           -- 16B
    occurred_at_ms INTEGER NOT NULL,
    event_type INTEGER NOT NULL,
    actor_device_id BLOB,
    subject_id BLOB,
    event_cbor BLOB NOT NULL,
    acknowledged_at_ms INTEGER           -- NULL = user has not reviewed yet (drives Security Center badge)
);
```

**Storage layout on disk (all under `Context.getFilesDir()` / app-private internal storage — never `getExternalFilesDir()` for vault blobs):**
```text
files/
  svaka.db (Room database filename — inside SQLCipher)
  blobs/
    committed/<blob_uuid>.svblob
    partial/<transfer_uuid>.part
  staging/
    strict_ciphertext/<segment_uuid>.stg   (Strict Mode outer E2EE envelopes only — never plaintext)
  backup_tmp/
    <export_uuid>.tmp                      (encrypted StreamingAead backup stream only — wiped after atomic finalize)
```
Plaintext media is **never** written to any of these directories. PDF `memfd` lives in anonymous RAM (not filesystem).

### 8.5 Database transaction boundary specifications

These operations **must execute atomically inside one Room transaction** — MLS state/ingress KeyPackage/blob link operations run via **blocking `database.runInTransaction { }` with non-suspend synchronous DAOs on `mlsDispatcher`** (per LLD Algorithms C/D), while non-MLS repository operations run via Room `withTransaction` / `@Transaction`. None may be split into independent autocommit DAO calls:

| Transaction name | Tables modified atomically | Triggered by |
|---|---|---|
| `TX_CommitEnrollment` | `invite_nonces` (state `ACTIVE→CONSUMED`), `members` (if new), `devices`, `push_targets`, `security_events`, `family_meta` roster version head (if roster updated) | UC-02 SAS confirmed + attestation verified |
| `TX_CommitStagedMls` | `group_states` (CAS `storage_version`), `commit_log` (if handshake), `sequencer_grants` (if grant processed), `processed_mls_ciphertext_hashes`, `messages` + `message_fts` (only non-expired new non-dup items), `message_receipts`, `vault_manifests`/`blob_references` (for embedded vault manifests), `outbox` (outbound artifacts) | Any staged MLS outcome accepted after policy checks |
| `TX_QueueUserMessage` | `messages` + `message_fts` + `local_send_counters` + `relay_envelopes` (outer bytes) + `outbox` | User sends text/file/voice control message |
| `TX_AllocateKeyPackage` | `available_key_packages` (delete selected row) + `issued_key_package_log` + `group_states`/`outbox` (execute synchronous `popOneAvailableKeyPackageSync` **inside** outer blocking `runInTransaction` Add commit — never open nested transactions) | Sequencer builds Add commit |
| `TX_BlobCommitted` | `blobs` (`INSERT OR IGNORE` committed blob row with exact ciphertext `size_bytes`) + delete `partial_blobs`/`partial_blob_intervals` transfer rows (any `blob_references` rows already recorded for `blob_id` now resolve to a live `blobs` row) | Verified download completes SHA-256 check and file rename |
| `TX_JoinFromWelcome` | `conversations` (`INSERT OR IGNORE` after validating `ConversationDescriptor`), initial `group_states` row (`storage_version = 1`, guarded `INSERT` — fails cleanly without overwrite if group already joined), `processed_mls_ciphertext_hashes` (Welcome MLS hash + ciphertext ledger), `commit_log` initial epoch commit entry from Welcome context, `outbox` Welcome-ack/outbound routing | New device joins MLS group from `Welcome` (`stageJoinFromWelcome`, `newGroup == true`) |
| `TX_UnlinkMessage` | delete owning `blob_references` rows for `(owner_kind, owner_id)` + `messages` (delete/mark purge) + `message_fts` (`DELETE FROM message_fts WHERE msg_id_hex = :msgIdHex`) | Delete-for-me / expiry purge |
| `TX_RevokeDevice` | `devices.status=REVOKED` + `push_targets` delete + `family_meta.roster_version` + `security_events` + `outbox` (optional outbound revocation gossip records) | Admin revokes device |
| `TX_StrictStagingImportBatch` | Reads staging file segment → decrypts via staged MLS → `TX_CommitStagedMls` per group batch; **deletes staging file bytes only after transaction commits** | Unlock after Strict Mode |

- [ ] **Two-phase orphan blob & DEK GC rule (no mutable counter, crash-safe):** GC selects candidates using a live SQL anti-join inside its read/write transaction:
    `SELECT b.blob_id FROM blobs b WHERE NOT EXISTS (SELECT 1 FROM blob_references r WHERE r.blob_id = b.blob_id) AND NOT EXISTS (SELECT 1 FROM partial_blobs p WHERE p.blob_id = b.blob_id) AND b.committed_at_ms < :graceCutoffMs`
  - [ ] Phase 1 (SQL transaction): delete matching `sealed_dek_envelopes` rows for those `blob_id`s **and** delete those `blobs` rows in one transaction (never delete `sealed_dek_envelopes` merely because one `vault_manifests` row was purged while other `blob_references` rows still link to the same `blob_id`). Commit SQL first.
  - [ ] Phase 2 (after SQL commit, best-effort physical unlink): delete `.svblob` files for deleted `blob_id`s from `blobs/committed/`. If process crashes between Phase 1 commit and file unlink, a startup sweep finds `.svblob` files on disk whose `blob_id` has **no** `blobs` row, is older than grace window, and has no active `.part` mapping — and deletes those unreferenced leftover files. Phase order guarantees a `.svblob` file is never deleted while its `blobs` row still exists.

### 8.6 Detailed algorithm specifications and pseudocode

#### Algorithm A — Push RFC 8291 sender encryption (`PushCrypto.encrypt`)

P-256 SEC1 / Java EC point helpers (shared LLD helpers — never hand-roll byte arrays ad hoc):
- [ ] `sec1UncompressedFromJavaPoint(p: java.security.spec.ECPoint): ByteArray` = byte[0x04] + uint32FixedBe(p.x, 32) + uint32FixedBe(p.y, 32).
  uint32FixedBe(v): take v.toByteArray(), strip at most one leading 0x00 sign byte if length == 33, require remaining size ≤ 32 (else throw invalid key), left-pad with zeros to exactly 32 bytes. Never use raw `BigInteger.toByteArray()` directly into a 32-byte slot (Java two's-complement inserts a 0x00 sign byte when MSB >= 0x80, shifting point coordinates and breaking ECDH!).
- [ ] `javaEcPointFromSec1(bytes: ByteArray): ECPublicKey` =
  (1) require bytes.size == 65 && bytes[0] == 0x04.toByte();
  (2) X = BigInteger(1, bytes.copyOfRange(1, 33)) (unsigned positive BigInteger), Y = BigInteger(1, bytes.copyOfRange(33, 65));
  (3) verify 0 <= X < curvePrime && 0 <= Y < curvePrime, build `ECPoint(X, Y)` and `ECPublicKeySpec(point, secp256r1Params)` via `KeyFactory.getInstance("EC")` — Android Conscrypt `KeyFactory` validates point is on curve / non-infinity and throws `InvalidKeySpecException` on invalid/off-curve points (catch and return typed error `E-1001`, never proceed to ECDH with invalid point — prevents invalid-curve key-derivation attacks against `p256dh` or ephemeral keys).
- [ ] Apply these helpers identically in bootstrap ECDH and RFC 8291 push ECDH.

**Verified secp256r1 constants (mathematically verified in Python: generator point satisfies `Gy² ≡ Gx³ - 3·Gx + b (mod p)`, order satisfies `[n]G = ∞`, `n` passes Miller-Rabin primality, and `p mod 4 == 3`):**
- [ ] `p  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF`
- [ ] `a  = p - 3 = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC`
- [ ] `b  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B`
- [ ] `n  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`
- [ ] Square-root exponent for compressed 33B SEC1 points `exp = (p + 1)/4 = 0x3FFFFFFFC0000000400000000000000000000000400000000000000000000000` (decompression computes `y = pow_mod(y2, exp, p)`, verifies `y*y % p == y2` — rejects non-residue x coordinates cleanly!).

**Compressed vs uncompressed P-256 keys on wire:** compressed 33B SEC1 keys in QR save 32 bytes vs uncompressed 65B; decompress via `y2 = (x³ - 3x + b) mod p`, `y = y2^exp mod p`, verify `y² mod p == y2`, select parity byte (`0x02`/`0x03` prefix) match on `y`, and validate point on curve via `KeyFactory` helper above. Test against NIST CAVP public-key validation / ECDH vectors in W0.
```kotlin
fun encryptWebPushTicket(
    ticketBytes: ByteArray,
    receiverP256dhUncompressed65: ByteArray, // validated point on P-256 via JCA EC public key spec
    authSecret16: ByteArray
): ByteArray {
    require(receiverP256dhUncompressed65.size == 65 && receiverP256dhUncompressed65[0] == 4.toByte())
    require(authSecret16.size == 16)
    val rs = 3072
    val p = ticketBytes.size
    require(p in 1..(rs - 17)) { "Push ticket exceeds fixed record capacity" }

    // 1. Fresh ephemeral P-256 keypair (JCA KeyPairGenerator "EC", ECGenParameterSpec("secp256r1"))
    val kp = P256.generateKeyPair()
    val asPubUncompressed = kp.public.toUncompressedSec1_65Bytes() // convert Java EC point to 0x04||X32||Y32
    val ecdhSecret = JcaEcdh.compute(kp.private, receiverPoint = receiverP256dhUncompressed65) // 32B
    val salt = secureRandom16()

    // 2. HKDF via HmacSHA256 (JCA Mac)
    val prkKey = hmacSha256(key = authSecret16, msg = ecdhSecret)
    val keyInfo = ascii("WebPush: info") + byteArrayOf(0) + receiverP256dhUncompressed65 + asPubUncompressed
    val ikm = hmacSha256(key = prkKey, msg = keyInfo + byteArrayOf(1)) // 32 bytes
    val prk = hmacSha256(key = salt, msg = ikm)
    val cek = hmacSha256(key = prk, msg = ascii("Content-Encoding: aes128gcm") + byteArrayOf(0, 1)).copyOf(16)
    val nonce = hmacSha256(key = prk, msg = ascii("Content-Encoding: nonce") + byteArrayOf(0, 1)).copyOf(12)
    // RFC 8188 info label already ends with NUL (0x00); HKDF-Expand appends counter byte 0x01.

    // 3. Build single record plaintext: ticket || 0x02 || Z zeros where Z = rs - 17 - p
    val recordPlain = ByteArray(rs - 16) // 3056 bytes input to AES-GCM -> +16 tag = 3072 output
    System.arraycopy(ticketBytes, 0, recordPlain, 0, p)
    recordPlain[p] = 0x02

    // 4. AES-128-GCM encrypt, NO AAD, 16-byte tag (JCA AES/GCM/NoPadding on Android Conscrypt)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, nonce))
    val recordCipher = cipher.doFinal(recordPlain) // size == 3072

    // 5. Header = salt(16) || rs uint32BE(4) || idlen=65(1) || asPub(65)
    val header = ByteBuffer.allocate(86).order(ByteOrder.BIG_ENDIAN)
        .put(salt).putInt(rs).put(65.toByte()).put(asPubUncompressed).array()

    // 6. Zeroize sensitive arrays best-effort
    listOf(ecdhSecret, prkKey, ikm, prk, cek, nonce, recordPlain).forEach { it.fill(0) }
    // kp ephemeral private key discarded for GC (no persistent storage)
    return header + recordCipher // total size always 86 + 3072 = 3158 bytes
}
```
Unit-test against **RFC 8291 Appendix A** fixed values by allowing dependency injection of fixed ephemeral key and fixed salt in test build only (never public production API parameter for fixed keys).

#### Algorithm B — Sequencer lease, term fencing & quorum failover (split-brain prevention)

**Problem:** Pure timeout-based self-assigned higher terms allow two partitioned sequencers both to claim higher terms (`maxTerm + 1`). We prevent that with explicit grants:

- [ ] Sequencer grants stored in `sequencer_grants(groupId, term, grant_cbor, signatures_blob)`.
- [ ] `SequencerGrant` canonical fields: `version`, `groupId`, `newTerm` (must be `> highestKnownTerm`), `newSequencerDeviceId`, `previousSequencerDeviceId` (nullable for initial group bootstrap), `rosterVersion` (base), `issuedAtMs`, `reason` (`INIT` or `FAILOVER`).
- [ ] Validity rule for `verifyGrant(grant, rosterState)`:
  - [ ] `newTerm > highestCommittedTermForGroup` (strictly monotonic across applied grants).
  - [ ] `newSequencerDeviceId` must be listed in the group’s `ConversationDescriptor.sequencerPriorityDeviceIds` and be an `ACTIVE` roster device. For `FAMILY` group it must also hold active admin role (`CO_ADMIN` or `FOUNDING_ADMIN`) and `SequencerGrant` signatures must satisfy family admin quorum policy. For `DIRECT(A,B)` group, signers must include at least 1 active device of owner `memberA` and 1 active device of owner `memberB` (or handover signature from current valid sequencer device of the group) so Alice cannot hijack Bob’s 1:1 group epoch alone. For `SELF_SYNC` group (owner M), signer set must include an active device of owner `memberId == M` (and `newSequencerDeviceId` belongs to M).
  - [ ] Signatures must satisfy family governance grant policy: `signer` set consists of distinct `deviceId`s whose owners hold active admin role, with `count(distinct signerAdminMemberIds) >= requiredGrantQuorum` from family policy (recommend default `requiredGrantQuorum = min(2, activeAdminMemberCount)` once 2+ admins exist, else `1`). Alternatively a signed handover by current valid lease holder counts for `(current holder + new holder)` pair without full quorum during clean planned handover — keep simple: require threshold from policy (recommended default `min(2, activeAdminMemberCount)`).
- [ ] **Behavior during sequencer unavailability without quorum:**
  - [ ] Backup admin’s client detects primary unreachable → creates **grant request** sent to other admin devices via MLS control messages.
  - [ ] Backup **does not** fabricate its own higher term.
  - [ ] Once enough admin signatures collected → assemble `SequencerGrant` (`newTerm = highestKnownTerm + 1`) → broadcast to group via sequenced/grant envelope and `commit_log` application path → all peers validate and persist `sequencer_grants` atomically in `TX_CommitStagedMls` → peers update `group_states.sequencer_term` to `max(local, grant.term)` and accept subsequent commits only for current highest term signed by `grant.newSequencerDeviceId`.
  - [ ] While no new grant exists, **application chat messages in existing MLS epoch continue flowing normally** (non-commit messages do not need sequencer). Only epoch-changing membership/key commits wait. This cleanly prefers consistency over partition-time membership availability.

#### Algorithm C — Unified Stage → Policy Check → Atomic DB Commit (`processMlsBytes`)

```kotlin
// All functions below are NON-SUSPEND synchronous functions executing on mlsDispatcher
// (a single dedicated thread Executor.asCoroutineDispatcher()).
// Inside database.runInTransaction { } we call ONLY non-suspend (@Dao non-suspend) Room DAO methods
// and non-suspend MlsEngine methods — no suspend calls and no coroutine dispatch hops occur inside
// the lock or between SQL commit and Rust cache publish, so cancellation cannot interleave mid-commit.

fun processMlsEnvelopeBlocking(envelopeBytes: ByteArray): ProcessResult {
    // Caller (already on mlsDispatcher inside withContext) verified outer RelayEnvelope signature & TTL.
    // Resolve group from local groupTag mapping (no OpenMLS state needed):
    val outer = parseOuterEnvelopeChecked(envelopeBytes) // bounds checked before allocation
    val mlsWire = outer.mlsCiphertextBytes
    val cipherHash = sha256(mlsWire)
    val groupId = localGroupTagDao.getGroupId(outer.groupTag) ?: return ProcessResult.UnknownGroup

    // Single mlsDispatcher thread guarantees serial access to all MLS bridge state.
    if (processedDao.exists(cipherHash)) return ProcessResult.DuplicateSkipped
    if (quarantineDao.exists(cipherHash)) return ProcessResult.RejectedCached

    val dbRecord = groupStateDao.getById(groupId)
    val isGroupJoin = (dbRecord == null)
    // Welcome artifacts are identified from our pre-verified Welcome-routing outbox/descriptor table
    // (keyed by groupId + targetDeviceId, written only when this device accepted a ConversationDescriptor).
    val expectedDescriptor = conversationDao.getVerifiedDescriptorForGroup(groupId)

    val outcome: StagedOutcome = if (isGroupJoin) {
        // Unsolicited Welcome without pre-verified ConversationDescriptor is rejected outright
        if (expectedDescriptor == null) return ProcessResult.UnsolicitedWelcomeRejected
        mlsEngine.stageJoinFromWelcome(mlsWire).getOrElse { err ->
            if (err.code == ErrorCode.MLS_DECRYPT_AUTH_FAILED) quarantineDao.insertIfBelowCap(cipherHash)
            return ProcessResult.Rejected(err.code)
        }
    } else {
        mlsEngine.stageProcessIncoming(groupId, mlsWire).getOrElse { err ->
            if (err.code == ErrorCode.MLS_DECRYPT_AUTH_FAILED) quarantineDao.insertIfBelowCap(cipherHash)
            return ProcessResult.Rejected(err.code)
        }
    }

    // NOTE: after a successful cryptographic MLS decrypt in Rust staged state, ratchet advances inside overlay.
    // Never abort after successful decrypt merely because inner AppEnvelope is expired or duplicate msgId —
    // commit state + ciphertext ledger to keep ratchet synchronized with peers.

    val rosterSnap = rosterDao.getCurrentRosterSnapshotSync()
    val policyVerdict = if (isGroupJoin) {
        policyVerifier.evaluateWelcomeJoin(outcome, expectedDescriptor, rosterSnap) // checks Welcome group_id == descriptor.mlsGroupId, creator/committer authorized in descriptor, all added leaves == expected target set
    } else {
        policyVerifier.evaluateOutcome(outcome, rosterSnap)
    }
    if (policyVerdict !is AuthorityVerdict.Allowed) {
        mlsEngine.abortStaged(outcome.txToken)
        auditPolicyRejectionSync(policyVerdict)
        return ProcessResult.PolicyRejected(policyVerdict.code)
    }

    // Pre-seal any VaultFileKey DEKs BEFORE opening SQL transaction (fast, outside DB lock).
    // If sealing fails -> abortStaged (ratchet NOT advanced) and retry later.
    val preSealedDeks = mutableListOf<PreSealedDek>()
    try {
        for (msg in outcome.decodedAppMessages) {
            val env = parseAndValidateAppEnvelope(msg) ?: continue
            if (env.kind == 16 /* VAULT_FILE_KEY */ || env.kind == 3 /* FILE_KEY */) {
                val vfk = parseVaultFileKey(env.bodyBytes)
                preSealedDeks += sealDekInMemory(vfk) // stores (blobId, sealedBytes, aadBytes); zeroizes raw DEK right after
            }
        }
    } catch (e: Throwable) {
        preSealedDeks.clear()
        mlsEngine.abortStaged(outcome.txToken)
        throw e
    }

    var sqlCommitted = false
    try {
        var insertedUiItems = 0
        // Blocking Room transaction on the SAME mlsDispatcher thread (no thread hop, no suspension point)
        database.runInTransaction {
            val ok = if (isGroupJoin) {
                groupStateDao.insertInitialGroupStateIfAbsent( // INSERT guarded WHERE NOT EXISTS
                    groupId = outcome.groupId,
                    storageVersion = 1L,
                    statePayload = outcome.statePayloadBytes // full initial canonical KV blob for new group
                )
            } else {
                groupStateDao.applyCasDelta(
                    groupId = outcome.groupId,
                    expectedVersion = outcome.baseStorageVersion,
                    statePayload = outcome.statePayloadBytes, // full updated canonical KV state or verified atomic delta per W1B
                    nextEpoch = outcome.nextEpoch.toLong(),
                    commitSeq = outcome.commitSeqIfCommit ?: dbRecord!!.lastCommitSeq,
                    commitHash = outcome.commitHashIfCommit ?: dbRecord!!.lastCommitHash,
                    newVersion = outcome.baseStorageVersion + 1L
                ) == 1
            }
            if (!ok) throw CasConflictException()

            // Local committer merging its own pending commit must ALSO record its own commit hash in commit_log
            // and its own commit ciphertext hash in processed_mls_ciphertext_hashes so later relay echoes skip OpenMLS:
            if (outcome.localCommitPendingMerged && outcome.commitSeqIfCommit != null) {
                commitLogDao.insertIfAbsentSync(outcome.toCommitLogRow())
                processedDao.insertIfAbsentSync(outcome.selfCommitCiphertextHash)
            } else {
                outcome.commitSeqIfCommit?.let { seq ->
                    commitLogDao.insertIfAbsentSync(outcome.toCommitLogRow())
                }
            }
            processedDao.insertIfAbsentSync(cipherHash)

            for (sealed in preSealedDeks) {
                sealedDekDao.insertIfAbsentByBlobId(sealed.toEntity()) // PK = blob_id; preserves first sealed copy
            }

            for (msg in outcome.decodedAppMessages) {
                val env = parseAndValidateAppEnvelope(msg) ?: continue
                // Roster/scope validation on VAULT_FILE_KEY: Personal scope keys only accepted from Self-Sync group of that owner
                if (!validateMessageScopeAgainstGroup(env, outcome.conversationId)) continue
                if (env.expiresAtUnixMs != null && env.expiresAtUnixMs <= currentWallTimeMs()) {
                    continue // ratchet & ledger ALREADY persisted above -> never abort here!
                }
                val inserted = messageDao.insertIgnoreSync(mapToRow(env, msg, isOutgoing = false))
                if (inserted != -1L) {
                    env.extractFtsTextOrNull()?.let { ftsDao.deleteThenInsertSync(msgIdHex = env.msgId.toHex(), text = it) }
                    insertedUiItems++
                }
                applyEmbeddedControlSideEffectsInsideTx(env) // manifests / receipts / settings / roster notices (atomic DAOs)
            }
            for (artifact in outcome.outboundArtifacts) {
                // Routing rule: COMMIT artifacts target existing pre-commit group members ONLY;
                // WELCOME artifacts target added new member device IDs ONLY (never cross-send Welcome to old members or Commit to joiners).
                outboxAndRelayEnqueueInsideTx(artifact)
            }
        }
        sqlCommitted = true

        // No suspension point between runInTransaction return and commitStaged on this same thread:
        val metaRes = mlsEngine.commitStaged(outcome.txToken)
        preSealedDeks.clear()
        if (metaRes.isFailure) {
            // Extremely defensive fallback: SQL committed and is authoritative -> drop Rust cache for group so next op reloads from DB
            mlsEngine.reloadGroupFromStorage(groupId, outcome.baseStorageVersion + 1, readCommittedStatePayloadFromDb(groupId))
        }
        triggerMonotonicExpiryRescheduleInMemory() // non-suspend signal to priority-queue timer worker
        return ProcessResult.Applied(insertedUiItems)
    } finally {
        // Runs on coroutine cancellation (CancellationException propagates — NEVER swallowed), exceptions, or normal return.
        // Aborts staged overlay ONLY IF SQL did NOT commit (prevents aborting state already persisted to DB!).
        if (!sqlCommitted) mlsEngine.abortStaged(outcome.txToken)
        preSealedDeks.clear()
    }
}
```
**Coroutine boundary wrapper (called from repositories/network callbacks):**
```kotlin
suspend fun CoroutineScope.processIncomingSafely(bytes: ByteArray): ProcessResult {
    return try {
        withContext(mlsDispatcher) { processMlsEnvelopeBlocking(bytes) } // exceptions inside runInTransaction caught below
    } catch (ce: CancellationException) {
        throw ce // ALWAYS rethrow cancellation — never swallow
    } catch (e: CasConflictException) {
        ProcessResult.RetryableConflict // finally already aborted staged token
    } catch (e: SQLiteException) {
        ProcessResult.StorageError(ErrorCode.STORAGE_TX_ABORTED)
    }
}
```

**Rust staged `OverlayStorageProvider` & group commit semantics:**
- [ ] OpenMLS 0.10 storage is trait-based (`StorageProvider`). In `svaka-core` maintain canonical per-group KV state map `CommittedGroupMap` loaded from SQL `state_payload` on cold start and updated only in `commitStaged(txToken)` (executed on `mlsDispatcher` after `runInTransaction` returns).
- [ ] `stage*` operations clone lightweight handle to immutable base (`Arc<HashMap>`) and pass an `OverlayStorageProvider` to OpenMLS:
  - [ ] Reads: consult `overlay` HashMap first; if key absent, read immutable base `Arc<HashMap>`; deleted keys tracked in `tombstone` HashSet.
  - [ ] Writes/deletes: record only in `overlay` and `tombstone` — canonical base map untouched.
- [ ] `statePayloadBytes` carries canonical serialized resulting state for new groups (`newGroup == true`) and either new canonical KV blob or `(upserts, deletes)` delta for existing groups (W1B locks one self-describing encoding recorded in `state_encoding`; simplest cold-start-safe default: serialize updated canonical KV map on every committed transaction and measure size/write ms in W1B — 40-leaf KV state is compact and avoids un-merged delta replay bugs at cold start). `commitStaged` for a local committer first calls OpenMLS `merge_pending_commit` in staged copy if operation produced a local commit so canonical cache reflects merged epoch; on `abortStaged` token discarded and pending commit dropped.
- [ ] Staged tokens have TTL ≤60s with background sweep (sweep runs only on `mlsDispatcher` thread — never sweep concurrently from another thread against active operations) and self-clean abandoned tokens.

#### Algorithm D — Single-use KeyPackage pop inside sequencer Add commit transaction

All steps execute as **synchronous non-suspend** DAO + bridge calls inside **one** `database.runInTransaction { }` block on `mlsDispatcher` (no suspend functions inside a blocking `runInTransaction` lambda — Room forbids suspend DAO calls inside blocking transaction lambdas):

```kotlin
// Non-suspend helper called inside database.runInTransaction { ... } on mlsDispatcher:
fun popOneAvailableKeyPackageSync(targetDeviceId: ByteArray, nowSec: Long): KeyPackagePoolRow? {
    availableKpDao.deleteExpiredForTargetSync(targetDeviceId, nowSec)
    val row = availableKpDao.findOldestAvailableSync(targetDeviceId, nowSec) ?: return null
    val deleted = availableKpDao.deleteByHashSync(row.keyPackageHash) // guarded single-row DELETE
    if (deleted != 1) return null
    issuedKpDao.insertSync(IssuedKeyPackageEntity(row.keyPackageHash, null, System.currentTimeMillis()))
    return row
}
```

Atomic sequencer Add flow (all on `mlsDispatcher`, inside single `database.runInTransaction`):
1. Pop one `SignedKeyPackage` row via `popOneAvailableKeyPackageSync` (delete row + insert `issued_key_package_log` row happen in SQL transaction).
2. Call non-suspend `mlsEngine.stageAddMembers(groupId, listOf(row.wrapperBytes))` on the same thread (Rust staged overlay untouched on failure).
3. Run staged policy verification; on failure throw `PolicyRejectException` so **SQL transaction rolls back the pool pop** and call `mlsEngine.abortStaged` after transaction unwinds (outer `try/finally` with `sqlCommitted` flag pattern from Algorithm C).
4. Stage Welcome/Commit outbound artifacts, and inside the same `runInTransaction` block write `group_states` CAS + `commit_log` row + `processed_mls_ciphertext_hashes` (self-commit hash ledger) + `outbox`/`relay` rows (`COMMIT` artifacts → existing members only, `WELCOME` artifacts → added target device IDs only) + mark `issued_key_package_log.used_in_commit_hash`.
5. On `runInTransaction` return (`sqlCommitted = true`), call non-suspend `mlsEngine.commitStaged` on same thread (merges local `PendingCommit` once). On any exception before `sqlCommitted = true`, outer `finally` calls `abortStaged` and SQLite automatically undoes pool row deletion.

#### Algorithm E — Sequence reconciliation between peers (with TTL floor and bounded retention)

- [ ] Distinguish **local outgoing counter** (`local_send_counters(group_tag)` — tracks only this device’s next outgoing `originSeq` for `groupTag`, incremented transactionally inside `TX_QueueUserMessage` and reset to 0 on `groupTag` rotation) from **remote received sequence tracking** computed over locally retained envelope records plus `origin_seq_floors`.
- [ ] **Retention bounds (prevents infinite requesting of evicted sequence numbers):**
  - [ ] Relay cache envelope copies expire after `≤72 hours` (`FF` relay policy). Locally received unprocessed or relayable envelope records also have bounded retention.
  - [ ] Sender’s own unacknowledged **outbox** items have a maximum lifetime (default **14 days**, configurable `{3, 7, 14}` days) — after hard expiry, outbox item transitions to `EXPIRED_UNDELIVERED` (UI shows `Delivery expired after N days — tap to retry` rather than silently queueing forever) and user can explicitly retry or discard.
  - [ ] Whenever expired/evicted outer envelopes are purged from `relay_envelopes`, advance `origin_seq_floors.first_available_seq` per `(group_tag, origin_device_id)` in the **same SQL transaction** to `max(seqFloor, oldestEvictedSeq + 1)` (or `lastContiguousEvictedSeq + 1` where sequences contiguously evicted from oldest). `origin_seq_floors` tracks the lowest `originSeq` still potentially available from this node.
- [ ] Sequence vector representation per `(groupTag, originDeviceId)`: pair `(availableFromSeq = origin_seq_floors.first_available_seq, highestContiguousSeq, missingRangesBitmap512B over next 4,096 sequence numbers above contiguous point)` — compact and bounded.
- [ ] Handshake on transport session (after mutual transport authentication AND **before-encrypt commit catch-up check** exchanging `(groupTag, epoch, lastCommitSeq, lastCommitHash)` and pulling missing `commit_log` commits first):
  1. Exchange `SyncHello { groupTagsSupported: [(groupTag, lastCommitSeq, epoch)], perOriginVectors: [...] }` (batched max 64 origins per control message, `origin_seq_floors` included so requester never requests sequences below peer’s `first_available_seq`).
  2. Compute `wantRanges` = peer ranges intersected with `requester.neededAndNotQuarantinedRanges` **and** `requester.origin_seq_floors` (for sequences we ourselves evicted long ago and already consumed or marked expired — never re-pull sequences already in `processed_mls_ciphertext_hashes` or older than our local retention floor; only pull sequences we genuinely never processed and that are above peer’s advertised floor).
  3. Request pages (`GetEnvelopes(groupTag, originDeviceId, startSeq, endSeq, maxCount)` with `maxCount ≤ 128` and serialized byte page cap `≤2 MB`). Sender replies with exact stored `outer_wire_bytes` (`is_relay_copy` bytes identical to local inbox copy — stored once in unified envelope storage keyed by `envelope_hash` to avoid double storage divergence); sequences already evicted (`seq < peerFloor`) are skipped by receiver and reported back in `SyncProgress { skippedExpiredBelowFloorCount }` so UI can show honest `Some older messages expired before delivery` indicator once instead of requesting them repeatedly.
  4. Receiver inserts envelopes with `INSERT OR IGNORE` (`UNIQUE(group_tag, origin_device_id, origin_seq)` constraint), feeds **unprocessed** MLS ciphertexts (checked against `processed_mls_ciphertext_hashes`) into Algorithm C on `mlsDispatcher`, and acknowledges sequence ranges only after `runInTransaction` commits.

#### Algorithm F — Sealed DEK locked intake, unwrap & JVM memory honesty

- [ ] **Intake (Standard Mode background, pre-sealed before SQL commit):**
  - [ ] Algorithm C decrypts staged MLS messages in `svaka-core` and returns `StagedOutcome` (canonical MLS state still uncommitted in overlay).
  - [ ] For each `VaultFileKey`/`AttachmentKey` `{blobId, dekBytes, aadBytes, ...}`: immediately call Tink `HybridEncrypt.encrypt(dekBytes, keyEnvelopeAad(blobId))` in RAM using local **public** `VaultEnvelopePublicKey` → produce `sealedBytes`. Note `sealed_dek_envelopes.aad_bytes` column stores the **file** `StreamingAead` AAD (`aadBytes`), while `HybridEncrypt` uses `keyEnvelopeAad(blobId)` = `SHA-256("SVAKA/v1/dek-envelope-aad\0" || blobIdUtf8)` — two distinct AAD contexts documented in code so they are never mixed up.
  - [ ] Pass already-sealed envelopes into Algorithm C’s `runInTransaction` → insert via `INSERT OR IGNORE INTO sealed_dek_envelopes(blob_id, ...)` in the same SQL transaction that commits MLS ratchet state. Zeroize raw `dekBytes` arrays (`dekBytes.fill(0)`) in Kotlin `finally` right after sealing and rely on `Zeroizing<Vec<u8>>` in Rust.
  - [ ] Result: if sealing fails, `abortStaged` runs (SQL never advances ratchet without persisting sealed DEK) and message is retried later — **no state advance without sealed DEK persistence**, and no asymmetric crypto holding the DB write lock.

- [ ] **Unlock & RAM-only wrapped-DEK session cache:**
  - [ ] Initialize Keystore AES-GCM `Cipher` in decrypt mode with stored IV → pass to `BiometricPrompt.CryptoObject`. In `onAuthenticationSucceeded`, use `result.cryptoObject?.cipher` (only the authenticated `Cipher` instance) to decrypt stored `VaultEnvelopePrivateKey` bytes.
  - [ ] Construct Tink `HybridDecrypt` primitive once per unlocked vault session and clear raw `ByteArray` parameter buffer immediately after primitive construction. Keep the `HybridDecrypt` reference only inside an `UnlockedVaultSession` object with explicit `close()` that nulls reference and wipes `sessionKey` — never store `HybridDecrypt` in a global static singleton that survives lock.
  - [ ] **Never cache raw unwrapped DEKs in a plaintext `LruCache`:** RAM cache holds at most 64 entries of `(blobId → encryptedDekUnderRamSessionKey)` where `sessionDekCipherKey` is a random 256-bit AES-GCM key generated in RAM at unlock (`Cipher` AES-GCM encryption of DEK with random IV per cache entry; IV stored alongside entry in RAM). Only decrypt a single file’s DEK into a short-lived `ByteArray` when opening a stream/chunk, and clear decrypted segment key buffers after use where API allows (`zeroize` for byte buffers we own; Tink StreamingAead consumes DEK keyset bytes internally — see heap honesty note below).
  - [ ] On auto-lock, Panic Lock, or Strict Lock: set `sessionKey.fill(0)`, clear the session cache map, drop `HybridDecrypt` reference (null out), close ExoPlayer/DataSources and all open FDs first, then mark vault locked. `sessionKey` wiping makes any leftover cached ciphertext blobs in unreferenced maps useless even if Java GC hasn’t collected entry objects yet (practical cryptographic erasure in managed heap — stronger than relying on `.fill(0)` of each DEK).

- [ ] **JVM / Tink internal heap copy honesty (`zeroize-audit` alignment):**
  - [ ] Explicitly document in code and threat guide: `ByteArray.fill(0)` and Rust `Zeroizing<Vec<u8>>` wipe **buffers we own** (volatile/non-elided stores in Rust `zeroize`, ordinary stores in JVM); they cannot wipe immutable Java objects, Tink internal key material copies inside `KeysetHandle`/primitives, JIT-compiled stack/register spills, or garbage-collected unreachable copies.
  - [ ] Mitigation for managed heap: keep raw private keys/DEKs in RAM only inside shortest-possible scopes, minimize copies (`Arrays.copyOf` avoided where possible), wrap DEKs with `sessionKey` in RAM cache instead of caching raw DEKs, keep unlocked vault session bounded by auto-lock timer, and rely primarily on **Keystore hardware-bound wrapping keys never existing in user-space RAM** (only wrapping-key handles stay in hardware TEE/StrongBox).

#### Algorithm G — Blob byte-range interval tracking and merge

Maintain sorted disjoint intervals per partial transfer:
- [ ] On receiving byte range `[start, end)` verified length `end - start`:
  - [ ] Merge with any overlapping/adjacent intervals in same SQL transaction: new interval covers union `[minStart, maxEnd)`.
  - [ ] Write bytes to `RandomAccessFile`/`FileChannel` at position `start` (`channel.position(start)` then fully write loop — handle short writes in `while (buffer.hasRemaining()) channel.write(buffer)`).
  - [ ] `fsync` channel (`channel.force(true)`) before inserting/merging interval row in SQL transaction so recorded intervals never exceed flushed disk bytes after power loss.
- [ ] Completion check: `single interval == [0, expected_cipher_size)` where `expected_cipher_size` is exact ciphertext byte length (`cipherSizeBytes`, never plaintext length) and merged interval count == 1 → verify SHA-256 streaming hash over file (64 KiB buffer) == `expected_cipher_sha256` → atomic rename into `committed/` directory (directory `fsync` where supported) → run `TX_BlobCommitted` (`INSERT OR IGNORE` into `blobs` with exact ciphertext `size_bytes` — existing `blob_references` rows recorded from manifests/messages already point to this `blob_id` and now resolve to a live row; delete `partial_blobs`/`partial_blob_intervals` rows in same SQL transaction). If hash mismatch → delete partial file and reset intervals (count failure attempt; after 3 failures from same seed peer, stop requesting from that peer and select alternate source).

#### Algorithm H — Disappearing message timer scheduling

- [ ] Persist `expires_at_ms` (wall clock epoch ms) in `messages`.
- [ ] At insert and app process start:
  - [ ] Compute `delayMs = expires_at_ms - System.currentTimeMillis()`.
  - [ ] Clamp negative `delayMs` to `0` (immediate purge).
  - [ ] Schedule in-memory coroutine `Job` on dedicated timer scope with `delay(delayMs)` (uses Kotlin coroutines monotonic time source internally for delays — immune to wall clock jumps while process alive).
- [ ] Keep at most one process-wide priority-queue timer scheduler (min-heap keyed by next `expiresAtMs`) instead of thousands of individual coroutine timers: one coroutine sleeps until earliest expiry using monotonic delay, wakes, purges all rows with `expires_at_ms <= nowWall`, recomputes heap from DB query `SELECT ... ORDER BY expires_at_ms LIMIT 500`, sleeps again. Reset/reload trigger channel notified on any new insert.
- [ ] Clock tamper protection across restarts: persist `lastSeenWallMs` (updated periodically on monotonic schedule, max once/min to limit flash writes) and read Android `Settings.Global.BOOT_COUNT` inside `try/catch (SecurityException)` with fallback sentinel `bootKnown = false` (no permission prompt for boot count). While process alive, expiry scheduling uses coroutine `delay()` monotonic time. On process restart, effective wall comparison clock = `max(System.currentTimeMillis(), lastSeenWallMs - 5*60_000L)` so setting device clock backward by hours/days cannot extend expired disappearing message lifetime beyond bounded 5-minute NTP skew margin; if clock jumped forward >24h unexpectedly while boot count unchanged, apply expiry only for messages whose absolute `expiresAt` has legitimately passed and log clock anomaly in local diagnostics.

#### Algorithm I — Strict Mode ciphertext staging and overflow backpressure

- [ ] Incoming transport session while `AppLockState == STRICT_LOCKED`:
  - [ ] Validate outer transport session peer identity and outer `RelayEnvelope` signature and TTL/quota (these checks need **public roster info only**, not decrypted DB — keep minimal **public non-secret routing allowlist cache** on disk outside SQLCipher? Roster public keys are public keys — storing a read-only public `public_roster_cache.cbor` file in app-private storage **outside** encrypted DB for outer signature verification does not leak message content; however member list metadata privacy on device theft is protected if public cache itself is encrypted by Keystore non-biometric key independent of SQLCipher chat DB — yes! Wrap `public_roster_cache` with a Keystore AES key available in Strict Lock so routing signature checks work while message DB remains closed. Specify: `StrictRoutingStore` holds encrypted-by-Keystore list of active `(deviceId, transportPubkey, groupTag)` entries — no message content, no DEKs).
  - [ ] Append valid outer envelope bytes (length-prefixed, count-tracked) to current `.stg` segment file (`FileChannel` append + `force(false)`), tracking total bytes across segments in counter file/SQLite-free atomic counter file with checksummed header.
  - [ ] Only send transport-level receipt for frame once flushed to staging file (never ack target message delivery — target acks are only sent after real MLS decrypt into SQLCipher post-unlock!). Crucial distinction: **transport frame flush receipt ≠ end-to-end delivery ack**. Delivery status on sender remains `Queued`/`Waiting` until target decrypts after user unlocks — truthful UI preserved automatically.
  - [ ] If staging bytes ≥ 50 MB cap or disk free space < 256 MB safety floor → stop accepting frames and close peer session cleanly without flushing unwritten frames; sender outbox retries later.
- [ ] On user biometric unlock:
  - [ ] Open Room/SQLCipher (verify DB integrity).
  - [ ] For each `.stg` segment in order: read frames in batches of ≤200, run Algorithm C per envelope (idempotent dedup handles overlap), and after batch transaction commits, truncate/delete processed segment only when segment’s all frames applied. Crash mid-import is safe: unprocessed portion or already-processed portion re-read on next attempt and deduplicated by `cipher_hash`.

#### Algorithm J — Mesh call admission and DTLS fingerprint binding

- [ ] Host builds `CallSession` canonical bytes with `callSessionId` (16B random), `hostDeviceId`, `mode`, `participantDeviceIds` (sorted distinct active devices; verify set size ≤3 for video mesh excluding host? Define canonical list as **all admitted participant device IDs excluding host? To avoid off-by-one ambiguity define `participantDeviceIds` as complete list INCLUDING hostDeviceId**, count must include host and `count ≤ 4` for video, `count ≤ 6` for audio — state explicitly complete list includes host and contains `hostDeviceId`), `admissionExpiryUnixSec = now + 300s`, `protocolVersion`, `codecPolicyId`, and host signature over domain tag.
- [ ] Receiver on `CALL_SESSION` MLS message:
  1. Verify OpenMLS authenticated sender == `hostDeviceId` mapped leaf device (prevents non-host forging host session).
  2. Verify signature, expiry, participant cap, and that own `deviceId` is in `participantDeviceIds` (or receiver is host). If own device not listed → do not join mesh, optionally ignore silently.
- [ ] On `CALL_SIGNAL` SDP offer/answer/candidate for `callSessionId`:
  - [ ] Verify MLS sender device’s `deviceId` is in `participantDeviceIds` **and** `targetDeviceId` inside `CALL_SIGNAL` equals own `deviceId` (or broadcast mesh candidate with target field explicit — always include explicit `recipientDeviceId` in `CallSignalPayload` so peer filters cleanly without parsing other peers’ SDP).
  - [ ] Extract SDP `a=fingerprint:sha-256` line(s) and pass SDP unchanged into WebRTC `setRemoteDescription`; after `PeerConnection` DTLS negotiation completes (or via WebRTC peer certificate API once connected — WebRTC Android exposes remote peer certificate chain via `PeerConnection` stats/SSL certificate access or verifying DTLS handshake fingerprint through SDP pinning since WebRTC verifies DTLS peer fingerprint against SDP offer/answer — WebRTC stack enforces SRTP/DTLS fingerprint matching from remote SDP by standard), confirm peer certificate fingerprint matches the exact SDP fingerprint. Any mismatch/answer-from-unlisted-device closes connection with `E-6003`. Since SDP came over MLS-authenticated channel from listed device, fingerprint binding is established cryptographically.

### 8.7 Binder IPC contracts and process isolation (`:calls`, `:syncnet`)

- [ ] Manifest declarations:
  - [ ] Services declared `android:exported="false"` with `android:process=":calls"` or `":syncnet"`.
  - [ ] Optional custom signature permission `com.<owned>.permission.INTERNAL_IPC` with `android:protectionLevel="signature"` and `android:permission` on service — defense in depth on top of non-exported flag.
- [ ] Inside every Binder Stub method first statement: `enforceCallerIsSelf()` checking `Binder.getCallingUid() == context.applicationInfo.uid` (processes of same app share UID; throw `SecurityException` otherwise — never log raw UID data externally).
- [ ] `onBind` returns AIDL interface; main process client registers `DeathRecipient` (`linkToDeath`) on remote binder:
  - [ ] If `:calls` crashes during call: main process `binderDied()` callback immediately tears down call UI to `CALL_ENDED_ABRUPTLY` with reason `Audio service interrupted`, releases Telecom active call state and audio focus, notifies remote peer over MLS (`CALL_SIGNAL hangup reason process_restart`) so peer does not hear hanging silence.
  - [ ] If `:syncnet` crashes mid-sync: main process closes sync session handle; any unacknowledged envelopes remain in outbox/relay cache (nothing committed in `:syncnet` because `:syncnet` never opens DB).
- [ ] **Never send files/blobs/media bytes across Binder:** pass `blobId` (`String` UUID) or small SDP/candidate strings/byte arrays (`≤64 KB` per transaction; total transaction cap enforced `≤256 KB` to stay far below Android ~1 MB Binder transaction buffer limit).

AIDL interface summary:
```text
ICallProcess.aidl (in :calls):
  - startPeerSession(callSessionId: byte[], selfDeviceId: byte[], isVideo: boolean, iceServersConfig: byte[]): int
  - applyRemoteSdp(callSessionId: byte[], peerDeviceId: byte[], sdpType: String, sdp: String): void
  - addRemoteIceCandidate(callSessionId: byte[], peerDeviceId: byte[], candidateJson: String): void
  - setMicrophoneMuted(callSessionId: byte[], muted: boolean): void
  - setCameraEnabled(callSessionId: byte[], enabled: boolean): void  // false => stopCapture and release capturer
  - switchCamera(callSessionId: byte[]): void
  - setAudioRoute(route: int): void   // EARPIECE, SPEAKER, BLUETOOTH, WIRED
  - closePeer(callSessionId: byte[], peerDeviceId: byte[]): void
  - shutdownCallSession(callSessionId: byte[]): void // full teardown + stop foreground service inside :calls
  - registerCallback(cb: ICallProcessCallback): void

ICallProcessCallback.aidl (implemented in main process):
  - onLocalIceCandidate(callSessionId: byte[], peerDeviceId: byte[], candidateJson: String): void
  - onLocalDescriptionCreated(callSessionId: byte[], peerDeviceId: byte[], sdpType: String, sdp: String): void
  - onPeerConnectionState(callSessionId: byte[], peerDeviceId: byte[], state: int, detail: String): void
  - onQualityStats(callSessionId: byte[], peerDeviceId: byte[], statsCbor: byte[]): void // <=4 Hz per peer max
  - onForegroundServiceStateChanged(active: boolean, isCamera: boolean): void

ISyncNetProcess.aidl (in :syncnet — runs bounded DataChannel sync session):
  - startDataChannelSync(sessionHandleId: String, localDeviceId: byte[], iceServersConfig: byte[]): void
  - applySignalingSdp(sessionHandleId: String, type: String, sdp: String): void
  - addIceCandidate(sessionHandleId: String, candidateJson: String): void
  - sendDataFrame(sessionHandleId: String, frameBytes: byte[]): void // flow-controlled by ack window
  - stopSession(sessionHandleId: String): void

ISyncNetCallback.aidl:
  - onDataChannelOpen(sessionHandleId: String): void
  - onDataFrame(sessionHandleId: String, frameBytes: byte[]): void // <=256 KB chunks, flow-controlled
  - onDataChannelClosed(sessionHandleId: String, reasonCode: int): void
  - onLocalSdpOrCandidate(sessionHandleId: String, kind: int, text: String): void
```
Foreground service for active calls runs **inside `:calls` process** with typed `foregroundServiceType` matching mic/camera, and stops when session ends so Android does not kill main process for FGS lifecycle coupling.

### 8.8 Concurrency, dispatchers, and structured cancellation

| Executor / dispatcher | Purpose | Rules |
|---|---|---|
| `Dispatchers.Main.immediate` | Compose UI, ViewModel state updates, launching `BiometricPrompt` | Never run DB, Argon2id, file I/O, or MLS crypto here |
| `mlsDispatcher`: one process-singleton `Executor.asCoroutineDispatcher(Executors.newSingleThreadExecutor { r -> Thread(r, "svaka-mls").apply { isDaemon = true } })` | **All** synchronous Rust `MlsEngine` calls, `svaka-core` staged state cache, and Room blocking `database.runInTransaction` MLS state writes | Runs on one single thread with **zero suspension points** inside `processMlsEnvelopeBlocking` — no cross-dispatcher lock-ordering deadlock and no cancellation window between SQL commit and Rust `commitStaged`. Expose coroutine `suspend` wrappers at repository boundary using `withContext(mlsDispatcher)` which preserve caller cancellation at entry/exit (`ensureActive()`), while inner blocking loop always completes SQL+Rust reconciliation atomically. Close backing executor via `ExecutorCoroutineDispatcher.close()` in unit-test `tearDown`/test `Application` shutdown so JUnit never hangs on leaked threads. Argon2id KDF runs on separate `Dispatchers.IO` (`withContext(Dispatchers.IO)` + `ensureActive()` before/after) so 300ms KDF never blocks MLS thread. |
| `dbWriteDispatcher` (UI / non-MLS background DB writes) | Non-MLS Room suspend transactions (outbox status updates, vault manifest queries, backup staging) | MLS group state + ingress message writes run on `mlsDispatcher` via blocking `runInTransaction` with synchronous DAOs (not hopping to a separate DB thread pool — avoids lock-ordering inversion between `mlsDispatcher` and Room transaction executor). Other background DB writers never acquire or call into `MlsEngine` while holding a Room transaction (strict one-way lock order: non-MLS DB TX commits before publishing MLS control messages; never DB TX → MlsEngine lock nesting from two threads). |
| `networkReadDispatcher = Dispatchers.IO.limitedParallelism(4..8)` | Socket reads, NSD callbacks, byte-range chunk reads | Structured `SupervisorJob` scoped to session object; cancelling session closes socket and cancels child coroutines. Enqueue incoming network frames into bounded `Channel<ByteArray>(capacity = 64)` (no `DROP_OLDEST` — use suspending `send` so full channel applies TCP backpressure to sender instead of dropping ciphertext). Re-throw `CancellationException` in every `try/catch` or `runCatching`; use `withTimeoutOrNull` only at outer session timeout boundary so inner socket operations stay cancellable. Wrap unavoidable blocking legacy socket calls in `runInterruptible(dispatcher)` so coroutine cancellation closes socket cleanly. |
| `fileIoDispatcher = Dispatchers.IO` | Streaming crypto file I/O, SHA-256 hashing, Media3 `DataSource` reads (ExoPlayer manages its own playback loader thread) | Use bounded fixed-size `ByteArray(64*1024)` buffers pooled/reused; zeroize after use where DEK/plaintext-bearing |

### 8.9 UI low-level design (`Graphite` theme, navigation routes, state classes)

#### Theme tokens and component library

Composable primitives defined once in `ui/theme` and `ui/components`:
- [ ] `GraphiteColors` (Color tokens from Section 8.9 table below) and `GraphiteTheme { content }` wrapping `MaterialTheme(colorScheme = ..., shapes = Shapes(small = RoundedCornerShape(2.dp), medium = RoundedCornerShape(2.dp), large = RoundedCornerShape(2.dp)), typography = ...)`, setting all `surface*` elevation colors flat via `Surface(tonalElevation = 0.dp, shadowElevation = 0.dp)` defaults.
- [ ] Reusable primitives:
  - [ ] `FlatPanel(modifier, borderColor = GraphiteColors.Border, contentPadding = 12.dp, content)` → `Box` with `.background(Surface).border(1.dp, borderColor)` and zero elevation.
  - [ ] `HairlineRow(modifier, onClick?, verticalPadding = 14.dp, content)` → `Row` with `heightIn(min = 56.dp)` + bottom `HorizontalDivider(1.dp, BorderSubtle)` and touch bounds ensured ≥48dp.
  - [ ] `SquareButton(text, onClick, style: Accent|Plain|Destructive, enabled = true)` → `OutlinedButton` with `shape = RoundedCornerShape(2.dp)`, `minHeight = 48.dp`, border `1.dp`, transparent/surface background, monospace or sans medium label (uppercase sparingly for status tags, not long text).
  - [ ] `StatusChip(label: String, level: StatusLevel)` → compact monospace 12sp label inside 1dp border with text label included (never color dot alone).
  - [ ] `MonospaceText(text, style)` → 12sp monospace for hashes/timestamps/status codes.

**Theme color values:**

| Token | Hex | Usage |
|---|---|---|
| `Bg` | `#12141C` | Screen background (`#000000` OLED option in personal settings) |
| `Surface` | `#1A1D29` | Input fields, own-message panels, elevated-only-by-color panels |
| `SurfaceActive` | `#222638` | Selected row background |
| `Border` | `#3D4560` | 1dp component borders (bumped from `#343A52` where used as sole interactive boundary to reach ≥3:1 non-text contrast on `#12141C` — verify ratio in CI token test) |
| `BorderSubtle` | `#25293A` | Decorative hairline separators (non-interactive) |
| `TextPrimary` | `#DCE1F2` | Primary text |
| `TextSecondary` | `#9AA3C0` | Secondary text |
| `Accent` | `#7AA2F7` | Default accent (alternative `#D8A657` in personal theme preference) |
| `Verified` | `#9ECE6A` | Verified state text/icon |
| `Warning` | `#E0AF68` | Pending/warning state text/icon |
| `Danger` | `#F7768E` | Destructive action border/text |
| Corner radii | `0.dp` top bars/tabs/list rows, `2.dp` buttons/inputs/panels | All surfaces `0.dp` elevation |
| Spacing scale | `4, 8, 12, 16, 24.dp` | Base grid |
| Typography | System sans default for content; `FontFamily.Monospace` for metadata/timers/fingerprints | 16sp body, 14sp secondary, ≥12sp mono |

#### Navigation routes (`NavHost` typed routes)

| Route (string/type) | Screen composable | Required guard / behavior |
|---|---|---|
| `onboarding` | First-run choice (`Create family` vs `Scan invite` vs `Restore backup` vs `Admin recovery`) | Shown only if `family_meta` absent |
| `genesis_setup` | Founding admin setup + optional co-founder scan + recovery passphrase prompt | Biometric required to generate keys |
| `unlock` | Lock / Panic Lock screen (biometric + passphrase fallback) | Entry point after process start or Strict/Panic lock; `FLAG_SECURE` |
| `chats` | Tab 1 Chats list | Top bar: sync status chip, `Sync now`, `Panic Lock` icon |
| `conversation/{conversationIdHex}` | Conversation screen (Paging 3 messages) | Sender verification banner if key changed |
| `group_info/{conversationIdHex}` | Group members, safety numbers, Group View Code | `FLAG_SECURE` on safety QR |
| `invite_create` | Admin invite mode chooser & live QR | Biometric before QR; `FLAG_SECURE` |
| `invite_sas` | Joiner/admin SAS comparison screen | Prevents accidental back without burning nonce (BackHandler intercepts → confirm cancel & burn) |
| `invite_scan` | CameraX + ZXing scanner | Used for invite QR, safety QR, Wi-Fi hotspot QR |
| `vault` | Tab 2 Vault scope switch (`Shared`/`Personal`), folder/file list | Vault lock screen if vault locked |
| `vault_folder/{scope}/{folderId}` | Folder contents, Trash entry | Scope enforced in ViewModel query |
| `vault_item/{fileVersionIdHex}` | Version history, manifest details, conflict actions | Decryption gated by unlock |
| `viewer/{blobIdHex}` | Internal image/PDF/AV viewer | `FLAG_SECURE`; closes on lock event immediately |
| `family` | Tab 3 Members & devices overview + Security Center entry | Admin actions gated by role & quorum |
| `device_detail/{deviceIdHex}` | Device hardware details, safety fingerprint, revoke button | Revocation dialog plain consequences |
| `security_center` | Security posture dashboard, audit log, diagnostics buttons | Read-only except user-tapped tests |
| `settings` | Appearance, Privacy toggles defaults, App Lock mode, Backup/Restore, Offline Sync, Storage Manager, Network (STUN/TURN/ntfy URL), About & Licenses | Changing security settings requires biometric confirmation |

#### ViewModel state contract example (`ConversationViewModel`)

```kotlin
data class ConversationUiState(
    val title: String = "",
    val items: PagingData<UiMessageRow> = PagingData.empty(), // PagingData emitted via cachedIn(viewModelScope)
    val isConnected: Boolean = false,
    val connectionLabel: String = "",
    val showKeyChangeBanner: Boolean = false,
    val readReceiptsEnabled: Boolean = false,
    val disappearingSec: Long = 0,
    val composerText: String = "",
    val isSyncInProgress: Boolean = false,
    val syncErrorMessage: String? = null
)

sealed interface ConversationUiAction {
    data class UpdateComposer(val text: String) : ConversationUiAction
    data object SendText : ConversationUiAction
    data class ReplyTo(val msgIdHex: String) : ConversationUiAction
    data class DeleteForMe(val msgIdHex: String) : ConversationUiAction
    data class DeleteForEveryone(val msgIdHex: String) : ConversationUiAction
    data object SyncNow : ConversationUiAction
    data class ToggleReadReceipts(val enabled: Boolean) : ConversationUiAction
    data class AcknowledgeSafetyBanner(val token: String) : ConversationUiAction // verified via source flow
}
```
Paging + `StateFlow` combination note: keep `PagingData` in separate `val pagingItems: Flow<PagingData<UiMessageRow>>` from scalar `uiState: StateFlow<ConversationUiState>` so typing in composer (`UpdateComposer`) never invalidates and re-queries the Paging stream — important performance rule for NFR-PERF-02.

#### Notification channels and PendingIntent security

| Channel ID | Importance | Default behavior | Notes |
|---|---|---|---|
| `messages_default` | `IMPORTANCE_DEFAULT` (or HIGH if sound enabled per chat) | Sound/vibration per user setting | `MessagingStyle` built locally post-decrypt |
| `calls_incoming` | `IMPORTANCE_HIGH` | Bypass DND only if user grants policy access (never auto-bypass) | Full-screen intent permission on Android 14+ requested contextually only if needed for Telecom/CallStyle behavior |
| `calls_ongoing` | `IMPORTANCE_LOW` | Silent persistent notification while in call | Used by `:calls` typed foreground service |
| `security_alerts` | `IMPORTANCE_HIGH` | Audible by default | Used for key changes, `ADMIN_RECOVERY_SUCCESSION`, revocation alerts — generic text on lock screen |
| `storage_backup` | `IMPORTANCE_LOW` | Silent | Backup progress or backup reminder |

Every notification `PendingIntent` created with `PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT` and explicit Intent targeting non-exported internal trampoline activity that checks lock state before routing.

### 8.10 Call state machine and media profile defaults

| Call state | Entry event | Allowed transitions & actions |
|---|---|---|
| `IDLE` | No active session | `START_OUTGOING` → `RINGING_OUT` (create `CallSession`, send MLS offer/ticket) |
| `INCOMING_OFFER_RECEIVED` | Valid MLS call signal + push wake for known `callId` | `ACCEPT` → `CONNECTING`; `DECLINE` → send decline MLS signal → `ENDED`; 45s timeout → `MISSED` |
| `RINGING_OUT` | Local user initiated; ring-window FGS started | Remote `accept` → `CONNECTING`; remote `decline`/timeout 45s → `ENDED`; local cancel → `ENDED` |
| `CONNECTING` | ICE/DTLS negotiation underway | `PeerConnection.State.CONNECTED` (verify remote DTLS fingerprint bound) → `ACTIVE`; ICE failure 20s → retry ICE restart once → `ENDED` |
| `ACTIVE` | Media flowing | Mic/camera toggles, route changes, hold via Telecom → `ON_HOLD`; ICE disconnected → `RECONNECTING` (ICE restart, 20s grace) → back `ACTIVE` or `ENDED` |
| `ON_HOLD` | Telecom hold/local hold | `resume` → `ACTIVE`; remote end → `ENDED` |
| `RECONNECTING` | ICE disconnected on network switch | ICE restart succeeds → `ACTIVE`; timeout → `ENDED` |
| `ENDED` | Hangup/end-all/process death/terminal failure | Clean up `:calls` resources synchronously/asynchronously → stop FGS → write local `call_history` row in main process SQL → process exits after grace → `IDLE` |

Default media profile parameters (`PeerConnection.RTCConfiguration` and track constraints):
- [ ] ICE servers: list of public STUN URLs (configurable list in Network settings) + optional user TURN URLs/credentials only if non-blank.
- [ ] `iceTransportsType` default `ALL` (or `NO_HOST` if user enables strict IP-hiding mode later — note host candidate reveals LAN IP to peer family members who already know it; remote srflx reveals public IP to peer and TURN if used — document in guide).
- [ ] Audio: Opus preferred WebRTC codec (WebRTC handles Opus natively), `AudioTrack` constraints echoCancellation=true, noiseSuppression=true, autoGainControl=true; audio bitrate hints adaptive.
- [ ] Video: start constraints `width ≤1280` (720p), `height ≤720`, `frameRate` target 24–30 on Wi-Fi, 15–24 on cellular; default cellular cap 540p; simulcast **off** for 1:1 P2P (unneeded without SFU — saves CPU/bandwidth!). For mesh group calls, cap video to 360p–480p per outgoing stream when participant count ≥3 because mesh uplink multiplies `(N-1)` streams — explicit LLD rule: mesh 3–4 video participants default 360p/15–24fps with adaptive degradation to audio-only if uplink congestion detected in stats (`packetsLost` / RTT threshold sustained).

---

### 8.11 Permissions, Intents, Binder, and SavedState security (skill-reviewed rules)

Reviewed against `android-intent-security`, `android-permissions-security`, and `android-intent` best practices:

- [ ] **Runtime permission 3-state workflow (no cached permission booleans):** Before every permission-protected API call, query `ContextCompat.checkSelfPermission(...)` dynamically and wrap the framework call in `try/catch (SecurityException)` (handles one-time/revoked permissions). Request flow: check granted → if `shouldShowRequestPermissionRationale()` true show in-app rationale dialog with explicit `Continue` button → launch `ActivityResultContracts.RequestPermission`/`RequestMultiplePermissions` → on denial when `!shouldShowRequestPermissionRationale()` (permanent denial) show plain message with button opening `Settings.ACTION_APPLICATION_DETAILS_SETTINGS` (`Uri.fromParts("package", packageName, null)`). Never loop auto-re-requesting on `onResume` after denial.
- [ ] **Minimal permission manifest & zero broad storage permissions:** Declare only `INTERNET`, `ACCESS_NETWORK_STATE`, `CHANGE_WIFI_MULTICAST_STATE` (for NSD multicast lock), `CAMERA` (QR scanner and video calls — no `FLASHLIGHT` manifest permission needed for CameraX torch control; verify on target SDK), `RECORD_AUDIO` (calls and user-initiated voice notes), `POST_NOTIFICATIONS` (API 33+ runtime), `MANAGE_OWN_CALLS` + `FOREGROUND_SERVICE` and typed `FOREGROUND_SERVICE_MICROPHONE`/`CAMERA`/`PHONE_CALL` for calls, `BLUETOOTH_CONNECT` (API 31+ for call audio routing only — request contextually when user pairs/uses Bluetooth route or call starts; never `BLUETOOTH_SCAN` unless explicitly adding Bluetooth discovery later), and `WAKE_LOCK` **only** if WebRTC/UP connector runtime requires — avoid holding custom partial wake locks ourselves. **Never** declare `READ_CONTACTS`, `READ_PHONE_STATE`, `READ_SMS`, `READ_EXTERNAL_STORAGE`, `READ_MEDIA_IMAGES`, `ACCESS_BACKGROUND_LOCATION` — file selection uses SAF / Photo Picker with zero storage permissions.
- [ ] **Offline LocalOnlyHotspot permission matrix (API-specific, no tracking):**
  - [ ] API 33+: declare `android.permission.NEARBY_WIFI_DEVICES` with `android:usesPermissionFlags="neverForLocation"` attribute on `<uses-permission>` and request runtime permission **only when user taps Start Offline Hotspot** — never request location permissions simultaneously with `ACCESS_BACKGROUND_LOCATION`.
  - [ ] API <33 (API 28–32): Android framework `WifiManager.startLocalOnlyHotspot()` requires `ACCESS_FINE_LOCATION` runtime permission on legacy Android versions even though SVAKA never reads location coordinates — explain this plainly in an in-app rationale dialog (`"Android requires Location permission to turn on a local Wi-Fi hotspot. SVAKA never reads or stores your location."`), request **foreground** `ACCESS_FINE_LOCATION` only, and if user declines, disable Offline Hotspot gracefully with message (`Same-Wi-Fi LAN sync and USB bundles still work without hotspot permission`) and continue offering `.svsync` USB bundle and normal LAN NSD modes.
  - [ ] Never cache permission grant state in fields (OS can revoke permissions in Settings at any time).

- [ ] **Exported components, dynamic receivers & broadcasts:**
  - [ ] Only `MainActivity` is exported (for `MAIN` + `LAUNCHER` intent filter — no `BROWSABLE` deep links needed because invites are raw CBOR scanned in-app QR codes, avoiding link-hijacking surface). All Services, Receivers (static), and ContentProviders set `android:exported="false"`.
  - [ ] All dynamically registered receivers use `ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)`. If `minSdk < 33`, also declare `<permission android:name="${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" android:protectionLevel="signature"/>` and matching `<uses-permission android:name="${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"/>` in `AndroidManifest.xml` per AndroidX requirement. Register for system protected broadcasts only (`ACTION_SCREEN_OFF`, connectivity callbacks via `ConnectivityManager.NetworkCallback` preferred over broadcasts). **Never** call `Binder.getCallingUid()` inside `BroadcastReceiver.onReceive` to authenticate a broadcast sender (it returns own UID) and never use `sendStickyBroadcast`.

- [ ] **Incoming Intent validation & Intent Redirection prevention:**
  - [ ] `MainActivity` (`onCreate` and `onNewIntent`) validates any incoming intent against strict allowlist of expected navigation extras (or ignores all extras entirely — default **ignore all untrusted Intent extras** and route to `onboarding`/`unlock`/last state in RAM). Never accept nested `Intent` Parcelable extras, never call `startActivity(incoming.getParcelableExtra(...))` (`Intent` redirection), reject inbound `FLAG_GRANT_*_URI_PERMISSION` flags on non-SAF intents, clear `intent.selector` on outgoing explicit intents if any, and call `setIntent(sanitizedIntent)` in `onNewIntent` only after filtering. If nested intents are ever introduced, sanitize via `androidx.core.content.IntentSanitizer` with explicit component/action allowlist and `sanitizeByThrowing` (no URI grant flags). Handle `BadParcelableException` on all `IntentCompat.getParcelableExtra` / extra reads so malformed external intents cannot crash `MainActivity` during launch.

- [ ] **Binder caller verification rules (same-app multi-process IPC):**
  - [ ] `:calls` and `:syncnet` Services are `android:exported="false"` **and** protected by custom `<permission android:name="com.<owned-domain>.permission.INTERNAL_IPC" android:protectionLevel="signature"/>` set on service `android:permission`.
  - [ ] Inside **every** AIDL `Stub` method body (on every call — including state-mutating methods), execute:
    - [ ] Verify `val uid = Binder.getCallingUid()` inside active IPC transaction; require `uid == Process.myUid()` (both `:calls` and main process belong to same package UID).
    - [ ] Verify `context.checkCallingPermission(INTERNAL_SIGNATURE_PERMISSION) == PackageManager.PERMISSION_GRANTED` — **never** call `checkCallingOrSelfPermission` or `enforceCallingOrSelfPermission` (Confused Deputy fallback outside active IPC).
    - [ ] Perform checks **before** any `Binder.clearCallingIdentity()` call (we never clear calling identity at all — callbacks into main process pass opaque callback Binder handles directly, no elevated system calls needed).
    - [ ] **Never** place `Binder.getCallingUid()` checks in `Service.onBind()` (runs on system/own thread outside remote caller context — returns own UID even for legitimate calls and returns cached binder for attacker if exported; with non-exported services `onBind` returns the AIDL Stub and each Stub method enforces UID on active transaction).

- [ ] **SavedState / Bundle leakage prevention (from `testing-state-restoration` scope review):**
  - [ ] Android `rememberSaveable` and ViewModel `SavedStateHandle` serialize values into **OS-managed `Bundle`s** crossing Binder into `system_server` and surviving process death — outside SQLCipher/Keystore encryption, with a hard **1 MB Bundle/Binder transaction cap** (`IllegalStateException: Bundle exceeds maximum size`).
  - [ ] Therefore **never** store passphrases, recovery codes, SAS words, private keys, DEKs, decrypted message bodies, decrypted filenames, search query text containing private content, or vault content in `rememberSaveable` or `SavedStateHandle`. Composer drafts and search fields use plain ViewModel `StateFlow` / `remember` **in RAM only** — on process death they are dropped and user re-authenticates (fail-closed privacy).
  - [ ] Only non-sensitive navigation identifiers (e.g., current bottom-tab enum name, scroll position index via `LazyListState` if desired, non-secret screen route name — no conversation title text) may use `rememberSaveable`; still ensure post-restore app state always starts at Lock screen until biometric authentication completes.
  - [ ] Test `rememberSaveable` behavior using `StateRestorationTester(composeTestRule)` **correctly**: construct tester once, call `restorationTester.setContent {}` (never `rule.setContent`), hoist `var state: T? = null` above `setContent`, drive to non-default state, capture in `rule.runOnIdle { }`, set `state = null` before `emulateSavedInstanceStateRestore()`, assert in `runOnIdle`. Remember: `StateRestorationTester` tests **only `rememberSaveable` registry round-trips** — pair with `ActivityScenario.recreate()` for Activity recreation and real `kill -9` instrumentation for true process death.

### 8.12 CameraX QR pipeline and bitmap memory hygiene (`camerax` + `bitmap-memory-analyzer` rules)

- [ ] **QR camera analysis pipeline (`ImageAnalysis` with ZXing — intentional exception to `MlKitAnalyzer`):**
  - [ ] CameraX generic guidance recommends `MlKitAnalyzer`, which depends on proprietary Google ML Kit modules — SVAKA **intentionally** uses standard `ImageAnalysis.Analyzer` with open-source ZXing (`PlanarYUVLuminanceSource` + `MultiFormatReader` configured with `BarcodeFormat.QR_CODE` and `TRY_HARDER` hint) to remain GMS-free, open-source, and offline-capable.
  - [ ] Configure `ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)` (queues at most 1–2 frames max — stale frames never accumulate) and set a dedicated single-thread `ExecutorService` for the analyzer, shut down (`executor.shutdown()`) in composable `DisposableEffect.onDispose` / unbind lifecycle cleanup.
  - [ ] Analyzer `analyze(imageProxy: ImageProxy)` **must** wrap entire body in `try { ... } finally { imageProxy.close() }` — every frame closed on every code path including exceptions and non-QR frames (leaked `ImageProxy` halts camera stream with frame queue exhaustion).
  - [ ] Extract Y luminance plane correctly accounting for `imageProxy.planes[0].rowStride` and `pixelStride` (do not assume tight packed width bytes — copy row-by-row with `rowStride` stride into packed width×height byte array when strides differ; pass `rowStride` properly to `PlanarYUVLuminanceSource` with stride-aware offsets or pack tightly), rotate by `imageProxy.imageInfo.rotationDegrees` (or pass rotation-aware crop/rotation matrix — tested at 0°, 90°, 180°, 270° device rotations and front/back camera orientations) so QR scanning works regardless of portrait/landscape orientation.
  - [ ] Run ZXing decode on the analyzer background thread (never `Dispatchers.Main`), stop analysis after first verified QR decode and unbind camera on navigation away from `invite_scan`, debounce repeated identical frames by cooldown while screen open, and close camera immediately on app lock/Panic Lock (`DisposableEffect` tied to lifecycle state `ON_STOP` unbinds camera — camera must never stay open behind lock screen!).
- [ ] Unit tests for QR analyzer use **fakes over mocks** for `ImageProxy` (custom fake exposing synthetic Y `ByteBuffer` planes with varied `rowStride`/`pixelStride` and counting `close()` calls) and assert `closeCalls == 10,000` across 10,000 generated frames including thrown decode exceptions and rotation angles (`TC-CAM-01`). Use Google Truth `assertThat` for readable assertions.
- [ ] **Bitmap decode and memory eviction rules (aligning with `bitmap-memory-analyzer`):**
  - [ ] Decode large images with `BitmapFactory.Options.inJustDecodeBounds = true` first to read dimensions, compute `inSampleSize` (power of two) targeting ≤2× view pixel dimensions, then decode with `inSampleSize` (ARGB_8888 default — **never** blanket `RGB_565` which causes photo/HDR color banding and breaks accurate rendering) and downscale to exact view bounds if needed. Cap decoded bitmap pixel count (`width * height` ≤ 50 megapixels hard guard after bounds read, before full allocation — protects against malicious decompression-bomb dimensions declared in crafted images).
  - [ ] Clear decrypted bitmap memory caches on **both** `ProcessLifecycleOwner.get().lifecycle` `ON_STOP` observer **and** vault/app lock — do not rely solely on `ComponentCallbacks2.onTrimMemory(TRIM_MEMORY_UI_HIDDEN)` because Android withholds `UI_HIDDEN` while an app Foreground Service (e.g., active offline hotspot session or call grace window) pins foreground process state!
  - [ ] In `ON_STOP` / `onTrimMemory` callbacks: clear bitmap references from in-memory cache **synchronously and non-blockingly** (references become unreachable), and post any encrypted-thumbnail disk-index cleanup to IO executor — **never perform synchronous disk I/O or cache deletion I/O inside `onTrimMemory` or `ON_STOP`** (causes main-thread ANRs).
  - [ ] Measure bitmap memory with **binary MiB** (`KiB / 1024` or bytes / `1,048,576`) and report `Native Heap` + bitmap allocations (`Bitmap (malloced)` + `Bitmap (nonmalloced)` on API 36+ — **never add `Shared Bitmaps → Mapped` which double-counts shared bitmaps**); exclude emulator GPU memory figures from physical footprint claims (`Graphics` often reported 0 on emulators due to host GPU offload).
  - [ ] **Privacy rule for `.hprof` / pixel dumps:** heap dumps containing bitmaps (`am dumpheap -g -b png` on API 35+) **contain decrypted on-screen vault image pixels** and `cache_key` strings. Run pixel-dump tests **only with synthetic QA images**, explicitly consent before running mutative `adb` benchmark steps, delete `/data/local/tmp/heap.hprof` and dumpbitmaps proto files from the device immediately after `adb pull`, and securely delete local `.hprof`/PNG artifacts after inspection. Never upload dumps to public issue trackers. Restore temporary benchmark settings (`wm size reset`, animation scales, `setprop` flags) in `finally`/`trap` cleanup.

### 8.13 Rust crate split, host fuzzing & security analyzer toolchain (`cargo-fuzz` + audit skills)

- [ ] **Two-crate Rust workspace structure** (`rust/` workspace root, version-controlled):
  - [ ] `svaka-core` (`crate-type = ["rlib"]`): pure Rust library containing OpenMLS engine wrapper, `OverlayStorageProvider` and committed KV map logic, canonical CBOR/Protobuf wire codecs, `SignedKeyPackage` verification, SAS derivation, HKDF/HMAC helpers, buffer limits, `zeroize` wrappers, and Argon2id KDF. **Zero dependency on `jni` crate or Android `Context`** — compiles and passes `cargo test` natively on macOS host (`aarch64-apple-darwin` / `x86_64-apple-darwin`) without an Android device or emulator.
  - [ ] `svaka-jni` (`crate-type = ["cdylib"]`): thin JNI adapter depending on `svaka-core` + `jni` crate + `zeroize`. Only performs JNI type conversion (`jbyteArray` ↔ bounded `Vec<u8>`), handle registry lookup, `catch_unwind` guard, and delegates immediately to `svaka-core`. Cross-compiled with pinned **stable** Rust toolchain for `aarch64-linux-android` and `x86_64-linux-android` (NDK clang linker configured via `.cargo/config.toml` `[target.aarch64-linux-android] linker = ".../aarch64-linux-android<API>-clang"` from NDK toolchain).
  - [ ] Root `Cargo.toml` `[workspace]` declares `members = ["svaka-core", "svaka-jni"]` and **`exclude = ["svaka-core/fuzz", "fuzz"]`** so the `cargo-fuzz` generated `fuzz/` sub-crate (with `libfuzzer-sys` and sanitizer runtime dependencies) is **never** part of production workspace `Cargo.lock` resolution or linked into Android release `.so`. Production `cargo-deny` runs on root `Cargo.lock` while fuzz dependencies in `fuzz/` are audited separately (both `libfuzzer-sys` and `arbitrary` verified permissive).
- [ ] **Toolchain separation (stable for Android release, pinned nightly for host fuzz/IR tools):**
  - [ ] Release Android `.so` builds use pinned **stable** toolchain from `rust-toolchain.toml` (`channel = "1.xx.x"` exact patch version — lock in W0). Add Android targets once per environment: `rustup target add aarch64-linux-android x86_64-linux-android --toolchain <stable>`.
  - [ ] Host fuzzing and MIR/LLVM-IR security analysis run on a **separately pinned nightly toolchain** (`rustup toolchain install nightly-<YYYY-MM-DD> --profile minimal --component llvm-tools-preview,rust-src` — pin exact date nightly in CI script so nightly compiler changes do not cause non-reproducible audit drift) and install pinned `cargo-fuzz` (`cargo +nightly-<date> install cargo-fuzz --version <pinned> --locked`). This machine already has `rustup` and `cargo` stable installed — nightly installation is a W0 setup step, never assumed pre-installed.
- [ ] **`cargo-fuzz` harness engineering rules (from `cargo-fuzz` skill):**
  - [ ] Organize fuzz targets as a library crate (natural with `svaka-core` rlib) — never fuzz through `main()`. Each target starts with `#![no_main]`, uses `libfuzzer_sys::fuzz_target!`, and delegates to deterministic functions on `svaka-core`.
  - [ ] **Deterministic harness rule:** never call `rand()` / `SecureRandom` inside harness logic for generating expected values — seed deterministic test RNG from fuzz bytes (`rand_chacha` seeded from SHA-256 of fuzz input slice if randomized algorithmic branches needed — `rand_chacha` in fuzz-only `Cargo.toml`, deterministic given input) so a crash artifact reproduces identically on replay.
  - [ ] **Expected parser failure ≠ fuzz failure:** when fuzzing parsers (`QrInvite`, `SignedKeyPackage`, outer envelopes, `.svsync` headers, backup headers), wrap calls and on `Ok(value)` assert **invariants** (`value.encodeCanonical()` re-decodes to equivalent value; byte length ≤ cap; bounded allocations), and on `Err(_)` simply return from harness (`return;` — never `unwrap()`/`expect()` on untrusted input inside fuzz harness or the fuzzer stops instantly on trivial invalid inputs!). For buffer-safety fuzzing through OpenMLS/OpenMLS parse boundaries ensure untrusted error returns are not converted to panics inside production code (`E-1001` result errors returned cleanly).
  - [ ] Use structure-aware fuzzing with `arbitrary` (`#[derive(Arbitrary)]` on test input struct) for state-machine sequences (sequence of `{AddDevice, RemoveDevice, DeliverCommit, DeliverAppMessage, CrashBetweenStageAndSql}` actions) driving a model-based oracle (naive HashSet of authorized deviceIds + expected commit sequence model — powerful **model-based state machine fuzzing** that finds complex sequencing/dedup bugs example tests miss).
  - [ ] Run commands on host with `-max_len` and `-timeout` libFuzzer flags: `cargo +nightly-<date> fuzz run <target> -- -max_len=1048576 -timeout=10 -rss_limit_mb=2048 -dict=fuzz/dictionaries/svaka.dict` with format dictionary containing magic prefixes (`SVABKP10`, `SVSYN1`, domain tags, CBOR major-type markers) and seed corpus of valid encoded fixtures. Run default AddressSanitizer pass first (catches memory UB in dependencies/unsafe), then a faster `--sanitizer none` pass on pure safe-Rust targets for 2× throughput (verify `cargo-geiger` / code review that target has no `unsafe` before disabling sanitizers for performance). Never use experimental `-jobs` forking flag blindly — run parallel instances in separate artifact directories (`-artifact_prefix=...`) per CPU core with distinct output dirs to avoid file collisions. Coverage via `cargo +nightly-<date> fuzz coverage <target>` (`llvm-tools-preview` component) reported weekly.
- [ ] **Secret zeroization verification using local tools in installed skill folder (`zeroize-audit` alignment):**
  - [ ] Because `skills.sh` installs only the `zeroize-audit/skills/zeroize-audit/` folder (its plugin-level `../../agents/` role prompt Markdown files live outside that folder and are not copied), run the **local verified tools directly** inside `~/.agents/skills/zeroize-audit/tools/` rather than following its `../../agents/` orchestrator links:
    - [ ] Run source dangerous-API / missing-zeroize scans: `uv run --script ~/.agents/skills/zeroize-audit/tools/scripts/find_dangerous_apis.py ...` (check each tool script's `--help` header/PEP-723 metadata via `uv run` on `svaka-core` path — `uv` is installed at `/opt/homebrew/bin/uv` on this machine).
    - [ ] Run Rust MIR/LLVM IR wipe-elimination checks: `~/.agents/skills/zeroize-audit/tools/diff_rust_mir.sh` and `tools/emit_rust_ir.sh` against `svaka-core` `Cargo.toml` at `-O0`/`O1`/`O2`/`O3` — require `cargo check` passing on host crate and `uv` on PATH. Also verify `emit_rust_asm.sh` availability before requesting assembly findings (skill script auto-skips/warns if helper missing).
  - [ ] Hard evidence rule (non-negotiable from `zeroize-audit` skill): never claim `OPTIMIZED_AWAY_ZEROIZE` from source code inspection alone — require MIR/LLVM IR diff evidence showing wipe present at `O0` and absent at `O1`+ (use approved `zeroize::Zeroize` / `Zeroizing<T>` APIs which `zeroize-audit` lists as approved wipes). Treat AArch64 assembly stack/register findings as **experimental** (skill marks `check_rust_asm_aarch64.py` experimental): corroborate on x86_64 host assembly where possible and manually review IR data-flow.
  - [ ] Triage results with confidence labels (`confirmed` only with ≥2 independent signals / IR evidence; `needs_review` when manual review without Serena MCP — Serena MCP is not installed in our environment and is **not required** for direct local script runs, with affected semantic categories manually reviewed or marked `needs_review` rather than suppressed).

## 9. Testing & Quality Assurance Plan

### 9.1 Test levels, entry criteria, and exit criteria

All test execution for v1.0.0 must pass on **R8-minified release build variants** (`release` with test-only fault hooks injected via isolated `testFixtures`/custom test source set that are **verified absent** from the production APK — or an internal `qaRelease` build sharing release minification/R8 config while using `.dev` package ID, plus smoke tests run on the exact final signed `release` APK without hooks).

| Level | Scope | Entry criteria | Exit criteria |
|---|---|---|---|
| **Unit testing (JVM & Rust)** | Pure policy validators, quorum/delegation verifier, invite state machine, SAS derivation, canonical serialization, sequence reconciliation, quota math, vault version DAG/conflict/trash logic, KDF parameter bounds | LLD APIs and data schemas defined | 100% pass; ≥80% branch coverage on pure policy/state modules; zero ignored security tests |
| **Property-based testing** | Canonical encode/decode round-trips, signature domain separation (cross-protocol replay rejection), sequence reconciliation convergence, KeyPackage uniqueness, ref-count conservation, conflict DAG invariants | Property generators implemented (`proptest` in Rust, `jqwik` or Kotest property on JVM) | ≥10,000 generated cases per property; 0 unresolved shrunk counterexamples; every counterexample regression archived |
| **Integration testing** | JNI bridge ↔ OpenMLS ↔ Room/SQLCipher staged CAS; Keystore ↔ BiometricPrompt on physical hardware; Media3 custom DataSource ↔ `.svblob`; UnifiedPush connector ↔ local test ntfy and public ntfy; WebRTC `PeerConnection` in `:calls` | W1 proofs passed | All integration suites pass on minified builds across target OS matrix |
| **System / End-to-End testing** | Complete `UC-01`–`UC-16` and `FF-01`–`FF-20` flows across 3–10 physical devices over LAN, remote cellular NAT, family relays, offline hotspot, and USB files | Feature workstreams `W2`–`W8` integrated | 100% of UAT scripts pass with zero open S1/S2 defects |
| **Fault injection & chaos testing** | `kill -9`, simulated storage full, DB exception, network partition, packet duplication/reorder, clock jumps, process death of `:calls`/`:syncnet` | Fault hooks wired at all FI points | ≥10,000 crash-cycle runs with zero ratchet/DB divergence; NFR-DUR-01/03/04 satisfied |
| **Fuzzing & robustness** | Rust wire parsers, MLS framing wrappers, `SignedKeyPackage` decoder, X.509/ASN.1 attestation parser, CBOR/Protobuf decoders, `.svsync`/`.svbackup` parsers, JNI invalid handles | Fuzz harnesses written (`cargo-fuzz` on Rust host targets; Jazzer or JVM fuzzer optional on Java parsers) | ≥24-hour cumulative fuzz run on core parsers per release candidate; all crashes triaged/fixed; corpus committed |
| **Security & penetration testing** | OWASP MASVS checks, Frida hooking, MITM attempts, exported component fuzzing, Keystore extraction, lock-screen bypass, notification leaks, malicious restore KDF headers | Release candidate feature-complete | No exploitable S1/S2 finding; NFR-SEC and NFR-PRV hard checks 100% pass |
| **Performance, battery & memory** | Cold start, frame timing, crypto+persist latency, FTS query latency, idle PSS, WebRTC absence in main process, 8h Doze drain, push coalescing, media power profile | Release build with R8 + Baseline Profiles | NFR-PERF, NFR-MEM, NFR-BAT targets met and recorded |
| **Compatibility & OEM matrix** | Physical target phones across OS/API levels, GMS-free environment, 16 KB page environment | Release candidate frozen | NFR-REL-01/02 checklists 100% pass on every model |
| **Soak & reliability** | 14-day multi-device continuous operation | Feature freeze + fuzz/crash gates passed | NFR-REL-03 satisfied (0 desyncs, 0 crash loops, bounded storage/RSS) |
| **External security audit** | Independent code & protocol audit under NDA | Frozen candidate commit hash | Audit findings remediated & re-verified (NFR-REL-04) |
| **UAT (User Acceptance Testing)** | Guided non-technical family QA testers execute UAT scripts on **dedicated QA devices** with synthetic test families | Release candidate passes system & security tests | 100% UAT scripts signed off — **still on QA devices, not a staged family release**; deployment occurs only at single v1.0.0 cutover |

### 9.2 Test environments and test data policy

- [ ] Build a physical device test pool covering: at least 1 Google Pixel, 1 Samsung Galaxy, and 1 aggressive OEM device (Xiaomi/Redmi/OnePlus or other actual family model) across different Android versions (minimum supported API through latest target API, plus a 16 KB page size device/emulator target).
- [ ] Provide Android emulators for unit/UI matrix, explicitly verifying **API 30+ StrongBox behavior only on real hardware** (emulators typically lack hardware StrongBox and must be flagged as such in attestation test expectations).
- [ ] Run a **local ntfy server in Docker on the developer CI machine** for deterministic offline CI push tests (controlled `TTL`, cache behavior, custom ACLs, and message capture assertions); separately run integration tests against **public ntfy.sh** (and one alternate public ntfy instance) with the real ntfy Android distributor app installed. Local CI ntfy is test-only, never a production runtime server.
- [ ] Use **only synthetic test keys, test family IDs, synthetic contact names, and synthetic files** on developer `.dev` package builds (`applicationIdSuffix = ".dev"`). Never install dev builds on a phone holding real production family keys.
- [ ] Compile crash-injection hooks (`FI-01`–`FI-50`) only into `debug`/`qaRelease` source sets and add an automated CI test that inspects the **final production `release` APK DEX** to prove fault-hook classes/methods are absent and `BuildConfig.DEBUG == false`.
- [ ] Configure Gradle Test Orchestrator and hermetic per-test reset (`pm clear` — never relying on `am force-stop` alone) for instrumentation tests that require clean Keystore/DB state; use `pm clear` understanding it does not delete hardware-bound Keystore keys on some Android versions — explicitly delete SVAKA Keystore aliases in test teardown via Android Keystore API.

### 9.3 Functional & protocol test case catalog (`TC-*`)

All items below are actionable test checks — mark `[X]` when implemented **and** passing in CI/release suite.

#### Enrollment, Attestation & Roster (`TC-ENR-*`, `TC-GOV-*`)
- [ ] `TC-ENR-01` — Generate QR for `NEW_MEMBER`; verify payload fields, fixed 64-byte signature, `expiry - issuedAt ≤ 300s`, and QR scan round-trip via CameraX/ZXing.
- [ ] `TC-ENR-02` — Generate QR for `ADD_DEVICE_FOR_MEMBER`; verify target `memberId` matches existing member and UI shows target display name and current device count.
- [ ] `TC-ENR-03` — Attempt `ADD_DEVICE_FOR_MEMBER` QR with `targetMemberId` modified after signing → signature verification fails (`E-2001`), nonce rejected.
- [ ] `TC-ENR-04` — Attempt QR with `expiry - issuedAt > 300s` even if attacker re-signs using non-admin key → rejected by signature/policy.
- [ ] `TC-ENR-05` — Expire invite (`issuedAt + 300 + 61s` beyond skew tolerance) → bootstrap HMAC never accepted, nonce transitions to `EXPIRED`.
- [ ] `TC-ENR-06` — Reuse consumed `inviteId` from a second phone after successful enrollment → rejected as `E-2003`, no duplicate device row.
- [ ] `TC-ENR-07` — Cancel or tap `Codes do not match` on SAS screen → nonce transitions to `BURNED`, subsequent HMAC attempts return `E-2004`, BackHandler cannot resurrect screen without new invite.
- [ ] `TC-ENR-08` — Bootstrap wrong `inviteSecret` HMAC proof → constant-time compare fails (`E-2005`), nonce burned immediately (online brute-force protection).
- [ ] `TC-ENR-09` — LAN attacker proxy presents different TLS certificate than `bootstrapTlsPubKeySec1` in QR → TLS pin fails before `inviteSecret` proof transmitted.
- [ ] `TC-ENR-10` — Attestation negative vectors: wrong Google root, broken chain signature, CRL-revoked cert serial, `SecurityLevel.Software`, wrong `challenge`, mismatched leaf public key → all rejected with `E-2006`.
- [ ] `TC-ENR-11` — Offline LAN enrollment with cached CRL older than policy threshold → displays `E-2007` CRL age warning accurately and obeys policy allow-confirm/block setting.
- [ ] `TC-ENR-12` — `verifiedBootState` `Unverified`/`Failed` attestation fixture → warning banner policy surfaced honestly on admin review screen (never displayed as `Verified`).
- [ ] `TC-ENR-13` — SAS derivation determinism: fixed transcript/pubkeys produce identical 6 words from `SasWordListV1` on both devices; changing 1 byte of any pubkey changes words with high probability; wordlist count verified exactly 256 distinct non-ambiguous words.
- [ ] `TC-ENR-14` — Verify enrollment persists Member, Device, RoleDelegation, PushTarget, and `invite_nonces.state=CONSUMED` in one SQL transaction — kill process during `TX_CommitEnrollment` and verify either all or none persisted.
- [ ] `TC-GOV-01` — Promote member to co-admin and demote co-admin to member: delegation chain verifies; demoted device loses invite-issuing authority on peer policy verification while retaining chat membership.
- [ ] `TC-GOV-02` — M-of-N quorum critical action: submit `N-1` valid admin signatures → rejected with `E-2010`; submit threshold distinct `memberId` admin signatures → accepted; duplicate signatures from two devices of same admin member do not inflate `memberId` quorum count.
- [ ] `TC-GOV-03` — Family Recovery Kit wrong passphrase fails Argon2id tag verification; kit file edited 1 byte fails integrity check.
- [ ] `TC-GOV-04` — Admin succession drill on isolated test family: all admin test devices offline/lost → import kit on new device → all active member test devices verify Recovery Authority chain against genesis and surface unacknowledged `ADMIN_RECOVERY_SUCCESSION` alert.
- [ ] `TC-GOV-05` — Safety numbers: adding or revoking any device for a member changes Member Safety Number and invalidates prior `safety_verifications` row (`pubkeys_set_hash` mismatch) and raises key-change banner.

#### MLS State, Sequencing & KeyPackages (`TC-MLS-*`)
- [ ] `TC-MLS-01` — Create Family MLS group with 10, 20, and 40 device leaves across ≥4 physical phones and emulators; verify every active leaf decrypts group application messages and non-members cannot.
- [ ] `TC-MLS-02` — 1:1 multi-device group: 2 devices for member A and 2 for member B; message from A1 received once on A2, B1, B2 and **zero** times on member C’s devices.
- [ ] `TC-MLS-03` — Self-Sync group policy: reject staged commit whose `afterDeviceIds` contains a device of any `memberId` other than owner or an inactive/revoked device (`E-3003`).
- [ ] `TC-MLS-04` — Unauthorized member commit attempting to Add its own new unapproved device leaf → staged policy check returns `E-3003`, `group_states.storage_version` unchanged, Rust cache unchanged.
- [ ] `TC-MLS-05` — Incomplete person removal (commit removes 2 of 3 leaves belonging to a removed `memberId` with `REMOVE_PERSON` authorization) → rejected by policy diff check.
- [ ] `TC-MLS-06` — Commit chain mismatch (`previousCommitHash` or `commitSeq` gap) → `E-3004` returned and client fetches missing `commit_log` entries from two independent peers before applying.
- [ ] `TC-MLS-07` — Stale sequencer term commit after a higher-term `SequencerGrant` accepted → rejected with `E-3005`; unilateral higher-term self-signed grant lacking quorum signatures also rejected.
- [ ] `TC-MLS-08` — During sequencer partition where no new quorum grant exists: normal MLS application chat messages in current epoch continue flowing between connected peers, while Add/Remove membership changes queue pending valid grant (no split-brain epochs created).
- [ ] `TC-MLS-09` — Single-use KeyPackage pool concurrency: 20 parallel Add requests consume 20 distinct `keyPackageHash` rows; pool table row count decreases by exactly 20; kill sequencer mid-batch → restart issues none of the already-committed hashes again.
- [ ] `TC-MLS-10` — KeyPackage SQL rollback: force exception after `popOneAvailableKeyPackage` and before outer transaction commit → row restored to `available_key_packages` and outer MLS state unchanged (`issued_key_package_log` rolled back consistently).
- [ ] `TC-MLS-11` — KeyPackage expiry: packages past local 7–14 day policy expiry skipped and purged from pool; last-resort package used only after pool+online fetch fallback policy and rotated after use.
- [ ] `TC-MLS-12` — Exact `AppEnvelope` ratchet rule: receive a cryptographically valid MLS message whose inner `msgId` is already in DB → skip duplicate UI insert but **commit advanced MLS state** and `processed_mls_ciphertext_hashes` row.
- [ ] `TC-MLS-13` — Receive valid MLS message with `expiresAt` already in the past → commit advanced MLS ratchet + ciphertext hash ledger and insert **zero** visible rows/notifications.
- [ ] `TC-MLS-14` — Feed identical outer ciphertext bytes twice from two different relay peers concurrently → `processed_mls_ciphertext_hashes` check under mutex prevents calling OpenMLS decrypt twice.
- [ ] `TC-MLS-15` — Out-of-order application messages from 3 senders across epoch N and N+1 within `maximum_past_epochs` → all decrypt once and order deterministically by causal/Lamport keys; message beyond past-epoch window handled with non-crashing honest UI status.
- [ ] `TC-MLS-16` — Welcome vs Commit routing and new-group join: Add commit routes `COMMIT` artifacts only to existing pre-commit members and `WELCOME` only to added target device IDs; joiner without `group_states` row joins via `stageJoinFromWelcome` + atomic `TX_JoinFromWelcome` inserting `storage_version=1`; duplicate Welcome after join is idempotent no-op; unsolicited Welcome for `groupId` with no pre-verified `ConversationDescriptor` is rejected with zero DB rows; Welcome whose `GroupInfo` committer/leaf scope violates `ConversationDescriptor` rejected at staged policy gate.
- [ ] `TC-MLS-17` — Local committer self-echo dedup: after local committer Add/Remove commits and `commitStaged` merges its `PendingCommit` once, delivering the exact same commit envelope back to committer through 3 family relays causes **zero** additional OpenMLS commit processing (hit `processed_mls_ciphertext_hashes` / `commit_log.commit_hash` check), epoch advances by exactly 1, and other members advance once.
- [ ] `TC-MLS-18` — Post-enrollment ordering & `DIRECT` sequencer rules: new device receives roster + `ConversationDescriptor` before pushing KeyPackage pools to group sequencers; if all admins offline, a `DIRECT(A,B)` group new device of A can be added via `ConversationDescriptor` `sequencerPriorityDeviceIds` device belonging to A (only A’s leaves added; attempt to add an uninvolved member C’s device rejected; attempt by B’s device to add a device belonging to C rejected).
- [ ] `TC-MLS-19` — Receipt confidentiality: in a Family group with sender S (member 1) and recipient M (member 2), delivery/read `RECEIPT` messages are encrypted inside `DIRECT(S, M)` group — decrypting all Family group MLS traffic with member 3 (unrelated family member T) yields **zero** `kind=5 RECEIPT` payloads or timing data about M reading S’s message; receipts only update sender S’s outgoing message rows.

#### Sync, Relays, Delivery & Offline (`TC-SYN-*`, `TC-OFF-*`)
- [ ] `TC-SYN-01` — Chaos network simulator: 10,000 envelopes with 30% duplicates, 20% reordering, randomized delays → zero duplicate `messages.msg_id` rows, zero ratchet desync (`NFR-DUR-03`).
- [ ] `TC-SYN-02` — Delivery state truth test: after relay peer confirms storage, message displays `Waiting via family peer` (never `Delivered`) until signed/encrypted target device delivery ack arrives.
- [ ] `TC-SYN-03` — Multi-device ack aggregation: 2 of 3 recipient devices ack → summary shows `Delivered` per chosen policy (at-least-one active device acked) with detail `2 of 3 devices` when detail enabled; late relay acks never regress state.
- [ ] `TC-SYN-04` — Sequence reconciliation convergence: two peers with randomized missing contiguous ranges and bitmap holes exchange `SyncHello`/`GetEnvelopes` → converge to identical envelope set (verified by set equality) without re-fetching all data every session.
- [ ] `TC-SYN-05` — Relay quota protection: attempt to push >100 MB from one peer or 10,000 tiny envelopes above rate cap → quota enforced, local unprocessed inbox protected, no OOM/disk-full crash.
- [ ] `TC-OFF-01` — Disable router WAN (no internet) and disable mobile data on 3 enrolled phones → run LocalOnlyHotspot, scan Wi-Fi QR, sync text/control envelopes and selected vault file → all succeed with zero STUN/ntfy requests in packet capture.
- [ ] `TC-OFF-02` — Simulate OEM hotspot blocking mDNS multicast → manual host IP fallback connects and completes pinned TLS + sequence sync.
- [ ] `TC-OFF-03` — `.svsync` export/import via SAF (both raw outer-signature mode and passphrase-encrypted mode) → wrong passphrase fails cleanly, repeated import of same bundle produces zero duplicate messages.

#### Lock Modes, Disappearing, Search & Backfill (`TC-LOCK-*`, `TC-MSG-*`)
- [ ] `TC-LOCK-01` — Standard Mode vault lock: background push delivers `VaultFileKey` → raw DEK bytes absent from SQLCipher file dump and shared prefs (`NFR-SEC-09` verified by binary byte-pattern search).
- [ ] `TC-LOCK-02` — Strict Mode lock: SQLCipher handle verified closed (`inTransaction`/query throws closed or DB file not open); incoming outer ciphertext staged; kill process mid-import → restart unlock deduplicates cleanly without loss.
- [ ] `TC-LOCK-03` — Strict staging overflow at 50 MB cap: sender/target transport closes without ack; sender outbox retains items; free space → sync delivers 100% of staged/blocked messages.
- [ ] `TC-LOCK-04` — Move system clock backward 1 hour → monotonic in-process auto-lock timers still fire on original schedule.
- [ ] `TC-LOCK-06` — SavedState Bundle leakage and restoration lock: put unique marker passphrase `TOP_SECRET_MARKER_9F3A` and marker message body into composer and vault screens → trigger `ActivityScenario.recreate()` and `StateRestorationTester` round-trip (using proper `tester.setContent`, `var state = null` between phases) and capture `onSaveInstanceState` Bundle serialized bytes in test → assert Bundle contains neither marker string nor DEK/private-key bytes and restored composition renders **locked vault / Lock screen** (not unlocked state via `rememberSaveable`); verify test harness distinguishes `StateRestorationTester` (tests `rememberSaveable` only) from `ActivityScenario.recreate()` (Activity recreation) and real `kill -9` process death. Also test fake oversized non-sensitive saved state <1 MB vs reject any attempt to persist >1 MB byte arrays in saved state.
- [ ] `TC-LOCK-05` — Enroll a new fingerprint in Android Settings on physical phone with `setInvalidatedByBiometricEnrollment(true)` key → vault key invalidation handled, passphrase recovery unwraps Vault Envelope Private Key and re-wraps to fresh biometric key.
- [ ] `TC-MSG-01` — Delete-for-me atomically removes message row, `message_fts` row, and owning `blob_references` rows (GC uses live COUNT); search for exact unique phrase returns zero hits immediately.
- [ ] `TC-MSG-02` — Delete-for-everyone from 2 peers offline → devices delete on next sync and show `Message deleted by` placeholder.
- [ ] `TC-MSG-03` — Disappearing message timers across all options (use debug-shortened equivalent + real `5 min` minimum test) purge DB body, FTS, and notification, while `Save to Vault` copy remains intact.
- [ ] `TC-MSG-04` — Local FTS search over 50,000 messages meets NFR-PERF-08 latency and cannot be queried while app is locked.
- [ ] `TC-MSG-05` — History backfill requires source-device biometric approval, respects chosen range (7/30/all days), deduplicates by original `msgId`, and never backfills conversations where backfilling device was not an authorized participant at message time.

#### Vault, Media, Backup & Storage (`TC-VLT-*`)
- [ ] `TC-VLT-01` — Import 4 GB random-entropy test file → peak JVM/Rust heap delta stays below budget (constant-size streaming); export produces byte-identical SHA-256 plaintext after decryption.
- [ ] `TC-VLT-02` — Interrupt byte-range download at 13%, 57%, and 99%, kill process at each interruption → resume merges intervals without duplicates and passes ciphertext SHA-256 before rename.
- [ ] `TC-VLT-03` — Tamper 1 byte in downloaded ciphertext → SHA-256 check fails (`E-5004`), partial file never renamed to committed, alternative seed/uploader selected on retry.
- [ ] `TC-VLT-04` — AAD swap test: move `.svblob` of file version A over path of version B → Tink StreamingAead `associatedData` mismatch rejects decryption.
- [ ] `TC-VLT-05` — Personal Vault confidentiality: capture raw Personal Vault MLS ciphertext and attempt decrypt using another family member’s MLS group session and admin device session → decryption fails; Personal Vault never appears in Family Vault queries.
- [ ] `TC-VLT-06` — Concurrent offline edits to same `fileId` create two head branches → both remain readable in conflict UI; resolving creates new child version preserving both histories.
- [ ] `TC-VLT-07` — Trash restore before retention works; purge tombstone applies on later-syncing offline device within retention rules and GC only removes zero-ref blobs.
- [ ] `TC-VLT-08` — Media3 video seek to 10 random timestamps on 2 GB encrypted `.svblob` produces correct playback without creating `.part` plaintext temp files (`NFR-SEC-10` filesystem diff).
- [ ] `TC-VLT-09` — PDF open/render/close + vault lock leaves zero seekable plaintext PDF FDs or files on filesystem snapshot diff; open `PdfRenderer` FD closed on lock.
- [ ] `TC-VLT-11` — Shared blob DEK identity, ciphertext size & audience-expansion consent: link one `blob_id` to 2 chat messages and a Vault manifest with different `file_version_id`s and folder metadata → all three open via `sealed_dek_envelopes[blob_id]` lookup with identical stored `aad_bytes` and ciphertext `size_bytes` bounds `[0, cipherSizeBytes)` (assert `cipher_size_bytes > plain_size_bytes`); delete 2 of 3 references → DEK envelope still present; unlink final reference past grace → both `blobs` row and `sealed_dek_envelopes` deleted in one GC transaction. Attempt `Save to Family Vault` on a private 1:1 file without dismissing consent dialog → no DEK sent to Family MLS group; with explicit audience-expansion confirmation + biometric → succeeds with exact audience count shown.
- [ ] `TC-VLT-10` — Reference-count GC test: share same file in 2 chats and Personal Vault (`refCount` accurate in SQL); delete 2 refs → blob stays; delete final ref → blob purged after grace; run orphan reconciliation → counts consistent.

#### Backup, Restore & Destructive Recovery (`TC-BKP-*`)
- [ ] `TC-BKP-01` — Full encrypted backup export → post-write verify passes; flip 1 byte near start, middle, and trailer of backup file → restore rejected with `E-5005` before any live table modified.
- [ ] `TC-BKP-02` — Malicious backup header with `argon2MemoryKiB = 4,000,000` or `argon2Iterations = 1,000,000` → rejected immediately with `E-5006` before running Argon2id (no OOM/freeze).
- [ ] `TC-BKP-03` — Fresh phone restore: all selected messages/files readable locally; restored `VaultEnvelopePrivateKey` re-sealed to new device biometric key (old device biometric key not needed); restored stale roster cannot resurrect a previously revoked device.
- [ ] `TC-BKP-04` — Emergency Local Key Wipe on physical device: Keystore aliases deleted (subsequent key lookup returns null), app-private DB/blobs/staging removed, app restarts to fresh setup screen.
- [ ] `TC-BKP-05` — One-tap Panic Lock while playing encrypted video/PDF: player released within <500 ms, open FDs closed, vault locked, notification content replaced per Strict/privacy setting.

#### Push, IPC & Calls (`TC-PUSH-*`, `TC-CALL-*`, `TC-IPC-*`)
- [ ] `TC-PUSH-01` — RFC 8291 encoder matches official **RFC 8291 Appendix A** expected `IKM`, `CEK`, `NONCE`, and ciphertext byte-for-byte when injecting test-only fixed ephemeral key and salt.
- [ ] `TC-PUSH-02` — Sender output HTTP body size is **always exactly 3,158 bytes** for tickets from 50 bytes to 3,055 bytes (`rs=3072` fixed header/record), all <4096 bytes.
- [ ] `TC-PUSH-03` — Real ntfy distributor round-trip: peer APK A POSTs to peer APK B’s public ntfy endpoint → connector decrypts → app verifies inner Ed25519 ticket signature → runs sync within bounded window; local CI ntfy HTTP capture confirms only opaque body visible.
- [ ] `TC-PUSH-04` — Replay captured valid `PushTicket` within TTL → `seen_push_tickets` primary key blocks second execution and **zero** outbound P2P connections initiated by second delivery.
- [ ] `TC-PUSH-05` — Burst 100 messages in 1 second → push POST count to single recipient ≤5 over burst window (immediate first + ≤1 per 2s coalescing), all 100 messages delivered on pull.
- [ ] `TC-IPC-01` — External test APK (different package/UID) attempts `bindService` to `:calls` and `:syncnet` services → denied/not exported (`SecurityException` or resolution failure).
- [ ] `TC-IPC-02` — Kill `:calls` process (`kill -9` via shell on test build) mid-active call → main process `linkToDeath` fires, UI ends call cleanly within 2s, audio focus released, MLS hangup notified to remote peer.
- [ ] `TC-CALL-01` — Locked screen incoming 1:1 audio call via UnifiedPush wake on Pixel/Samsung/Xiaomi → Telecom incoming UI presented, answer establishes DTLS-SRTP audio, `Via relay` vs `Direct P2P` label matches selected ICE candidate pair type.
- [ ] `TC-CALL-02` — MITM attempts SDP fingerprint substitution outside MLS (intercept test signaling proxy and replace `a=fingerprint` while inner MLS tag mismatches) → inner MLS auth rejects; peer WebRTC never negotiates substituted fingerprint.
- [ ] `TC-CALL-03` — Turn camera off during call → OS camera privacy indicator turns off (real `stopCapture` and capturer release verified via `dumpsys media.camera` or privacy dashboard) and re-enable reacquires cleanly.
- [ ] `TC-CALL-04` — Wi-Fi → cellular → Wi-Fi handoff during 1:1 video call triggers ICE restart and recovers within ≤10s without recreating call or dropping E2EE.
- [ ] `TC-CALL-05` — Incoming GSM cellular call during active SVAKA call → Telecom hold/pause semantics respected; return resumes audio without crash.
- [ ] `TC-CALL-06` — Mesh caps and isolation: 5th total video participant admission rejected (`E-6002`); non-listed family member sending `CallSignal` for active `callSessionId` ignored (`E-6001`); 4-person video mesh and 6-person audio mesh connect cleanly; two simultaneous small calls in a 10-device test family never cross-connect media or mute states.
- [ ] `TC-CALL-07` — Query Android system `CallLog.Calls` after 20 mixed 1:1/mesh calls → 0 SVAKA rows present; local SQLCipher `call_history` has accurate direction/duration and is wiped on local data wipe.

#### Sequence retention, encoding & CameraX/bitmap security tests (`TC-SEQ-*`, `TC-ENC-*`, `TC-CAM-*`, `TC-MEM-*`)
- [ ] `TC-SEQ-01` — TTL floor sequence reconciliation: device A comes online after 10 days offline while family relay cache evicted envelopes past 72h TTL → A’s sequence vector never requests `originSeq` values below its own floor or peer’s advertised `first_available_seq` (`origin_seq_floors`) repeatedly; simulation shows bounded request rounds (≤5 pages per origin) reaching convergence without infinite retry loop and UI displays honest `Older messages expired before delivery` notice once.
- [ ] `TC-SEQ-02` — Outbox hard lifetime expiry: set outbox max age to test short duration (debug override) and let recipient remain unreachable → sender outbox transitions from retrying to `EXPIRED_UNDELIVERED` with user-visible `Delivery expired` action (`Retry` vs `Discard`) rather than silently retrying forever, while accepted relay copies expire at ≤72h TTL.
- [ ] `TC-ENC-01` — ECDSA P1363/DER and low-S test vectors: cross-test Kotlin `derToP1363Strict`/`p1363ToDer` with vectors where `r` or `s` is 31 bytes (left-pad zero), has high bit `0x80` (DER leading `0x00` byte), equals 32 bytes, and boundaries `1`, `n-1`, `halfN`, `halfN+1` → reject `r=0`, `s=0`, `r>=n`, `s>=n`, trailing bytes in DER, negative non-padded INTEGER, non-minimal length, and reject `s > halfN` high-S malleated signatures on verify; cross-verify against Rust `p256` signatures and real Android Keystore signatures.
- [ ] `TC-ENC-02` — MAC constant-time comparison lint check: CI Detekt/custom rule scan fails on test file introduced with `expectedMac == actualMac` or `.contentEquals(` on `ByteArray` in crypto/auth package; pass on `MessageDigest.isEqual` and Rust `.ct_eq(...)`.
- [ ] `TC-CAM-01` — CameraX QR fake `ImageProxy` tests (fakes, not mocks): run 10,000 synthetic Y-plane frames varying `rowStride` (padded rows e.g. width 720, stride 768), `pixelStride=1`, `rotationDegrees` in {0, 90, 180, 270}, non-QR noise, valid QR fixtures, and injected throwing analyzers → assert `closeCount == 10000` (zero leaked `ImageProxy`s), `STRATEGY_KEEP_ONLY_LATEST` queue never buffers >1 pending frame, background decode thread never main thread, camera unbound and torch off on lifecycle `ON_STOP`/leaving scanner, and Torch button visible only when flash unit present.
- [ ] `TC-MEM-BM` — Bitmap background cache eviction with FGS active: on physical API 36+ reference device load synthetic high-res vault photos into memory cache, start offline hotspot foreground service (so `oom_score_adj` stays foreground and OS withholds `TRIM_MEMORY_UI_HIDDEN`), press HOME → verify via `ProcessLifecycleOwner` `ON_STOP` that decrypted bitmap memory cache clears and bitmap memory drops (report binary MiB via `Native Heap` + `Bitmap (malloced)` + `Bitmap (nonmalloced)` on API 36+, never adding `Shared Bitmaps → Mapped`). Run any `.hprof`/pixel dump only on synthetic images, consent before mutative `adb` benchmark actions, delete `/data/local/tmp/heap.hprof` on device immediately after pull, and delete local dump files after verification.

#### Property-based test specification (formulas from `property-based-testing` skill)

Avoid **tautologies** and **vacuity** (`assume()` filtering out nearly all generated inputs passes having run zero useful cases — push constraints into generator strategies directly and fail CI if discarded-input ratio exceeds 10%). Each property asserts the strongest algebraic shape available:

| Property class | Formula / invariant for SVAKA | Framework & target |
|---|---|---|
| Round-trip | `decode(encode(msg)) == msg` for canonical `AppEnvelope`, `QrInvite`, `RelayEnvelope`, `SignedKeyPackage` structures (where fields in domain constraints) | Rust `proptest` on `svaka-core` + JVM `jqwik` on codecs |
| Determinism (true property for canonical serializers over unordered maps) | `encode(sameMapInInsertionOrder1) == encode(sameMapInInsertionOrder2)` for all permutations of map insertion order (guarantees canonical signatures never depend on HashMap iteration order) | Rust `proptest` (generate shuffled insertion orders) + JVM `jqwik` |
| Round-trip P1363 ↔ DER | `derToP1363Strict(p1363ToDer(raw64)) == raw64` for random valid curve scalars `1 ≤ r,s ≤ halfN` | Kotlin unit + property test (≥10,000 scalars generated directly via BigInteger `1..halfN` strategy — zero filtering `assume`) |
| Idempotence | `normalizeFolderPath(normalizeFolderPath(p)) == normalizeFolderPath(p)`; `importSyncBundle(importSyncBundle(B))` local message set equals single `importSyncBundle(B)` (dedup import idempotence) | Kotlin `jqwik` on normalizer; Rust `proptest` on bundle dedup state machine |
| Associativity & commutativity (set algebra of byte intervals) | `merge(merge(a,b),c) == merge(a,merge(b,c))` and `merge(a,b) == merge(b,a)` on random intervals; oracle property: interval union == naive boolean-array coverage oracle on small byte coordinates `0..1024` (strong oracle independent of merge algorithm) | Kotlin `jqwik` on `BlobIntervalSet` pure logic (`8x` runs per seed, 10,000+ cases) |
| Invariant (reference count & outbox conservation) | After random sequence of `{LinkBlob, UnlinkBlob, CommitBlob, RunGc, CrashRestart}` operations: `RunGc` never deletes a `blobs` row (or its `sealed_dek_envelopes`) while live `count(blob_references)` > 0 or an active `partial_blobs` row exists, and after grace unreferenced `blobs` rows (and matching DEK envelopes) are eventually removed without ever deleting a file whose `blobs` row still exists | Model-based state machine `proptest`/`jqwik` against reference in-memory `Map`/`Set` oracle |
| Invariant (group authorization safety — security property!) | For random sequences of valid/invalid admin delegations, revoked devices, and staged Commit proposals: if commit persists then every resulting leaf `deviceId` in group tree belongs to an `ACTIVE` roster device authorized for that conversation class (family/direct pair/self-sync owner invariant) — **negative/mutant proof:** intentionally inject unauthorized diff into test and verify property catches it (mutation sanity test proving test is not vacuously passing!) | Rust model-based `proptest` state machine (10,000+ traces) |
| Metamorphic / permission monotonicity | `revoke(D, state)` never increases set of devices able to decrypt new epoch keys (`authorizedAfter ⊆ authorizedBefore - {D}` for removals) | `proptest` on group membership model |

- [ ] Run CI property suites with fixed seed replay archive on failure (commit minimized shrunk counterexample as regression test so same bug cannot reappear even if generator distribution changes).
- [ ] Require **mutation / negative sanity check** on critical security properties at least once before release: deliberately break policy predicate in a test-only build and confirm property suite fails (proves test oracle is real and not vacuous/tautological).

### 9.4 Fault-injection hook matrix (compiled only into non-production QA variants)

| Hook ID | Injection point | Injected fault | Expected invariant after restart |
|---|---|---|---|
| `FI-01` | Before Rust `stageProcessIncoming` | Process `kill -9` | DB and Rust canonical state unchanged |
| `FI-02` | After Rust stage returns, before `database.withTransaction` | Process `kill -9` | Old `storage_version` loaded on restart; message still in relay/outbox so retry succeeds |
| `FI-03` | Inside SQL TX after `group_states` CAS update, before message insert | Throw `RuntimeException` / kill | Entire SQL TX rolls back (CAS version unchanged, `processed_mls_ciphertext_hashes` absent) |
| `FI-04` | Immediately after SQL TX commit, before `mlsEngine.commitStaged` | Process `kill -9` | Restart hydrates Rust from committed DB state; next envelope advances from committed state |
| `FI-05` | `TX_CommitStagedMls` under forced `SQLiteFullException` | Disk full simulation | `abortStaged` called; raw DEK buffers zeroized; sender/target never acks uncommitted state |
| `FI-06` | `TX_CommitEnrollment` mid-insert | Kill process | Either invite ACTIVE with no member rows, or invite CONSUMED with full member/device rows — never partial |
| `FI-07` | During `.part` byte-range download write before `channel.force` | Kill process / reboot device | Recorded intervals match `fsync`-confirmed bytes only; corrupted tail re-downloaded |
| `FI-08` | After `.svblob` rename, before `TX_BlobCommitted` SQL commit | Kill process | Startup orphan scan finds unreferenced committed file with no DB link → moves back to resumable cache or cleans safely without losing verified data |
| `FI-09` | During backup `StreamingAead` write before trailer | Kill process | Incomplete backup file flagged unusable on restore attempt; previous backups untouched |
| `FI-10` | During backup restore staging write | Kill process / corrupt last record | Live DB untouched; restore staging quarantined/cleaned on next open |
| `FI-11` | Strict Mode staging write partial tail | Kill process | Checksummed staging record lengths recover only complete flushed frames on next open |
| `FI-12` | Sequencer `popOneAvailableKeyPackage` before commit | Kill process | SQLite rollback restores available row; no double-issued package on restart |

- [ ] Automate all 12 fault hooks (`FI-01`–`FI-12`) across 100 iterations each in CI (`≥1,200` destructive crash cycles) and extended ≥10,000 total randomized crash cycles before release.
- [ ] Add fault coverage for every `outbox` and `messages` transaction pair so there is no multi-table write outside a `@Transaction` method (verified via Room DAO static analysis test).

### 9.5 Security, privacy & penetration test plan (actionable checklist)

- [ ] Ensure hardware security assertions never rely on **Robolectric** shadows: Robolectric shadows AndroidKeyStore, `BiometricPrompt`, and attestation behavior in JVM — use Robolectric (using `using-robolectric-correctly` skill) only for pure UI/Resource/Room integration glue with mocked interfaces, and require physical-device instrumentation tests for Keystore non-exportability, StrongBox/TEE levels, attestation chains, biometric invalidation, and `BiometricPrompt` behavior (Robolectric `ShadowBiometricPrompt` auto-auth must never count as biometric security proof).
- [ ] Run **MobSF** static analysis on final release APK and triage every High/Medium finding to zero false-negative security gaps.
- [ ] Run **OWASP MASVS** checklist (using existing `mobile-code-review` skill) across storage, crypto, authentication, network, platform interaction, code quality, resilience — document each control’s pass/N/A evidence.
- [ ] Run **Frida** on rooted test device (explicitly authorized own test phone) to attempt: hooking `BiometricPrompt` success callback without `CryptoObject` (must fail `Cipher.doFinal`), reading SQLCipher key from Java heap dumps, dumping DEKs from `LruCache` after lock timeout (must be cleared), and calling non-exported Binder methods (must be blocked cross-UID).
- [ ] Run **MITM proxy** (mitmproxy) between app and: ntfy HTTPS endpoint (certificate validation must reject user-installed CA MITM unless explicitly configured — release network security config must not trust user-added CAs!), LAN P2P TLS sockets (wrong SPKI rejected), and WebRTC DTLS (fingerprint mismatch rejected).
- [ ] Verify release `networkSecurityConfig` **does not** include `<certificates src="user"/>` (prevents rogue user-installed CA certificates from intercepting push or TURN credential traffic).
- [ ] Fuzz all exported Android surfaces: `adb shell am start` intents with malformed extras to every exported activity/receiver; send malformed UnifiedPush callback intents/messages; send oversized/malformed Binder calls from external test UID (must not crash or execute).
- [ ] Test `android:allowBackup` and device-to-device transfer on physical Android 14/15/16 (`adb shell bmgr backupnow`, full backup/restore simulation) → confirm zero application files extracted.
- [ ] Test lock-screen surfaces: capture screenshots via `adb shell screencap` on screens with `FLAG_SECURE` (expect black/blocked image), check recents overview thumbnails for plaintext leakage after opening vault then pressing Home, and inspect notifications on lock screen with every privacy level.
- [ ] Test clipboard handling: copying message text sets clipboard `ClipData` with sensitive flag (`EXTRA_IS_SENSITIVE` on Android 13+ to hide clipboard preview toast content); clear clipboard after configurable 60s if clipboard still holds app’s copied string.
- [ ] Verify SQLCipher `secure_delete` / free-page behavior after Delete-for-me and disappearing purge by dumping encrypted DB and confirming database key cannot be found in app plaintext memory dumps post-lock (best-effort documented limits).

### 9.6 Defect severity & quality gate rules

| Severity | Definition (examples) | Rule for v1.0.0 release |
|---|---|---|
| **S1 — Critical** | Plaintext/private-key exposure, auth/attestation bypass, unauthorized group membership, remote code execution via malformed input, irreversible silent data loss/corruption | **Zero open.** All fixed and regression-tested. |
| **S2 — High** | Crash on common flow, MLS ratchet desync under recoverable network fault, KeyPackage reuse, lock bypass in Strict Mode, missing MPL source bundle, backup restore corruption, wrong peer media admission | **Zero open.** All fixed and regression-tested. |
| **S3 — Medium** | Security-invariant weakness (e.g., missing CRL staleness warning, bounded timer edge case), persistent feature broken (voice note speed, backfill pause), battery budget exceeded >2×, push latency degraded on specific OEM | **All security-invariant S3 fixed.** Non-security S3 fixed or explicitly documented with workaround in release notes and maintainer sign-off. |
| **S4 — Low** | Minor cosmetic misalignment at rare font size, non-blocking lint/style warning, infrequent non-data-affecting label quirk | Documented in backlog for v1.0.1; does not block release. |

---

### 9.7 CI instrumentation, ADB automation & macOS host script rules (`scripting-adb-for-ci` + `installing-and-managing-apps`)

Reviewed against verified ADB behavior — prevents false-pass CI and Mac script hangs:

- [ ] **Never gate CI on `$?` from `am instrument`:** AOSP `am instrument` calls `System.exit(0)` regardless of pass or fail (`INSTRUMENTATION_CODE: -1` is `Activity.RESULT_OK`, not test pass status; `INSTRUMENTATION_STATUS_CODE` codes `-1` error and `-2` failure are the test failure codes, while `-3` ignored and `-4` assumption-failure are **skips**, not failures). Run via `adb -s <serial> shell am instrument -w -r ...` (`-w` required so stdout stream completes and `-r` raw parseable lines) captured by **Python `subprocess.run(..., timeout=N)`** wrapper (cross-platform macOS-safe — `/usr/bin/timeout` on this Mac supports basic flags, but Python subprocess timeout with follow-up SIGKILL escalation works identically on macOS and Linux without GNU coreutils dependency). Parse captured log:
  - [ ] Fail run if any line matches `^INSTRUMENTATION_STATUS_CODE: -[12]$`.
  - [ ] Fail run if process timed out or runner crashed (`INSTRUMENTATION_CODE: 0` with incomplete stream or process exit non-zero — handle `set -o pipefail` equivalent via Python so `tee` never masks timeout exit code 124/137).
  - [ ] **Also fail run if executed test count == 0 or less than expected count** (parse `INSTRUMENTATION_STATUS: numtests=` / JUnit XML report totals — prevents empty test discovery/class-not-found misconfiguration from reporting green).
- [ ] **Timeouts on host scripts:** never pass `-t` thinking it means timeout (`adb -t` is transport ID). Wrap all long-running `adb` commands (`am instrument`, `logcat` streaming, benchmark loops) in Python `subprocess.Popen` with `communicate(timeout=N)` and `proc.kill()` (and kill process group via `start_new_session=True` + `os.killpg`) on `TimeoutExpired` so child `adb` processes never leak in background. On bash scripts where needed use `/usr/bin/timeout -k 5s <dur>s` verified in W0 (`/usr/bin/timeout` exists on this Mac and supports `-k` kill-after flag — never rely on GNU-only flags without checking).
- [ ] **Install flags and serialization:**
  - [ ] Repeat test runs always use `adb -s <serial> install -r ...` (reinstall keeping data where intended); test APKs built by Gradle have `android:testOnly="true"` and **must** be installed with `-t` (`adb install -r -t -g app-test.apk`) or fail with `INSTALL_FAILED_TEST_ONLY`.
  - [ ] Our release packaging produces **standalone per-ABI APKs** (`svaka-...-arm64-v8a.apk` containing base code + arm64 native libs — not App Bundle split sets), so install each standalone ABI APK with normal `adb install -r <abi>.apk` — use `adb install-multiple` **only** when explicitly installing an App Bundle-style base + config split set (never pass single standalone APK to `install-multiple` expecting split semantics; keep artifact type label explicit in build output folder: `standalone-apk/` vs `bundle-splits/`).
  - [ ] **Serialize install/setup phase across devices** (`for s in serials: adb -s $s install ...` sequential or guaranteed per-serial non-overlapping) before running tests in parallel (`xargs -P 4` or Python `ThreadPoolExecutor(max_workers=4)`) — never run concurrent installs onto the same serial. Filter device list strictly for state `device` (`adb devices` rows where `$2 == "device"`, excluding `unauthorized`/`offline`), and pass `-s <serial>` on **every** `adb` command so multi-device runs never target wrong phone.
  - [ ] Test Orchestrator wiring (if enabled for unit-like instrumented suites — **not** for cross-process kill/restart or multi-call session tests where persistent process needed): declare via **`androidTestUtil("androidx.test:orchestrator:<pinned>")`** — never `androidTestImplementation` — with `testOptions.execution = "ANDROIDX_TEST_ORCHESTRATOR"` and `-e clearPackageData true`. Note `clearPackageData` runs `pm clear` (wipes SQLite/files) but **may not clear Android Keystore aliases** — pair with test `Before` hook that deletes SVAKA Keystore aliases programmatically.
  - [ ] Quote `adb shell` arguments containing spaces/shell metacharacters **twice** per Platform Tools ≥23 ssh-style quoting rule (`adb -s <s> shell cmd "'value with spaces'"` or pass safe tokens via Python list argv without local shell interpolation — Python `subprocess.run` list form with single remote command string avoids double-shell quoting bugs for arbitrary values).
- [ ] **Kill-crash fault harness commands:**
  - [ ] Resolve target PID via `adb -s <s> shell pidof <package>` (empty or non-numeric output means process already dead — record baseline), execute `adb -s <s> shell kill -9 <pid>` with Python argv list, poll `pidof` until empty (bounded ≤3s timeout), then relaunch main activity via `adb -s <s> shell am start -n <package>/<MainActivityClass>` and run post-restart invariant verifier — never guess PID from stale earlier run without re-querying after relaunch.
- [ ] **Cleanup, retries & artifacts (`trap` / `try-finally`):**
  - [ ] Wrap multi-device scripts in Python `try...finally` (or bash `trap cleanup EXIT` with each command guarded so cleanup errors never mask original failure exit code) that: stops test processes, removes added port forwards/reverse forwards (`adb -s <s> forward --remove-all`, `adb reverse --remove-all` — remember `forward` is `LOCAL REMOTE` host-first while `reverse` is `REMOTE LOCAL` device-first, verify direction via smoke test before use), restores animation scales (`window_animation_scale`, `transition_animation_scale`, `animator_duration_scale` back to pre-test values saved at start — never blindly hardcode 1 if device started at 0.5×), and clears temporary benchmark files on device.
  - [ ] Retry only **transient ADB transport errors** (`device 'X' not found`, `device offline`, `closed`, `protocol fault`) up to 3 times with bounded sleep and `adb kill-server; adb start-server` between attempts; never retry genuine test assertion failures (`INSTRUMENTATION_STATUS_CODE: -2`) without recording them as failures (do `pm clear` only on transport-level full reset retry).
  - [ ] Namespace all per-device output directories by sanitized serial (`artifacts/<serial_clean>/...` — never print raw serials inside published reports, use mapped labels `device-1`, `device-2` in markdown reports per privacy policy) and capture on failure `logcat -b crash -d`, `dumpsys activity`, redacted `dumpsys meminfo` summary (strip identifying serial from headers).

## 10. Deployment & Release Management Plan

### 10.1 Release build and packaging pipeline (CI — local or maintainer-controlled build runner)

The product runtime has **no server owned by us**. CI build automation runs on the maintainer’s own workstation or local build runner (can be fully offline-capable for rebuilds once dependencies and NVD cache are fetched — source code stays closed and is not uploaded to third-party CI clouds).

All pipeline items below are actionable tasks/checks — mark `[X]` as implemented and verified.

#### Stage R1 — Clean checkout & toolchain pinning
- [ ] Run pipeline from clean Git commit/tag with no untracked build outputs (`git status --porcelain` clean check) and record commit hash in release metadata.
- [ ] Pin and verify exact JDK (e.g., Temurin 17/21 matching AGP requirement — lock exact version in W0), Android SDK Build-Tools, NDK version, Rust toolchain channel/version (`rust-toolchain.toml`), `cargo-deny` version, and Python/Shell script hashes.
- [ ] Run Gradle with `--offline` (after dependency cache warmed and verified) and Cargo with `--locked` (or fully `--offline` with vendored/verified cargo cache) to prove builds do not fetch unverified artifacts during release.

#### Stage R2 — License, dependency, and SBOM gates
- [ ] Run `cargo deny check licenses advisories bans sources` and fail on any disallowed license, yanked/advisory crate without documented waiver, or unapproved git source (pin git dependencies to exact commit hashes if any — prefer crates.io releases).
- [ ] Run Gradle license allowlist check over **release runtime and test classpath separately** (test-only dependencies never packaged into APK, still logged).
- [ ] Verify Gradle dependency verification metadata (`gradle/verification-metadata.xml`) checksums pass without `--refresh-dependencies` overrides.
- [ ] Generate CycloneDX SBOM (`bom.json` + `bom.xml`) for Cargo (via `cargo-cyclonedx`) and Gradle release configuration.
- [ ] Build `THIRD_PARTY_NOTICES` text from resolved dependency licenses and verify it matches the exact copy compiled into APK assets (`assets/THIRD_PARTY_NOTICES.txt`) byte-for-byte.
- [ ] Extract unmodified upstream `.crate` archives for every MPL-2.0 crate (`hpke-rs` etc.) from the verified Cargo cache into release `mpl-sources/`, record their SHA-256 checksums, and verify extracted contents match what Cargo compiled.

#### Stage R3 — Code quality, unit, property, and fuzz smoke gates
- [ ] Run JVM unit tests, pure policy coverage gate (≥80% branch on policy modules), ktlint/detekt, Android Lint (`abortOnError true`, zero Error issues), `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`.
- [ ] Run ≥10,000-case property test suites (`jqwik`/Kotest + Rust `proptest`) and record seed/corpus for reproducibility of any failure.
- [ ] Run pre-fuzz regression corpus replay (`cargo fuzz run <target> corpus/ -runs=...`) for all committed fuzz targets (`wire_decoder`, `envelope_parser`, `kp_wrapper`, `storage_delta`).

#### Stage R4 — Release compilation (R8 + per-ABI splits)
- [ ] Build release Android App Bundles or APKs with `minifyEnabled true`, `shrinkResources true`, R8 full mode, and **per-ABI APK splits** (`arm64-v8a` primary, plus only ABIs actually needed by family devices — `x86_64` kept out of family release unless an x86 tablet is in family inventory).
- [ ] Build `qaRelease` variant (same R8 rules, `.qa` package suffix, fault hooks included) and run full instrumentation suite via the Section 9.7 runner (parses `INSTRUMENTATION_STATUS_CODE: -1/-2` and asserts expected test count > 0 — never gates on `am instrument` exit code `$?`) against it on physical devices/emulators.
- [ ] Run smoke instrumentation tests against **actual production `release` APK** (`adb install` + install multiple splits if ABI splits are directory outputs — ensure per-ABI standalone APK each install cleanly via `adb install <abi>.apk`).

#### Stage R5 — Native binary and manifest inspection gates
- [ ] Run pinned NDK `llvm-readelf` (`$ANDROID_SDK/ndk/<pinned-ndk-version>/toolchains/llvm/prebuilt/darwin-*/bin/llvm-readelf -l` — not on default system PATH on this machine; resolve exact binary from `local.properties` `sdk.dir`) on **every `.so`** extracted from final release APK and assert all `PT_LOAD` segment alignments satisfy 16 KB (`align % 16384 == 0` or page alignment field meets 16 KB ELF requirement — verify `p_align >= 0x4000` and congruent offset/vaddr `p_vaddr % p_align == p_offset % p_align`).
- [ ] Inspect APK contents with `apkanalyzer` / `aapt2 dump` to confirm:
  - [ ] `debuggable` is false,
  - [ ] `allowBackup` is false,
  - [ ] `usesCleartextTraffic` is false,
  - [ ] No `x86`, `x86_64`, `armeabi-v7a` native dirs in `arm64-v8a` APK,
  - [ ] No `.DS_Store`, source `.kt`/`.rs` files, `.env` files, private key files (`.p12`, `.pem`, `keystore`), or test fixtures in APK,
  - [ ] Total APK size within locked budget (`NFR-STOR-03`).

#### Stage R6 — Signing and private debug artifacts archival
- [ ] Sign release APKs with **apksigner** (v2 + v3 signing schemes enabled; minSdk 24+ supports v2/v3 — apksigner handles scheme selection) using the offline production keystore accessed via environment variable path and passphrase entered interactively or from local secret store **never passed on command-line arguments** (command-line args visible in process listings).
- [ ] Verify signature on clean verification machine (`apksigner verify --verbose --print-certs`) and record **signing certificate SHA-256 digest** (published out-of-band so family can verify APK signer independent of download location).
- [ ] Archive privately (never publish in release folder):
  - [ ] R8 mapping files (`mapping.txt` per build) encrypted for closed-source crash stack trace deobfuscation (`retrace`),
  - [ ] Unstripped Rust `.so` debug symbol files (DWARF) and WebRTC native symbols if available, encrypted, for native crash backtrace symbolication,
  - [ ] Exact lockfiles, build environment manifest, and SHA-256 of source commit.

#### Stage R7 — Reproducibility & independent verification
- [ ] Build release twice on separate clean worktrees (or compare deterministic sub-artifacts and explain signing timestamp differences) and verify unsigned APK payloads match byte-for-byte (align/compression determinism checked; where Android signing `v3` proof-of-rotation or timestamps are deterministic by default in apksigner, check exact hash equality). Document exact reproducibility status honestly.
- [ ] Compute SHA-256 for every release APK, `THIRD_PARTY_NOTICES`, SBOMs, and each `.crate` source archive into `SHA256SUMS.txt`, and GPG-sign or key-sign `SHA256SUMS.txt` with an offline release signing key (separate from or linked to app cert — record public fingerprint).

### 10.2 Future release artifact layout (planned output — **not** created now)

```text
release/svaka-1.0.0/
  SHA256SUMS.txt
  SHA256SUMS.txt.sig                    (release manifest signature)
  RELEASE_METADATA.json                 (git commit, toolchain versions, build date, cert SHA-256)
  sbom-android.cdx.json
  sbom-rust.cdx.json
  THIRD_PARTY_NOTICES.txt
  apk/
    svaka-1.0.0-arm64-v8a-release.apk
    (optional other family-needed ABI APKs only)
  mpl-sources/
    hpke-rs-<version>.crate
    hpke-rs-crypto-<version>.crate
    hpke-rs-rust-crypto-<version>.crate
    ... (exact resolved MPL crates + SHA256SUMS)
  install-and-verify.md                 (generated from Section 10.5 runbook for family use)
  release-notes-1.0.0.md                (feature summary, known limitations, threat model summary)

private-build-archive/svaka-1.0.0/      (NEVER distributed)
  mapping.txt
  unstripped-symbols/                   (Rust bridge debuginfo, etc.)
  build-env-manifest.json
```

### 10.3 Signing key custody and supply-chain protection

- [ ] Generate production release keystore on an offline or air-gapped maintainer machine (strong RSA-4096 or ECDSA P-256 — Android apksigner supports RSA/EC; prefer RSA-3072/4096 for maximum Android API 24+ installer compatibility, or EC P-256 verified on all target devices).
- [ ] Store keystore file in an encrypted container (e.g., VeraCrypt/age-encrypted disk image or hardware token/HSM supporting Android apksigner PKCS#11 if available) separate from passphrase storage (passphrase in password manager or separate physical medium — never adjacent to keystore file).
- [ ] Keep **two offline backups** of the encrypted release keystore on separate physical media (e.g., two encrypted USB drives stored in different physical locations) and perform a test-restore of keystore backup every 6 months (sign a dummy test APK and verify same cert digest).
- [ ] Never commit keystore files, keystore passwords, service-account files, or NVD API secrets to the repository (add `.gitignore` rules before first `git init`, plus CI secret scan e.g. `gitleaks`).

### 10.4 Versioning, database migrations, and protocol compatibility

#### Version scheme
- [ ] Semantic Versioning `MAJOR.MINOR.PATCH` for `versionName` with monotonically increasing integer `versionCode` (`1` for `1.0.0`, `2` for `1.0.1`, etc. — never reuse or decrease `versionCode`).
- [ ] **MAJOR:** incompatible wire protocol or breaking family trust model changes requiring coordinated family upgrade.
- [ ] **MINOR:** new backward-compatible features or protocol extensions (peers on N-1 can still interoperate within declared compatibility window).
- [ ] **PATCH:** security fixes, bug fixes, and non-breaking optimizations.

#### Compatibility window rules
- [ ] Every binary message/envelope carries `protocolVersion` (`major`, `minor`) and explicit capability flags; receivers check major compatibility before parsing and return `E-1003` cleanly without crashing or dropping connections silently.
- [ ] Maintain compatibility with **N and N-1 minor protocol versions** during upgrade windows so family members do not all have to update simultaneously on the same minute (define explicit capability negotiation handshake at session start exchanging min/max supported envelope versions).
- [ ] Test cross-version interoperability in CI (`v1.0.0` ↔ `v1.0.1` simulated fixture builds) before publishing a MINOR/PATCH upgrade after v1.0.0.

#### Room/SQLite database migrations
- [ ] Use explicit Room `Migration` classes for every schema change — **never** `fallbackToDestructiveMigration()` in production release builds (add CI static check ensuring `fallbackToDestructiveMigration` string never appears in production builder code).
- [ ] Provide `MigrationTestHelper` tests migrating every historical schema version to latest using real SQLCipher-encrypted database fixtures and verifying all MLS state, message, blob ref-count, and `storageVersion` invariants preserved.
- [ ] For `storage_version` and canonical OpenMLS state encoding upgrades: never deserialize old format into new code assuming field layout unchanged — write explicit versioned state decoder by `state_encoding` tag in `group_states` and convert under single transaction with pre-migration backup.

### 10.5 Distribution, installation & upgrade runbooks (deployment)

#### Pre-deployment security checklist (performed by maintainer and family admin)
- [ ] Verify release APK signer certificate SHA-256 digest matches known pinned value via **two independent channels** (e.g., maintainer tells admin digest over phone/voice and it matches `SHA256SUMS.txt` verified on computer).
- [ ] Verify APK SHA-256 hashes match signed `SHA256SUMS.txt` (`shasum -a 256 -c SHA256SUMS.txt` or Android checksum verifier app open-source).
- [ ] Confirm target phone meets `minSdk`, hardware Keystore level TEE or StrongBox, Class 3 biometric enrolled (fingerprint), and has ≥2 GB free internal storage.
- [ ] Confirm no SVAKA `.dev` or `.qa` test package is left installed on production family phones holding real secrets (uninstall test packages after verifying they contain only synthetic data).
- [ ] Install/configure UnifiedPush distributor app (**ntfy** Android app from its official signed release/F-Droid/GitHub channel — verify its signing source), choose public `ntfy.sh` or family-chosen ntfy base URL, and review OEM battery settings for ntfy (allow background/unrestricted battery if user wants reliable instant wake; explain battery tradeoff honestly — since distributor holds shared socket it is more efficient than per-app sockets).

#### Initial deployment steps for Founding Admin phone (Device 1)
- [ ] Install signed production APK via Android package installer (user enables temporary `Install unknown apps` permission for the browser/file manager used, then **turns that permission back off** after install completes).
- [ ] Launch SVAKA → complete `Create new family` offline (optionally co-founder QR step with second founding admin device present) → verify Genesis Fingerprint written/recorded securely.
- [ ] Set strong recovery passphrase and verify it via `Test recovery passphrase`; configure auto-lock and notification privacy defaults.
- [ ] Generate **Family Recovery Kit** offline → export encrypted kit to two USB drives stored separately (and/or print recovery block and seal physically) → verify kit export readable on another offline computer/device with kit passphrase (test without leaving plaintext kit file on phone). Delete any temporary kit export from Downloads after copying to USB (verify location).
- [ ] Complete Security Center first-run checklist: Hardware Keystore level shown, Boot state checked, recovery passphrase set = yes, push distributor connected.

#### Initial deployment steps for invited family phones
- [ ] Install exact same production release APK (verify SHA-256 and signer cert digest match Device 1).
- [ ] Install/select UnifiedPush distributor (ntfy) before enrollment so push subscription tuple generated during enrollment is valid.
- [ ] Meet admin in person (or on already-verified secure video call if remote, with visual ID check + phone call on known number) and scan admin’s live QR → choose local fingerprint prompt → compare 6 SAS words → both tap `Codes match`.
- [ ] Confirm device appears in Family tab on other devices and passes `Test push wake` in Security Center (`NFR` diagnostics), and send a test message and test file transfer to Family Vault.

#### In-place upgrade deployment procedure (future versions after v1.0.0)
- [ ] Maintainer builds, signs, audits/tests, and releases new version with `versionCode + 1` and backward-compatible minor protocol support (`N` and `N-1` supported).
- [ ] Publish release notes explicitly stating protocol compatibility (`Supports peers on 1.0.x`) and any mandatory minimum version deadline (only for critical security vulnerability fixes, with ≥7–14 days grace where feasible).
- [ ] Family QA pair of test devices upgrades first on non-critical test data → runs post-upgrade migration and cross-version chat smoke test.
- [ ] Deploy to family devices via **install over existing APK (`adb install -r` or Android installer update)** — **never uninstall old APK first** (uninstall destroys Keystore keys and SQLCipher database permanently).
- [ ] After install, app startup runs Room migrations inside transaction with pre-migration internal backup snapshot of DB file (backup encrypted DB file before migration in app-private `migration_backup/` — DB already SQLCipher-encrypted so file copy is ciphertext; delete backup only after migration success and clean startup verification).

#### Rollback and disaster recovery procedures
- [ ] **Failed update before DB migration:** Android package installer automatically rejects failed installs or user keeps previous APK; reinstall previous signed APK with same cert if update never opened DB.
- [ ] **Failed DB migration or post-upgrade corruption detected at startup:** restore app-private pre-migration SQLCipher DB snapshot (same schema version matching downgraded APK `versionCode` — note Android blocks downgrade installs by default unless `adb install -d` which is restricted on production release builds; therefore rollback strategy = **forward-fix hotfix release** rather than APK downgrade whenever possible! Document this Android reality clearly: production rollback is primarily *roll-forward hotfix*, so pre-migration snapshot allows migration retry on fixed APK rather than schema downgrade).
- [ ] **Lost phone:** Family admin immediately executes `Revoke this device` from any admin device → all remaining devices stop pushing to and accepting envelopes from lost device → lost device removed from all MLS groups on next group commit → verify Security Audit Event Log shows revocation delivered to majority/all reachable family devices → issue `ADD_DEVICE_FOR_MEMBER` invite on replacement phone and restore encrypted backup (or backfill history from member’s other device).
- [ ] **Compromised maintainer signing keystore (worst-case supply chain):** Assume attacker can sign APK updates with stolen cert → immediately cease signing, notify family out-of-band (phone call/SMS) **never to install any further updates** → generate new keystore and clean device APKs → because Android refuses cross-signature updates without uninstall, family devices must export encrypted backups first (where possible and verified genuine) then uninstall/reinstall new cert APKs → **all devices treated as potentially untrusted re-enrolled via fresh family genesis or verified out-of-band full re-invite with new genesis hash** (treat old family MLS group trust keys as potentially exposed — full epoch & device re-enrollment under new root trust). Include this runbook offline in maintainer secure storage.

---

## 11. Operations, Maintenance & Incident Response

### 11.1 Privacy-preserving health monitoring (on-device only)

- [ ] Track local health counters inside encrypted SQLCipher or memory (no network telemetry): last successful sync per transport, last push receipt timestamp, push wake count/day, average wake sync duration, MLS decrypt failure count, CAS conflict retry count, outbox depth, relay cache bytes, strict staging bytes, DB page count/free pages.
- [ ] Surface anomalies only as local UI banners (e.g., `No push wake received for 48h while family active — check push distributor battery settings`, `Relay cache near 100 MB cap`).
- [ ] Implement manual `Export diagnostic report` that writes a **redacted JSON/text file** chosen by user via SAF containing: app version, Android version, device model, transport/sync counters, error codes (numbers only — never peer IPs, push URLs, `memberId` raw bytes, fingerprints, or message text — hash IDs with per-export random salt if correlation needed) and lets user review file contents before sharing with maintainer.

### 11.2 Maintenance schedule and patch SLAs

| Maintenance item | Cadence / trigger | Owner | Actionable check |
|---|---|---|---|
| Security advisory review for Rust crates (`cargo audit` / `cargo-deny` advisories) | Weekly automated check + on-demand before release | Maintainer | `- [ ]` Run advisory scan, triage new advisories affecting OpenMLS/HPKE/JNI crates |
| Dependency vulnerability scan for Maven/Android artifacts (OWASP Dependency-Check with local NVD cache or Renovate self-hosted offline source) | Weekly + monthly release train | Maintainer | `- [ ]` Run scan with local NVD cache (never upload private source) |
| WebRTC native prebuilt Chromium security milestone review | Monthly + emergency for WebRTC RCE advisories | Maintainer | `- [ ]` Check pinned `io.github.webrtc-sdk` milestone against Chromium security releases; rebuild/test if outdated |
| OpenMLS release & advisory review | Monthly (MLS protocol critical) | Maintainer | `- [ ]` Read OpenMLS GitHub releases/advisories; test upgrade against RFC 9420 test vectors and own staged-storage tests |
| SQLCipher & AndroidX security updates | Monthly patch batch | Maintainer | `- [ ]` Apply compatible patches after running SQLCipher migration and 16 KB checks |
| Full dependency license re-audit | Every dependency update | Maintainer | `- [ ]` CI `cargo-deny` + Gradle license report pass; re-generate MPL `.crate` bundle if versions changed |
| Release keystore backup restore drill | Every 6 months | Maintainer | `- [ ]` Restore keystore from each offline backup to temp location, verify cert digest, securely delete temp copy |

- [ ] Define patch SLA: Critical remotely-exploitable vulnerability affecting OpenMLS, WebRTC media parsing, or Keystore/attestation verification → triage within **24–48 hours**, emergency `PATCH` release target within **7 days** (or clear documented mitigation to family immediately).
- [ ] For each patch release run full regression (`Section 9`), license bundle update, and delta note explaining security impact without disclosing exploitable family details publicly (closed-source app → private release notes to family).

### 11.3 Cryptographic key and credential rotation schedule (runtime behavior verification)

- [ ] Verify MLS KeyPackage pools automatically replenish below low-water mark (e.g., <15 packages) and unused packages expire locally after configured 7–14 day window (checked in monthly soak log).
- [ ] Verify last-resort KeyPackage rotates immediately after any use and at least every 7 days of non-use.
- [ ] Verify MLS group epochs advance on Add/Remove and support manual “Rotate group keys (Self-update Commit)” maintenance action on Security Center for each conversation (triggers OpenMLS self-update via sequencer to refresh leaf key material periodically — e.g., monthly optional hygiene or after device compromise suspicion).
- [ ] Verify UnifiedPush subscription rotation works (`Rotate push endpoint` button) and pushes new tuple to all active member devices over MLS without dropping messages (old endpoint wakes that lack new MLS session keys still rejected gracefully).
- [ ] Verify cross-certified software transport keys can be rotated by device signing a new transport key cert with its non-exportable Keystore Device Root Key and broadcasting signed replacement; peers atomically update transport verification key and reject stale cert after grace window.

### 11.4 Family incident response runbooks (offline playbook in guide & maintenance plan)

Each incident checklist is formatted with `- [ ]` steps for marking execution progress.

#### `IR-01` — Phone lost or stolen (device itself believed uncompromised hardware but untrusted physically)
- [ ] From any active admin device, open Family → select person → select lost device → tap **Revoke this device** and confirm biometric.
- [ ] Ask other active family members to open SVAKA once (or confirm push wake works) so signed revocation record and MLS Remove commits propagate quickly to online members.
- [ ] On Security Center verify `SecurityAuditEvent` for device revocation has reached all reachable family members; do not assume offline members have applied it yet (their local queued outbound envelopes encrypt to MLS epochs before commit until they sync commits — **important nuance:** when online members process revocation commit their MLS tree advances, but an offline member that hasn’t received the Remove commit yet still encrypts messages in an **old epoch** that the lost phone (which also stays in old epoch if offline!) could theoretically decrypt if lost phone comes online **before learning it was removed**!).
  - [ ] **Critical multi-device revocation subtlety (include in product design fix):** In pure P2P MLS, if removed phone D is offline and other members have not yet received the Remove commit, an offline member M that also hasn’t received the Remove commit could still exchange messages with D at epoch N when they briefly connect via local Wi-Fi before getting the commit! Standard DS prevents this by refusing to relay old-epoch messages or enforcing delivery order; without server we must enforce **client-side epoch-currency policy on send**:
    - [ ] Every device includes `rosterVersionSeen` or group `commitSeqKnown` in its signed session/sync heartbeat/handshake; before sending live direct envelopes to a peer, verify peer acknowledges a `commitSeq >= revocationCommitSeq` or max staleness bound (e.g., if revocation pending <24h and peer hasn’t confirmed new commit, show warning and route via members already on post-removal epoch rather than directly sending to peers stuck at pre-revocation commitSeq; local outbox queues until peer catches up to current commit chain before encrypting new outgoing messages — **encrypt group messages only at latest locally committed epoch after catching up on peer commit announcements during sync handshake!**).
    - [ ] Specify normative rule in LLD (add to Section 8.6 / invariants): **Before encrypting a new outgoing MLS application message to a group, if sender knows of a higher `commitSeq` not yet applied locally, sender must sync and apply pending commits first**; peers connecting over transport exchange `(groupTag, epoch, lastCommitSeq, lastCommitHash)` during session hello and share any missing commits **before** exchanging new application ciphertext. Therefore D cannot continue exchanging new-epoch-less messages with any peer that knows of the revocation, and once D reconnects to any synced peer it receives commit chain and cannot decrypt post-epoch messages; D’s remaining window is only talking to other **equally disconnected** peers that have not yet learned revocation (inherent without online server—document honestly and bound by prompt sync of revocation gossip priority).
- [ ] Revoke lost device’s Google account/Screen lock via OS tools separately (outside SVAKA) if available; ensure SIM/lock-screen safe.
- [ ] Obtain replacement phone → install signed release APK → admin issues `ADD_DEVICE_FOR_MEMBER` QR for same `memberId` → verify new device’s safety numbers and share device key info → restore from encrypted backup or pull history via backfill from member’s other phone → open lost device’s old local files mentally treat as compromised (rotate passwords/documents stored in vault that cannot be changed via MLS — remind family: *change any account passwords stored inside vault files if phone was unlocked when stolen*).

#### `IR-02` — Suspected compromise of an admin device
- [ ] Treat admin device key as potentially able to sign malicious invites/delegations: use **another unaffected admin/co-admin device** (or quorum of remaining unaffected admins) to immediately **remove/demote the compromised admin** (`FF-05` / `FF-06`) requiring M-of-N quorum as configured.
- [ ] If all admins suspect compromise and quorum cannot be safely formed (e.g., 2 admins, 1 compromised, default quorum 2 blocks removal): this is the exact reason Family Recovery Kit + high-quorum policy matters — invoke **Admin Succession / Root Policy Recovery** via offline Recovery Kit anchored in genesis (or 2-of-2 other clean co-admins) and broadcast `ADMIN_RECOVERY_SUCCESSION`/policy change alerts to all non-compromised member devices; document that quorum choice trades resistance to single-admin compromise against availability — family chooses explicitly in setup guide (recommend default critical action quorum `min(2, activeAdminMembers)` and ≥2 or 3 independent admin devices including at least one physically secured backup phone kept powered off at home).
- [ ] Revoke affected device leaves, rotate all MLS epochs via commits, rotate push endpoints on clean devices, and rotate any vault secrets stored for long-term external accounts.

#### `IR-03` — Suspected UnifiedPush subscription leak (wake spam on a device)
- [ ] Confirm spam source in local diagnostics (`PushTicket` invalid signature count vs valid inner signature count: invalid signature = external random endpoint push; valid signature = leaked by or sent from compromised enrolled peer).
- [ ] On affected device tap **Rotate push endpoint** in Security Center → UnifiedPush connector unregisters/re-registers (if ntfy distributor needs manual topic cleanup/re-subscribe, provide guided steps) → receive new subscription tuple → distribute new tuple only via MLS to verified active members.
- [ ] Verify old endpoint pushes no longer trigger app sync (`seen_push_tickets` and endpoint cleanup; on ntfy public topic cannot delete server-side topic on public shared server, but old topic path simply abandoned and distributor unsubscribed).

#### `IR-04` — Suspected compromise or loss of Family Recovery Kit / passphrase
- [ ] Rotate Family Recovery Authority Key **immediately** from existing quorum of clean active admin devices: create new Recovery Kit with new key/passphrase and issue admin-quorum-signed root policy update revoking old Recovery Authority and binding new Recovery Authority into policy (`role-delegation` with critical quorum).
- [ ] Broadcast updated policy to all devices via signed roster version; verify Security Center shows new Recovery Authority fingerprint on all phones.
- [ ] Physically destroy (shred/dissolve ink or wipe/reformat encrypted USB) old paper/USB recovery copies after confirming all devices applied new policy version.

#### `IR-05` — Single device reports persistent MLS state desync or undecryptable epoch errors after crash
- [ ] Attempt automatic recovery first: pull full ordered `commit_log` from trusted synced peers → reload group state from last committed DB snapshot → replay missing `commit_log` commits in order (excluding already-decrypted application messages which peers still hold in `relay_envelopes` cache with `originSeq` reconciliation).
- [ ] If local MLS leaf private state irrecoverably corrupted (e.g., database file physically damaged beyond snapshot restore): never attempt to edit MLS private key bytes manually — execute controlled **self re-key via re-enrollment of that device’s MLS leaf** (remove corrupted leaf via `Remove` + `Add` with fresh KeyPackage from same physical device after admin confirmation, preserving `deviceId` hardware Keystore key or rotating leaf credential binding via cross-signed wrapper) → pull history backfill from user’s other device or encrypted backup → audit log event `DEVICE_MLS_STATE_ROTATED` visible to group.
- [ ] Document recovery limit: messages sent *only* to the corrupted device while it was offline and already expired from all sender outboxes (after TTL) may be unrecoverable — local export of undelivered sender outbox before removing device can be triggered from admin UI (`Request resend pending` MLS control request to group members to prioritize re-sending cached envelopes).

#### `IR-06` — Malicious actor distributes fake APK impersonating an update
- [ ] Reinforce family rule: **only install APKs whose SHA-256 and signer certificate SHA-256 match maintainer’s published values shared out-of-band** — Android package installer blocks signature mismatched updates over existing install; never uninstall existing app to “fix update failed” message.
- [ ] If a family member already uninstalled and installed a fake APK → treat phone as compromised → **do not type recovery passphrases** on it → revoke that device immediately from clean admin device → clean OS / factory reset phone → reinstall verified APK and re-enroll → rotate recovery passphrase and any passphrases typed on compromised phone.

---

## 12. SDLC Workstreams, Traceability & Release Governance

### 12.1 Workstream policy (single v1.0.0 release — zero phased releases)

- [ ] Workstreams `W0`–`W10` below are **internal engineering implementation and verification batches** corresponding to SDLC lifecycle stages (design → build → integrate → verify → release).
- [ ] **No workstream ends in a family release.** Developer APKs use non-production package IDs (`.dev` / `.qa`) and synthetic data only.
- [ ] **Exactly one release to family exists in this plan: `1.0.0` (`versionCode 1`)**, released only when **all workstream exit gates and Section 15 Definition of Done are `[X]` complete**.
- [ ] Mark items `[X]` as completed; items are written as `- [ ]` throughout.

### 12.2 W0 — SDLC baseline, repository, toolchain & compliance gates

**SDLC stage:** Planning & Requirements/Design baseline lock.

- [x] Initialize private local Git repository in project root (keep source closed; configure remote only to private family-controlled repo if desired) with `.gitignore` excluding keystores, `.env`, `local.properties`, `build/`, `.gradle/`, private signing metadata, and release `private-build-archive/`.
- [x] Lock JDK, AGP, Kotlin, Compose BOM, NDK, Rust toolchain (`rust-toolchain.toml`), SQLCipher, OpenMLS, Tink, UnifiedPush connector, Media3, WebRTC prebuilt, OkHttp, ZXing, Room, Paging versions and record in version catalog `libs.versions.toml` + `Cargo.lock`.
- [ ] **Configure verified host machine paths (verified facts on this Mac):**
- [x] Android SDK exists at `/Users/AViL/Library/Android/sdk` (Build-Tools `34.0.0` and `36.0.0`, NDK `28.2.13676358` present, `platform-tools/adb` present — none on default shell PATH). Write `sdk.dir=/Users/AViL/Library/Android/sdk` into uncommitted `local.properties` and set `ANDROID_HOME` + PATH entries for `platform-tools/` and `cmdline-tools/latest/bin/` in local CI environment script. Pin exact `ndkVersion` in Gradle config (NDK 28.2.x supports 16 KB pages by default for 64-bit ELF — still verify ELF `p_align`).
- [x] Java: `/usr/libexec/java_home -V` fails on this Mac (Homebrew JDK not registered with macOS Java wrapper), while Homebrew OpenJDK 17 exists at `/opt/homebrew/opt/openjdk@17` (`javac` and `javap` verified there). Export `JAVA_HOME=/opt/homebrew/opt/openjdk@17` (or install/pin JDK 21 if locked AGP version requires Java 21 — verify selected AGP minimum JDK in W0) and pass explicit `JAVA_HOME` to Gradle (`./gradlew` respects `JAVA_HOME` or set `org.gradle.java.home` in uncommitted `gradle-local.properties`/env — never rely on macOS `java_home` auto-discovery).
  - [ ] Rust: `rustup` and stable `cargo`/`rustc` installed — run `rustup target add aarch64-linux-android x86_64-linux-android` for stable target cross-compilation, and install separately pinned nightly toolchain + `llvm-tools-preview` component + pinned `cargo-fuzz` (`--locked`) for host fuzzing and zeroize MIR/IR tools (`uv` already installed at `/opt/homebrew/bin/uv` for Python analyzer scripts).
  - [ ] Gradle invocation discipline: always run Gradle through project wrapper `./gradlew` (or `gradle-run` skill workflow when debugging build failures), with explicit timeouts on CI commands and never raw unguarded `./gradlew` invocations hanging interactively.
- [x] Configure `applicationId` production value and `applicationIdSuffix` `.dev` / `.qa` for debug/QA build types with separate signing/debug configs.
- [x] Create two-crate Rust workspace (`svaka-core` pure Rust `rlib` library with no `jni` dependency + `svaka-jni` thin `cdylib` JNI adapter crate) per LLD Section 8.13, exclude `fuzz/` crate from production workspace, and configure Android NDK cargo build target `aarch64-linux-android` (+ `x86_64-linux-android` for emulator dev) with `-Wl,-z,max-page-size=16384` linker flags, `panic = "unwind"`, LTO, and strip profile settings.
- [x] Enable Room schema export (`room.schemaLocation` committed for MigrationTestHelper), Kover/JaCoCo coverage, Android Lint `HardcodedText` fatal, `cargo clippy -D warnings`, detekt/ktlint.
- [x] Set up local CI pipeline scripts (runnable on maintainer workstation) for Stage R1–R7 gates (Section 10.1), including negative tests proving license and 16 KB gates fail when violated.
- [x] Generate `SasWordListV1` (256 curated distinct non-confusable words), hash it, and commit wordlist + SHA-256 to repo with unit test asserting length=256 and uniqueness.
- [x] Lock canonical wire encoding (deterministic Protobuf vs canonical CBOR), JCA/Conscrypt primitives for RFC 8188 HKDF-derived nonce AES-GCM, and PDF seek strategy via small W0 spike.

**W0 exit gates (all must be `[X]`):**
- [x] Empty shell app + Rust hello-JNI builds release-minified per-ABI `arm64-v8a` APK with 16 KB ELF alignment verified.
- [x] License gates pass with current selected stack (including `hpke-rs*` MPL allowlist and bundle generator script producing exact upstream `.crate` archives).

### 12.3 W1 — Mandatory non-shipping high-risk technical proofs

Complete and pass all five proofs (`A`–`E`) below **before** feature implementation freeze:

- [ ] **Proof A (OpenMLS JNI & storage):** Split `svaka-core` (pure Rust rlib, host-testable) and `svaka-jni` (`cdylib` adapter with `jni` crate, `private external` Kotlin wrappers, `catch_unwind` guard, non-sequential random 64-bit handle registry — no raw pointers), build `Zeroizing` buffers; run 2-leaf and 40-leaf group lifecycle and measure snapshot/KV delta sizes, write latency, `.so` size, PSS, and worker thread idle behavior.
- [ ] **Proof B (Staged atomic MLS ↔ SQL):** Implement Rust staged `StorageProvider` overlay and Room `TX_CommitStagedMls` CAS single-transaction commit; pass ≥10,000 `kill -9`/exception fault cycles with zero ratchet/DB divergence.
- [ ] **Proof C (UnifiedPush RFC 8291 peer push):** Integrate UP connector 3.3.x with real ntfy distributor; implement fixed `rs=3072` (3,158-byte body) RFC 8188/8291 encoder via JCA Mac/Cipher; pass RFC 8291 Appendix A vector and real locked-phone delivery tests on Pixel, Samsung, and OEM test phones; verify TTL/urgency/endpoint rotation.
- [ ] **Proof D (NAT & WebRTC isolation):** Prove 1:1 WebRTC media in `:calls` with SDP/DTLS fingerprints exchanged over authenticated channel, and DataChannel sync in transient `:syncnet` process across home NAT and two mobile carrier CGNATs (with public STUN only and optional test TURN); measure direct success matrix, connect latency, and process exit memory return.
- [ ] **Proof E (Zero-plaintext PDF & Media3 seek):** Verify PDF rendering via API 30+ `memfd` FD (and fallback plan for API <minSdk) and Media3 custom decrypting `DataSource` over Tink `StreamingAead` segments with filesystem snapshot diff showing zero plaintext files written and FDs closed on lock.

**W1 exit gate:**
- [ ] All proofs A–E pass their NFR-linked exit thresholds and architecture choices are written back into this file’s parameter section (Section 14) before W2 starts.

### 12.4 W2 — Hardware security, lock modes & local vault engine

- [ ] Implement Keystore Device Root Key generation (StrongBox try → TEE fallback with logged reason), non-exportable SQLCipher DB key wrapping, and cross-certified software Ed25519 transport keys.
- [x] Implement hardware key attestation chain verifier (roots, chain sigs, CRL fetch/cache/stale logic, extension parser fuzz-hardened, security levels, challenge, boot state) with unit/vector tests. *(Evidenced 2027-01-01: official Google roots provisioned as DER assets with published fingerprints; live revocation via `GoogleAttestationStatusFetcher` into persisted `CrlCache`; `AttestationVerifierTest` + fetcher tests pass. Physical-device chain verification remains under §15/NFR-REL-01.)*
- [ ] Implement `BiometricPrompt` `CryptoObject(Cipher)` vault flow, Argon2id recovery passphrase set/test/re-wrap, `KeyPermanentlyInvalidatedException` recovery path, auto-lock monotonic timer engine.
- [ ] Implement Standard and Strict App Lock modes including Strict routing public-key cache encrypted by separate non-biometric Keystore key and 50 MB ciphertext staging files with no-ack backpressure overflow.
- [ ] Implement Room + SQLCipher schema V1 (all Section 8.4 tables), WAL/`synchronous=FULL`/`secure_delete` benchmark decision, FTS verification, Paging 3 DAOs, and `blob_references` soft-link lifecycle coupled to `TX_BlobCommitted`/two-phase GC.
- [ ] Implement local `.svblob` store (atomic temp/fsync/rename + SHA-256), Tink `StreamingAead` stream encryption/decryption with AAD, public-key sealed DEK intake, Media3 custom decrypting `DataSource`, image viewer (downsampled), PDF RAM/managed seek viewer, encrypted thumbnail cache.
- [ ] Implement local (pre-network) Personal Vault UI flows: import, folders, tags, versions, restore-version, conflict branches, Trash/purge, SAF export with warning + biometric.

**W2 exit gates:**
- [ ] `TC-LOCK-01`, `TC-VLT-01/04/08/09`, `TC-BKP-04/05` (local portions), NFR-SEC-04/05/09/10 and NFR-PERF-07 all pass on physical reference phones.

### 12.5 W3 — Genesis, enrollment, governance, recovery & KeyPackage pools

- [ ] Implement Genesis creation (1 or 2 founders offline), canonical signing, genesis fingerprint display, and `family_meta` init transaction.
- [ ] Implement `QrInvite` canonical schema (`expiry - issuedAt ≤ 300` check), ephemeral `K_bootstrap` TLS server pin, HMAC-SHA-256 mutual proofs over portable transcript hash, sequence-numbered records, and constant-time verify with immediate nonce burn on failure.
- [ ] Implement both invite modes UI + ViewModels with `FLAG_SECURE`, monotonic countdown, biometric before invite, and camera scanner flow.
- [ ] Implement joiner local key generation (attestation challenge, vault envelope keys with local biometric `CryptoObject` seal, MLS KeyPackage batch, UnifiedPush subscription registration & tuple packaging).
- [ ] Implement admin-side full attestation chain + CRL + extension verification with explicit CRL stale/offline and boot state UI indicators.
- [ ] Implement 48-bit SAS (`SasWordListV1`, 6 words with position numbers) on both sides, explicit match/mismatch buttons, nonce burn on mismatch/cancel/back, and atomic `TX_CommitEnrollment`.
- [ ] Implement signed delegation chain & M-of-N quorum verifier (distinct admin `memberId` signer counting — prevents Sybil device quorum inflation), co-admin promote/demote, device revoke, person remove, and self-leave records.
- [ ] Implement Family Recovery Kit offline export (plaintext private key not retained on phone post-export), passphrase KDF, signature verification against genesis/policy, `ADMIN_RECOVERY_SUCCESSION` cert issuance and broadcast alert handling with user-acknowledged security events.
- [ ] Implement Member Safety Numbers, per-device fingerprints, safety QR verification screen, key-change banner persistence, and Security Audit Event Log storage.
- [ ] Implement single-use KeyPackage generation pools (30–50 + last-resort), `SignedKeyPackage` cross-signed wrapper verification, `available_key_packages`/`issued_key_package_log` transactional allocation helpers, expiry & replenishment triggers, and last-resort rate-limit/rotation logic.

**W3 exit gates:**
- [ ] `TC-ENR-01`–`TC-ENR-14`, `TC-GOV-01`–`TC-GOV-05`, and `TC-ENC-01`/`TC-ENC-02` (P1363/low-S and constant-time compare lint) all pass on ≥4 physical devices (including offline airplane-mode LAN enrollment).

### 12.6 W4 — MLS messaging engine, group orchestration, chat features & search

- [ ] Implement production `mls-bridge` and `mls-api` with staged overlay persistence, Rust cache invalidation on DB reload, `commitStaged`/`abortStaged` pairing, and `peek`/lookup routing by local `groupTag` mapping.
- [ ] Implement `ConversationDescriptor` canonical signed creation and the three MLS group classes (`FAMILY`, `DIRECT` two-member set, `SELF_SYNC` single-member owner set) with staged policy predicates in shared `evaluateMembershipDiff` verifier.
- [ ] Implement group sequencer commit builder, canonical `commit_log` hash chain, quorum-signed `SequencerGrant` creation/verification, higher-term fencing, and failover-request messaging that never fabricates terms during partition.
- [ ] Implement MLS state+message/outbox atomic `TX_CommitStagedMls` including the critical rule that successfully decrypted expired or duplicate `AppEnvelope` messages **still commit ratchet state and ciphertext hash ledger** without inserting duplicate/expired UI rows.
- [ ] Implement Lamport/causal logical clocks, `messages` + FTS Paging 3 queries, `replyTo` quotes, plain URL tap-confirm dialog with exact host display and zero auto-fetch, Unicode/16,000-char limits.
- [ ] Implement `outbox` retry on network callbacks with exponential backoff+jitter, Cancel-pending rules, truthful delivery state machine (`QUEUED_LOCAL` → `CACHED_RELAY` → `DELIVERED` → `SEEN`) and X/Y device ack detail.
- [ ] Implement per-chat privacy settings (`read_receipts`, `typing`, disappearing durations) and encrypted MLS control message distribution with loop prevention (settings changes carry version/timestamp signed by authorized participant; direct 1:1 settings negotiate conflict-free or last-signed-setting-wins policy documented).
- [ ] Implement Delete-for-me and best-effort Delete-for-everyone tombstones with explicit UI labels, and deterministic disappearing message expiry scheduler + reboot clock-jump clamp + notification cancellation + FTS purge.
- [ ] Implement Voice Note recording (`MediaCodec`/encoder pipeline → immediate StreamingAead `.svblob` + MLS `VoiceNote` DEK record), in-chat voice player via Media3 stream source with seek and speed controls, audio focus handling, and cancel cleanup.
- [ ] Implement local FTS search UI + storage manager queries and Self-Sync personal preference propagation rules.
- [ ] Implement opt-in `HISTORY_BACKFILL` protocol (source biometric approval, range selection, chunked envelopes, `originalMsgId` dedup and collision check, pause/resume/cancel).

**W4 exit gates:**
- [ ] `TC-MLS-01`–`TC-MLS-19` (Welcome/join, self-echo, DIRECT sequencer, receipt privacy all included), `TC-MSG-01`–`TC-MSG-05` (local portions), and NFR-DUR-03/06 pass including 10,000-envelope chaos tests and new property-table formulas.

### 12.7 W5 — Transports, peer-assisted relays, UnifiedPush & offline sync

- [ ] Implement LAN NSD advertiser/discovery with opaque rotating instance tags (no names/member IDs in TXT) and pinned TLS 1.3 Java NIO sockets with session challenge proofs by cross-certified transport key.
- [ ] Implement `:syncnet` process with low-level WebRTC DataChannel `PeerConnection` worker, IPC flow control, public STUN config, compact push-carried signed endpoint hints, MLS-carried SDP/ICE trickle, and bounded session lifetime/process exit.
- [ ] Implement outer signed `RelayEnvelope` encoder/decoder, rotated `groupTag` mapping table, 72h TTL clamp on receipt, 100 MB global + per-origin quotas, per-origin rate limits, and protection that relay cache eviction never deletes sole unprocessed local inbox copies.
- [ ] Implement sequence reconciliation protocol (`SyncHello` vectors/bitmaps, paged `GetEnvelopes`, persistent interval/range tracking, flush-before-interval-commit).
- [ ] Integrate **before-encrypt commit catch-up rule**: exchange `(groupTag, epoch, lastCommitSeq, lastCommitHash)` in peer session hello; pull missing `commit_log` commits before sending new group application ciphertext; re-sync revoked peers before routing messages around them (closes offline revocation race window).
- [ ] Implement production `push-up`: UP connector registration/endpoint callbacks, encrypted push tuple store, RFC 8188/8291 sender (fixed `rs=3072`), short TTL/Urgency headers, inner signed `PushTicket` + `seen_push_tickets` replay table, burst coalescing (`≤1 push per 2s`), and `Rotate push endpoint` flow.
- [ ] Implement push revocation cleanup (honest peers delete removed device push targets atomically on roster update) and rotation distribution via MLS.
- [ ] Implement notification channels, local `MessagingStyle` post-decrypt notifications, all 3 notification privacy levels, per-chat local mute, lock-screen `PRIVATE`/`SECRET` defaults, immutable PendingIntents, and Strict Mode generic notifications.
- [ ] Implement Offline LocalOnlyHotspot manager, Wi-Fi join QR with `FLAG_SECURE`, manual IP fallback, 15-min idle auto-stop, and `.svsync` USB sync bundle export/import (optional passphrase StreamingAead wrapper + KDF bounds).

**W5 exit gates:**
- [ ] `TC-SYN-01`–`TC-OFF-03`, `TC-SEQ-01`–`TC-SEQ-02` (TTL floor & outbox expiry), `TC-PUSH-01`–`TC-PUSH-05`, and NFR-BAT-02/03/04 pass on multi-phone physical tests including internet-uplink-disconnected drills.

### 12.8 W6 — Networked vaults, storage manager, Media pipeline & backups

- [ ] Wire Family Shared Vault (`FAMILY` scope in Family MLS group) and Personal Vault (`PERSONAL` scope in member Self-Sync group) manifest & DEK distribution with strict scope-vs-channel group validation (personal manifests rejected in family group).
- [ ] Implement new-device active DEK index re-share in bounded chunks (50–100 entries/message) deduplicated by `fileVersionId`, triggered only after device authorization commit.
- [ ] Implement resumable byte-range downloader/upstream server streamer with interval coalescing, `fsync` before interval SQL commit, pause/resume/cancel, SHA-256 verification, and alternate seed fallback after repeated hash mismatches from one peer.
- [ ] Implement explicit Wi-Fi seeding opt-in (`Allow seeding files on Wi-Fi` default off outside hotspot mode) and Wi-Fi-only/threshold auto-download settings for chat attachments.
- [ ] Implement `Save chat attachment to Vault` reference linking (zero duplicate `.svblob` on same device) with correct target scope (`Personal` DEK re-distributed via Self-Sync only).
- [ ] Complete version history UI/restore-older-new-node, conflict branch comparison & resolution, Trash retention config (1–30 days)/restore/tombstone purge and reference-counted orphan GC.
- [ ] Wire Media3 and PDF viewer lifecycle to vault/app lock events so streams/FDs close immediately on lock or Panic Lock; verify encrypted thumbnail cache key includes scope and vault lock clears memory caches.
- [ ] Implement full encrypted backup export (scope selection, Argon2id parameter benchmark bounds, StreamingAead AAD header, record framing + trailer hash, post-write verify pass, reminder notifications) and staged restore (pre-KDF parameter caps, full tag/hash verification before live commit, DEK re-seal to new device public envelope key, stale roster non-override guard).

**W6 exit gates:**
- [ ] `TC-VLT-01`–`TC-VLT-11` (incl. shared blob DEK lookup and audience-expansion consent), `TC-BKP-01`–`TC-BKP-03`, `TC-MSG-05` (networked backfill), and NFR-DUR-04 backpressure tests pass on physical phones.

### 12.9 W7 — Full 1:1 and small mesh calling in `:calls`

- [ ] Implement `:calls` non-exported UID-checked Binder service, `linkToDeath` recovery in main process, IPC message caps (<256 KB transactions), and native WebRTC factory/resource lifecycle manager.
- [ ] Integrate current maintained WebRTC prebuilt (16 KB ELF verified, current Chromium milestone) and verify DTLS-SRTP media path on physical phones.
- [ ] Implement MLS 1:1 call signaling (`callId`, offer/answer/candidates/hangup with sender device matching) and urgent UnifiedPush ring tickets (`TTL 30s`, `Urgency high`) plus caller ring-window FGS lifecycle.
- [ ] Implement self-managed `ConnectionService` / Core-Telecom integration (`MANAGE_OWN_CALLS`, non-PII UUID `PhoneAccountHandle`), `CallStyle` notifications, typed foreground service (`phoneCall|microphone`, adding `camera` only while active) and Android 14+ startup ordering verified on target OS versions.
- [ ] Implement call controls: mute/unmute, speaker/earpiece/Bluetooth routing, hold/resume, camera on/off via actual `stopCapture`/release/reacquire, front/rear camera switch, video→audio-only switch, audio focus/GSM call interruption handling, Wi-Fi↔cellular ICE restart, WebRTC stats quality computation (`Good`/`Fair`/`Poor` from RTT/loss/jitter), and truthful `Direct P2P` vs `Via relay` labels.
- [ ] Implement small mesh calls with signed `CallSession` participant lists (`participantDeviceIds` includes host; cap ≤4 total video, ≤6 total audio), per-peer target-filtered MLS SDP/ICE, `targetDeviceId` filtering, `callSessionId` session isolation, concurrent small call support, per-peer mute state sync, low-rate (≤4 Hz) speaking indicator, `Leave` and host-only `End call for everyone`.
- [ ] Implement local SQLCipher-only `call_history` (individual delete/clear all) and CI assertion proving `CallLog.Calls` never contains SVAKA entries.

**W7 exit gates:**
- [ ] `TC-CALL-01`–`TC-CALL-07`, `TC-IPC-01/02`, and NFR-MEM-02/03 pass across all target family device models.

### 12.10 W8 — Full `Graphite` UI, Security Center, accessibility & offline documentation

- [ ] Implement `Graphite` theme tokens, reusable flat primitives (`FlatPanel`, `HairlineRow`, `SquareButton`, `StatusChip`), zero elevation/blur/gradient enforcement in UI code review, and Paging 3 list bindings.
- [ ] Complete all screens and navigation routes in Section 8.9 (onboarding, genesis setup, unlock, Chats, Conversation, Group Info, Invite Create/Scan/SAS, Vault scopes/folders/item detail/viewers, Family, Device Detail, Security Center, Storage Manager, Settings incl. Lock Modes/Privacy/Backup/Network/About).
- [ ] Implement Security Center live posture dashboard and append-only Security Audit Event Log viewer with acknowledgement badges.
- [ ] Implement user-triggered `Run connectivity check` (NSD, local socket, STUN RTT, last ICE outcome reason) and `Test push wake` (self-RFC 8291 encrypted push round-trip timing) — verify zero automatic background test timers created by these screens.
- [ ] Bundle complete offline plain-language user guide, threat model & feature limitations explanations, lost-phone guide, backup guide, and `THIRD_PARTY_NOTICES` reader screen loading bundled asset offline.
- [ ] Run full TalkBack walkthrough, Accessibility Scanner, 200% font-scale layout test, ≥48dp semantics test on every screen, contrast ratio CI test on theme tokens, and Android Lint `HardcodedText` zero-warning check.

**W8 exit gates:**
- [ ] All 16 `UC-*` use cases executable via UI by a non-technical tester without ADB commands.
- [ ] `TC-CAM-01`, `TC-MEM-BM`, `TC-LOCK-06` (SavedState leak), and NFR-UX-01–07 and NFR-SEC-12–14 pass on release-minified builds.

### 12.11 W9 — System verification, performance/battery tuning & 14-day soak

- [ ] Execute full Section 9 test catalog (`TC-*` all checkboxes) on release-minified builds with fault hooks (`qaRelease`) plus final smoke on unmodified production `release` APK.
- [ ] Run ≥24-hour cumulative host fuzz campaigns via `cargo +nightly-<pinned> fuzz run` against **`svaka-core` library** (pure Rust wire/state-machine parsers — never fuzzing Android `.so` on host or linking `libfuzzer-sys` into APK; `fuzz/` crate excluded from production workspace) plus ASN.1 attestation parser fuzzing; use deterministic `Arbitrary` generators, `-max_len`/`-timeout` flags and dictionaries, triage and fix all crashes, commit minimized regression corpus. Run mutation/negative sanity checks on critical security property oracles and verify `zeroize-audit` local MIR/IR wipe tools and `constant-time-analysis` language-guide bytecode/asm review pass with documented evidence.
- [ ] Execute `FI-01`–`FI-12` crash matrix and ≥10,000 cumulative random kill-crash cycles with automated post-restart invariant checks.
- [ ] Run NFR-PERF, NFR-MEM, NFR-BAT benchmarks on reference Pixel and Samsung (and actual family devices) — tune profiles (Baseline Profiles, R8 rules, `rs`/batch sizes, snapshot/KV strategy, image sample sizes, timer batching, audio codec constraints) until all Target budgets pass.
- [ ] Execute **14-day continuous soak** across ≥4 physical enrolled devices running scripted + organic test traffic (messages, voice notes, vault uploads/downloads, periodic calls, push endpoint rotation drill, offline hotspot session) and confirm NFR-REL-03 metrics (0 ratchet desyncs, 0 crash loops, bounded disk/RSS, no memory leaks across calls).
- [ ] Execute GMS-disabled and no-Google-services environment tests (`NFR-PRV-05`).

**W9 exit gate:**
- [ ] Zero open S1/S2 defects; all NFR Must items green; NFR Target budgets met and recorded in verification report.

### 12.12 W10 — External audit, remediation & v1.0.0 release cut

- [ ] Freeze release candidate commit hash and run full release build + sign with candidate signing cert; hand exact commit hash, reproducible build instructions, and design/productmap documentation to external auditor under signed NDA.
- [ ] Support auditor questions and provide additional test fixtures on request; record all findings in defect tracker with severity mapping.
- [ ] Remediate all Critical, High, and security-invariant Medium findings; re-run affected Section 9 regression suites and crash/fuzz suites; obtain auditor written verification of fixes (and re-run brief audit check if code changes touch crypto/state logic).
- [ ] Perform final release build via Section 10.1 Stages R1–R7 producing:
  - [ ] `svaka-1.0.0-arm64-v8a-release.apk` (and only other ABI APKs required by family inventory) with `versionName="1.0.0"`, `versionCode=1`, production `applicationId`, `debuggable=false`.
  - [ ] `SHA256SUMS.txt` + signature, `RELEASE_METADATA.json`, `sbom-android.cdx.json`, `sbom-rust.cdx.json`.
  - [ ] `THIRD_PARTY_NOTICES.txt` (identical to bundled asset), and `mpl-sources/` exact unmodified `.crate` archives with verified SHA-256.
  - [ ] Private archive (`mapping.txt`, native symbols, build env manifest) encrypted and stored with offline backups.
- [ ] Execute full **Master v1.0.0 Acceptance Dress Rehearsal** (Section 9 UAT script covering UC-01–UC-16 end-to-end on fresh physical QA phones) and obtain sign-off from maintainer + family admins.
- [ ] Distribute APKs + `SHA256SUMS.txt` via trusted direct channel (or physical USB handoff), share release cert SHA-256 via second independent channel, and guide each family device through production installation and in-person QR/SAS enrollment per Section 10.5 runbook.

### 12.13 Requirements Traceability Matrix (RTM)

Maps every functional group to use cases, LLD sections, test suites, and governing NFRs. All rows must be verified complete at release.

| FR group | Use cases | Primary LLD / design sections | Test IDs | Governing NFR groups |
|---|---|---|---|---|
| FF-01 Genesis | UC-01 | 6.2 Domain, 8.4 `family_meta`, 8.3 domain tags, 8.5 `TX_CommitEnrollment` | TC-ENR-14 (partial), UAT genesis | SEC, PRV, LIC |
| FF-02 QR enrollment | UC-02 | 8.3.2–8.3.4 `QrInvite`/HMAC/SAS, 8.5 Enrollment TX, 8.6 Stage policy | TC-ENR-01–14 | SEC, PRV, PERF |
| FF-03 Unlock & lock modes | UC-10, UC-13 | 8.5 Keys, 8.6 Algorithm F/I, 6.3.2 Lock FSM, `group_states` Strict staging | TC-LOCK-01–05 | SEC, MEM, DUR |
| FF-04 Profiles & safety | UC-02, UC-15 | `members`/`devices`/`safety_verifications` DDL, Member Safety Number formula | TC-GOV-05, UAT safety | SEC, PRV, UX |
| FF-05 Co-admins & recovery | UC-14, UC-15 | 8.1.2 Roster API, 8.3 `role-delegation` domain tag, Quorum grant rules, 8.3 backup key design | TC-GOV-01–04 | SEC, LIC, UX |
| FF-06 Multi-device & revocation | UC-09 | 6.3.1 Invite FSM, 8.5 `TX_RevokeDevice`, 12.7 before-encrypt commit catch-up rule | UAT revoke/remove, UC-09 tests | SEC, DUR |
| FF-07 Group & 1:1 chat | UC-03 | 7.3B group classes, 8.3.6 `AppEnvelope`, Paging 3 UI | TC-MLS-01/02/12–15, NFR-PERF-02 | PERF, MEM, UX |
| FF-08 Outbox & delivery states | UC-03, UC-04 | 6.3.3 Delivery FSM, `outbox` DDL, 8.6 reconciliation + `origin_seq_floors` | TC-SYN-01–04, TC-SEQ-01–02 | DUR, BAT, UX |
| FF-09 Delete & disappearing | UC-15 | `expires_at_ms` DDL, Algorithm H timers, `TX_UnlinkMessage` | TC-MSG-01–03 | DUR, SEC, UX |
| FF-10 Voice notes | UC-03 | Media3 DataSource, `VoiceNote` `AppEnvelope.kind=4`, `.svblob` pipeline | Voice note UAT + TC-VLT stream tests | MEM, BAT, SEC |
| FF-11 Chat files & media | UC-03, UC-06 | `blobs`/`partial_blob_intervals` DDL, Algorithm G intervals, AAD rules | TC-VLT-01–03/10 | MEM, DUR, STOR |
| FF-12 Shared & Personal vault | UC-05, UC-06 | 3 `FF-12` (incl. audience-expansion rule), 8.3.10 blob model, 8.4 `vault_manifests`/`sealed_dek_envelopes` DDL (`blob_id` PK), 8.6 Algorithms F/G | TC-LOCK-01, TC-VLT-01–11 | SEC, PRV, DUR |
| FF-13 Self-Sync group | UC-15 | 7.3B Self-Sync policy predicate, Self-Sync `conversation` partial unique index | TC-MLS-03, TC-VLT-05 | SEC, PRV |
| FF-14 Search, backfill & storage | UC-15 | FTS DDL + manual transaction sync, backfill `kind=8` dedup, ref-count GC | TC-MSG-04/05, NFR-PERF-08 | PERF, STOR, SEC |
| FF-15 Privacy & notifications | UC-15 | 8.9 Notification channels table, `notif_privacy` column, immutable PendingIntent | Privacy UAT + TC-LOCK-02 | PRV, UX, SEC |
| FF-16 Backups & restore | UC-11 | 8.3.10 `.svbackup` format & KDF bounds, staged restore rules | TC-BKP-01–03 | SEC, DUR, OFF |
| FF-17 Hotspot & USB bundles | UC-12 | `.svsync` format, LocalOnlyHotspot + NSD/手动 IP fallback, 8.6 dedup | TC-OFF-01–03 | OFF, BAT, SEC |
| FF-18 Panic lock & wipe | UC-13 | 6.3.2 `PANIC_LOCKING` FSM, Key alias deletion order | TC-LOCK-04/05, TC-BKP-04/05 | SEC, UX |
| FF-19 Calls (1:1 + mesh) | UC-07, UC-08 | 8.10 Call FSM/media profiles, 8.7 `ICallProcess` AIDL, Algorithm J mesh admission | TC-CALL-01–07, TC-IPC-01/02 | MEM, BAT, SEC |
| FF-20 Security Center & diagnostics | UC-01, UC-13, UC-15 | `security_events` DDL, self-push `SELF_TEST` kind, NSD/STUN diagnostic methods | Diagnostics UAT + NFR-PRV-03 | UX, PRV, SEC |

---

## 13. Risk Register & Mitigations

Risk register table (reference) — review actions below are checkboxes.

| Risk ID | Risk | Likelihood | Impact | Mitigation | Contingency / fallback |
|---|---|---|---|---|---|
| R-01 | Custom JNI staged state & Room transaction mismatch after crash | Medium | Critical | Single-thread MLS executor, Rust staged KV overlay, CAS `storageVersion`, single Room TX, 10,000+ `kill -9` fault tests in W1B before feature freeze | Controlled single-leaf re-key (Remove+Add fresh KeyPackage on same device) + backfill from peer/backup (`IR-05`) |
| R-02 | P2P commit fork during simultaneous admin actions or partition | Medium | High | Quorum-signed `SequencerGrant` higher terms (no self-fabricated terms on timeout), hash-chained `commit_log`, staged chain verify | Application messages keep flowing in current epoch; membership changes queue until valid grant syncs (`Algorithm B`) |
| R-03 | KeyPackage reuse across concurrent Adds | Medium | High | Sequencer-only SQL pool allocation, atomic delete inside outer Add commit TX, expiry/replenishment, explicit last-resort rotation | Online direct fetch from target device when online; pool size alarms in Security Center |
| R-04 | Hard CGNAT/symmetric NAT blocks direct P2P and calls without TURN | Medium–High | High UX | Public STUN + peer-assisted relays for messages + offline hotspot/USB for outages; optional user-configured TURN URLs for calls | Honest UI `Unreachable on this network — queued`; documented optional user TURN setup guide |
| R-05 | Public ntfy rate limits, downtime, or peer direct POST restrictions | Medium | High | Fixed small body 3,158B with `TTL`, coalesced wakes, configurable ntfy base URLs, standard UP multi-distributor support | WorkManager 15–60 min reconciliation, on-foreground sync, manual Sync Now, LAN sync unaffected |
| R-06 | Push subscription capability leak leads to wake spam | Low–Med | Medium | Tuple stored only in SQLCipher and shared over MLS/TLS only, inner origin-signed tickets + `seen_push_tickets` replay table, short burst windows | `Rotate push endpoint` re-registration and push-target cleanup (`IR-03`) |
| R-07 | Malicious relay cache flooding / battery drain by compromised family peer | Medium | Medium | Outer transport signature verified pre-storage, active member check, 72h TTL clamp, 100 MB global + per-origin quotas, no-ack backpressure | Revoke compromised device removes push and transport acceptance |
| R-08 | OpenMLS snapshot or KV serialization overhead at 40 leaves hurts battery/latency | Medium | Medium | Benchmark full snapshot vs staged KV delta in W1B; bounded `maximum_past_epochs`; background coroutine execution off main thread | Batch persistence only on state transition commits where OpenMLS allows, with message ratchet durability rules verified |
| R-09 | Biometric invalidation or admin device loss locks out vault/governance | Medium | High | Passphrase-wrapped envelope key copy + Argon2id recovery; ≥2 admin devices recommended incl. offline powered-off backup admin; offline Family Recovery Kit | Passphrase recovery flow + visible quorum-anchored Admin Succession (`IR-02`, `UC-14`) |
| R-10 | Transitive dependency update introduces GPL or breaks MPL-2.0 terms | Medium | High (legal) | Lockfiles + CI `cargo-deny` & Gradle license gates + upstream `.crate` SHA-256 unmodified verifier + automated release source bundle gate | Build pipeline refuses release until license tree or MPL source bundle corrected |
| R-11 | Native `.so` 16 KB misalignment on Android 15+/16 KB devices | Medium | High | Rust `-Wl,-z,max-page-size=16384`, verify SQLCipher and WebRTC prebuilt ELF alignment in CI before choosing pinned version | Block release until prebuilt replaced/rebuilt with correct linker flags |
| R-12 | WebRTC native library bloats idle RAM/APK or carries stale media CVEs | Medium | Med–High | Isolated `:calls` and `:syncnet` processes that exit; per-ABI splits; current `webrtc-sdk` milestone pinned and reviewed monthly | Emergency WebRTC prebuilt milestone update patch pipeline (Section 11.2 SLA) |
| R-13 | PDF/video viewer library leaks plaintext temp cache | Medium | Med–High | Custom Media3 decrypting `DataSource` (disk cache disabled), PDF via `memfd` RAM FD / verified callback loader, filesystem snapshot-diff tests in CI | Disable external PDF open feature path if any fallback writes persistent cache; keep internal verified-only viewer |
| R-14 | Offline revocation race (un-synced peers exchanging old-epoch messages with revoked device) | Medium | High | Before-encrypt commit catch-up handshake (`lastCommitSeq` exchange + pull missing commits before new encryption) + immediate revocation gossip priority | UI warns admin until revocation observed delivered to majority of family devices; document remaining disconnected-clique window honestly |
| R-15 | Quorum deadlock if critical action requires 2 admins and one admin loses phone | Medium | High | Explicit quorum configuration guidance: routine actions 1 admin, critical actions `min(2, activeAdmins)` with offline backup admin phone + Recovery Kit fallback path | Recovery Kit visible succession path + documented policy change procedure with remaining governance signatures |
| R-16 | Non-technical family member approves phishing invite or ignores SAS | Low–Med | High | Explicit `NEW FAMILY MEMBER` vs `ADD SECOND PHONE TO: MOM` banners, target device count shown, mandatory non-auto SAS match, in-person verification instructions | Security Center key-change banners + easy `Revoke this device` with plain-language walkthrough |

- [ ] Review and re-score this risk register at the end of W1 (proof results), W4 (MLS integration), W7 (calling integration), and W9 (audit readiness).
- [ ] Record owner and verification evidence link/file reference next to each risk before moving from W1 into full feature build.

---

## 14. Parameters Locked in Workstream W0

All items below are **W0 decision checkboxes** — mark `[X]` once decided and fill in chosen value in the notes column/comment. Defaults shown are recommended starting values unless benchmark proves otherwise.

- [x] **`applicationId` (production package name):** `com.svaka.messenger` (locked). Dev/debug builds use suffix `.dev`; QA release uses `.qa`.
- [x] **`minSdk` and `targetSdk`:** `minSdk 30`, `targetSdk 35`, `compileSdk 35` (locked; API 30+ enables `memfd` and platform TLS 1.3 features).
- [x] **Wire encoding:** canonical CBOR (RFC 8949 §4.2 core deterministic encoding) locked, with strict duplicate-key/ordering rejection and canonical re-encode check on decode. Deterministic Protobuf rejected (ADR 0001).
- [x] **OpenMLS version & provider:** OpenMLS `=0.10.0` with `RustCrypto` (`openmls_rust_crypto`) provider, locked after W1 Proof A Cargo tree, MPL list, binary size, and speed measurements.
- [x] **MLS ciphersuite:** `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (IANA RFC 9420 value `0x0001`) locked for v1.0.0.
- [ ] **MLS `maximum_past_epochs`:** default starting value `10` epochs — adjust based on delayed relay window measurements (bounded ≥5, ≤20 recommended).
- [x] **KeyPackage pool targets (implemented defaults):** standard pool `40` (range 30–50), low-water replenish threshold `10`, ordinary expiry `30 days`, last-resort expiry `7 days` with max `5` uses per requesting device per hour and rotation on use (see `KeyPackagePoolPolicy`).
- [ ] **Sequencer quorum policy defaults:** routine admin actions `1` active admin; critical governance actions `min(2, activeAdminMemberCount)`; group `SequencerGrant` quorum `min(2, activeAdminMemberCount)` (unless ≥3 admins and family chooses higher threshold).
- [ ] **Lock mode & auto-lock defaults:** default `Standard Mode`, vault auto-lock `2 minutes` background/inactivity, lock-on-background `30 seconds` grace (or immediate per setting); Strict Mode opt-in per user.
- [ ] **Relay and staging quotas:** default relay cache global cap `100 MB`, per-origin hourly envelope rate limit calibrated from soak tests (start e.g. `20 MB/hour` and burst `500 envelopes/min`), relay TTL cap `72 hours`; Strict staging cap `50 MB`; minimum free storage floor before writes `256 MB`.
- [ ] **Auto-download defaults:** Wi-Fi auto-download of images ≤`2 MB`, manual download default on cellular and for files >`5 MB`; external file seeding default `off` outside explicit offline hotspot session.
- [ ] **Trash retention & disappearing options:** Trash default retention `7 days` (options 1/7/14/30 days); disappearing options fixed `{Off, 5m, 1h, 24h, 7d}`.
- [ ] **Media codec & video constraints:** baseline voice-note codec AAC-LC via MediaCodec (verify OEM playback decode) with fixed sample rate/bitrate profile (e.g., 44.1 kHz or 48 kHz mono, 64–96 kbps); 1:1 video default 720p Wi-Fi / 540p cellular, mesh 3–4 video participants default 360p with simulcast disabled.
- [ ] **Network defaults:** list of public STUN URLs (≥2 reputable providers for resilience), default no TURN (user-supplied only), default ntfy base URL (user-selectable on first push setup, default well-known `https://ntfy.sh` with terms notice), WorkManager flexible fallback interval `30 minutes` (user adjustable 15/30/60).
- [x] **Release APK size hard budget:** ≤60 MB for `arm64-v8a` APK including WebRTC (measured 22.74 MB at the 2027-01-01 checkpoint; enforced in release pipeline R5).
- [x] **PDF rendering component:** Android `PdfRenderer` over `memfd` (API 30+; `minSdk` is 30, so no fallback is needed for v1.0.0) — locked (ADR 0001).
- [x] **Baseline HMAC/signatures:** software transport key = **Ed25519** (fixed 64-byte signatures, cross-certified by P-256 ECDSA Keystore device key); Keystore root signatures = **ECDSA P-256 with SHA-256, low-S normalized, raw fixed 64B `r||s` encoding** on wire.

---

## 15. Non-Negotiable Invariants & Definition of Done

### 15.1 Security and release invariants (every item must be `[X]` verified)

- [ ] **Single-release rule:** Only one production version (`1.0.0`, `versionCode=1`) has been given to family; zero `0.x`/`.dev` builds installed on production family phones holding real secrets.
- [ ] **Closed-source runtime:** App Kotlin code and Rust bridge source remain proprietary; no source code published to public repositories.
- [ ] **No copyleft contamination:** Zero GPL/LGPL/AGPL/SSPL transitive dependencies in release APK or Rust `.so` link closure.
- [ ] **MPL-2.0 compliance complete:** All `hpke-rs*` MPL crates unmodified (SHA-256 verified against upstream archives), `THIRD_PARTY_NOTICES` bundled in APK and release folder, exact unmodified `.crate` source archives included in release package.
- [ ] **Zero embedded secrets:** No Firebase service-account credentials, global VAPID private key, family master private key, recovery kit private key, or production signing keystore password embedded anywhere in APK or repository.
- [ ] **Hardware key non-exportability:** Device Root Keys and Biometric Vault AES Keys non-exportable in Android Keystore (`getEncoded()==null` verified on all device types).
- [ ] **Biometric hardware binding:** Every vault private key unwrap goes through `BiometricPrompt.CryptoObject(Cipher)` with `BIOMETRIC_STRONG` — zero callback-only unlock paths.
- [ ] **Recovery paths verified:** Passphrase recovery after biometric invalidation tested on hardware; Family Recovery Kit admin succession drill tested and visible on all member devices.
- [ ] **Enrollment policy enforced:** Invite signatures, ≤5-min expiry check (`expiry-issuedAt ≤ 300`), `inviteSecret` proof, attestation verification, `SignedKeyPackage` cross-binding, and ≥48-bit SAS all required; nonce burn on mismatch; single SQL transaction commit.
- [ ] **One leaf per device:** No MLS state cloning across devices; each phone runs its own MLS leaf; Self-Sync groups contain leaves of only their owner `memberId`.
- [ ] **Staged atomic persistence:** Every MLS state change executes on staged overlay and commits to SQLCipher in one CAS transaction alongside outbox/messages/FTS/ciphertext-hash ledger; Rust cache updates only after SQL commit; successfully decrypted expired/duplicate app payloads still commit ratchet state.
- [ ] **KeyPackage single-use integrity:** Regular KeyPackages allocated only by group sequencer and consumed in same SQL transaction as Add commit; last-resort packages tracked, rate-limited, and rotated on use.
- [ ] **Commit chain & epoch fencing:** Sequencer `term` only advances via valid grant per quorum policy (never fabricated on timeout alone); commit chain `commitSeq`/`previousCommitHash` verified; before-encrypt commit catch-up rule active for offline revocation safety.
- [ ] **Vault crypto hygiene:** Fresh random 256-bit DEK per file version with Tink `StreamingAead` + bound AAD; DEKs delivered inside MLS application messages (not MLS Exporter); locked-vault intake persists only public-key sealed DEKs (zero raw DEK on disk).
- [ ] **Zero persistent plaintext media:** No plaintext temp files on disk/external storage for images, video, audio, voice notes, or PDFs; immutable blobs verified by length + SHA-256 and managed by transactional reference counting.
- [x] **Backups and restores atomic:** Backups Argon2id + StreamingAead authenticated; restore checks KDF bounds pre-KDF and verifies full stream/tag/trailer in staging before touching live DB; restored roster never overrides live revocations. *(Evidenced 2027-01-01: `BackupServiceTest` roundtrip + wrong-passphrase-leaves-DB-unchanged; `ROSTER_SNAPSHOT` records are counted but deliberately never applied. DEK re-seal to a new device envelope on restore remains open under §12.8 W6.)*
- [ ] **MLS state verified on deleted/expired media:** Blob GC never deletes any blob referenced by a non-deleted message or vault version or an active download.
- [ ] **Transport encryption & pinning:** Inner MLS E2EE on all messages and WebRTC SDP/DTLS fingerprints; LAN TLS 1.3 SPKI pinned to roster/QR keys; cleartext traffic disabled; release network config does not trust user-added CAs.
- [ ] **Push privacy & replay safety:** Push bodies RFC 8291 `aes128gcm` fixed `rs=3072` (3,158B total); zero message text/names/filenames in push; inner origin-signed tickets verified with `seen_push_tickets` replay table; short TTLs; peer endpoint rotation and revocation cleanup working.
- [ ] **Process & IPC isolation:** WebRTC absent from idle main process; `:calls` and `:syncnet` non-exported with own-UID checks; `:calls` never writes to Android system `CallLog` and never opens Room/SQLCipher directly.
- [ ] **Truthful UI & privacy defaults:** Delivery labels never claim recipient delivery for locally queued or relay-only cached envelopes; read receipts and typing off by default; notification lock-screen content private by default; zero automatic URL preview fetches.
- [ ] **Zero background battery abuse:** Zero short-interval heartbeats, zero idle app sockets/wakelocks, WorkManager interval ≥15 min (default 30 min flexible), user-triggered diagnostics never schedule background polling loops.
- [ ] **Welcome/Commit join integrity:** Commit artifacts route only to existing pre-commit members and Welcome only to added target devices; new groups join exclusively via atomic `TX_JoinFromWelcome` (`storage_version=1`, `ConversationDescriptor` verified in advance, `group_states` row never overwritten on duplicate Welcome).
- [ ] **Self-commit merge & echo dedup:** Local committer merges `PendingCommit` exactly once in `commitStaged` and records its own commit/ciphertext hash in `commit_log` and `processed_mls_ciphertext_hashes` inside the same SQL transaction so relay echoes never double-apply commits.
- [ ] **Receipt privacy & audience-expansion consent:** Family group read/delivery `RECEIPT` bodies are encrypted inside `DIRECT(senderMemberId, recipientMemberId)` MLS groups — never exposed to unrelated family members; DEKs are never distributed from a private/Personal scope into Family Vault without explicit audience-expansion consent + biometric confirmation.
- [ ] **Canonical blob DEK identity & ciphertext size:** `sealed_dek_envelopes` is keyed by `blob_id` (no cascading FK to `vault_manifests`) with exact file `aad_bytes`; byte-range transfers use ciphertext byte length (`cipherSizeBytes`) and verify ciphertext SHA-256; DEK rows purged only with their `blobs` row in same GC transaction.
- [ ] **Sequence floor & outbox retention bounds:** `origin_seq_floors` prevents infinite re-requests of TTL-evicted sequences during reconciliation, and sender outbox has a hard retention limit with visible expiry notice rather than silent infinite queueing.
- [ ] **No secrets in OS Bundles or non-constant-time MAC compares:** No passphrases, DEKs, SAS words, or plaintext message bodies in `rememberSaveable`/`SavedStateHandle`/saved Bundles; all MAC/HMAC comparisons use `MessageDigest.isEqual` or `subtle::ct_eq`.
- [ ] **Cancellation-safe synchronous MLS execution:** All `MlsEngine` calls and Room blocking `runInTransaction` MLS writes run on single `mlsDispatcher` thread without suspension points between SQL commit and Rust `commitStaged`; `finally` aborts staged tokens only if `sqlCommitted == false`; `CancellationException` always rethrown.
- [ ] **JNI and native symbol hardening:** Raw `external` JNI methods are `private` behind validating Kotlin wrappers with `@Keep` and R8 rules; non-pinning byte-array copies only; `ExceptionCheck` respected; no cached `JNIEnv`/`JObject` statics; no raw pointers as handles; no file paths across JNI; CI verifies `.so` dynamic symbol table exports only intended `Java_*` entry points.

### 15.2 Master Version 1.0.0 Definition of Done (single release gate)

All boxes below must be `[X]` before first family installation:

- [ ] **Feature completeness:** All 20 functional requirement groups `FF-01`–`FF-20` implemented and verified on physical devices (all Section 3 FF acceptance items and Section 2.3 use cases (`UC-01`–`UC-16`) and Section 9 UAT/acceptance tests pass).
- [ ] **Non-functional completeness:** Every NFR category (`SEC`, `PRV`, `LIC`, `PERF`, `MEM`, `BAT`, `DUR`, `OFF`, `STOR`, `UX`, `MAIN`, `REL`) passes its Must criteria and Target budgets on reference physical devices.
- [ ] **Test suites green:** 100% unit, property, integration, fault-injection, fuzz-corpus regression, R8 release-mode instrumentation, and OEM matrix tests pass on frozen release candidate code.
- [ ] **Skill-reviewed protocol edge tests green:** `TC-MLS-16`–`TC-MLS-19` (Welcome join, self-commit echo, `DIRECT` sequencer, receipt privacy), `TC-SEQ-01/02` (TTL floors & outbox expiry), `TC-LOCK-06` (SavedState leak), `TC-VLT-11` (shared blob DEK & audience consent), `TC-ENC-01/02` (P1363/low-S and constant-time MAC compare), `TC-CAM-01` (ImageProxy close leak), and `TC-MEM-BM` (bitmap cache eviction under FGS) all pass and CI uses parsed `am instrument` status codes + non-zero test-count check (Section 9.7).
- [ ] **Fuzz & crash campaigns complete:** ≥24h cumulative fuzz run on target parsers with all findings fixed and ≥10,000 crash-injection cycles with zero state divergence.
- [ ] **14-day soak passed:** ≥4 physical devices completed 14 days continuous soak with zero ratchet desync, zero unrecovered crash loops, and bounded memory/storage growth.
- [ ] **External security audit closed:** Independent NDA audit completed on exact release commit hash; all Critical, High, and security-invariant Medium findings fixed and verified by auditor.
- [ ] **UAT signed off:** Non-technical QA testers completed all 16 `UC` scripts on isolated QA devices following only in-app UI and guide, with sign-off recorded.
- [ ] **Release artifacts verified independently:** Clean-machine verification confirms apksigner certificate SHA-256 matches pinned value, `SHA256SUMS.txt` matches all artifacts, SBOMs present, `THIRD_PARTY_NOTICES` matches bundled copy, and `mpl-sources/` exact unmodified archives present.
- [ ] **Private recovery & signing backups verified:** Offline release keystore backed up and test-restored; R8 mapping and native symbol archives encrypted and backed up; Family Recovery Kit runbook and incident response playbooks available offline to family admins.
- [ ] **Final installation dry run passed:** Fresh physical phones installed signed `1.0.0` release APKs via Section 10.5 runbook, completed genesis and in-person QR/SAS enrollment, and passed `Test push wake` and sample chat/vault/call before wider family rollout on the same release APK (same binary, immediate operational checklist — not a separate product version).

---

## 16. Glossary & Acronyms

| Term | Meaning in this specification |
|---|---|
| **AAD** | Additional Authenticated Data — context bytes authenticated by AEAD so ciphertext cannot be moved to another record/file |
| **ADK / Keystore** | Android Keystore — hardware/TEE-backed key storage API where private keys can be marked non-exportable |
| **AS (MLS)** | Authentication Service — role binding credentials to identities. Here: local signed roster + attestation + SAS policy |
| **CAS** | Compare-And-Swap — conditional `UPDATE ... WHERE version = expected` atomic state update |
| **CBOR / Protobuf** | Compact binary serialization formats; canonical encoding required for signed bytes |
| **CGNAT** | Carrier-Grade NAT — ISP-level NAT making direct inbound peer connections harder than home NAT |
| **Coil** | Kotlin image loading library; if used, plaintext disk caching disabled for decrypted vault content |
| **DEK** | Data Encryption Key — random per-file-version key encrypting one `.svblob` |
| **Doze** | Android power-saving mode deferring background network and jobs when device idle |
| **DS (MLS)** | Delivery Service — role routing KeyPackages/messages/commits. Here: P2P transport + sequencer + family relay caches + push hints |
| **DTLS-SRTP** | Secure RTP media transport keyed by DTLS handshake; WebRTC encrypts media this way |
| **E2EE** | End-to-End Encryption — only endpoints can decrypt plaintext, intermediaries only relay ciphertext |
| **ExoPlayer (Media3)** | Android media player library supporting custom `DataSource` streams |
| **FGS** | Foreground Service — user-visible Android background execution with persistent notification, required for ongoing calls |
| **FS / PCS** | Forward Secrecy (past keys/messages stay protected if current key state is later compromised) / Post-Compromise Security (security of future messages heals after compromise once the ratchet advances) |
| **GMS** | Google Mobile Services (Play Services, FCM, etc.) — app works without GMS |
| **HPKE** | Hybrid Public Key Encryption (RFC 9180) — Tink `HybridEncrypt`/`HybridDecrypt` primitive family |
| **JNI / NDK** | Java Native Interface / Android Native Development Kit — boundary between Kotlin/JVM and Rust `.so` |
| **KEK** | Key Encryption Key — key used to wrap/encrypt other keys (e.g., Keystore AES key wrapping DB key) |
| **KeyPackage (MLS)** | Public pre-published bundle allowing an existing group to Add a device via Welcome; single-use by default |
| **KDF / HKDF / Argon2id** | Key derivation functions — HKDF-SHA-256 for protocol keys, Argon2id memory-hard KDF for user passphrases |
| **LMK / OOM** | Android Low Memory Killer / Out-Of-Memory — process killed when memory pressure or allocation exceeds limits |
| **LWW** | Last-Writer-Wins — intentionally **not** used for vault edits (conflict branches preserved instead) |
| **MLS / OpenMLS** | Messaging Layer Security RFC 9420 group E2EE protocol / audited MIT Rust implementation |
| **MPL-2.0** | Mozilla Public License 2.0 — weak file-level copyleft; allows proprietary larger works with unmodified source obligations |
| **NDK / StrongBox / TEE** | Native Development Kit / tamper-resistant secure element StrongBox / Trusted Execution Environment security levels |
| **NSD** | Android Network Service Discovery (mDNS/DNS-SD) — local Wi-Fi device discovery without internet |
| **ntfy** | Open-source push notification service; ntfy Android app acts as UnifiedPush distributor |
| **Paging 3** | AndroidX library loading DB query pages incrementally for Compose Lazy lists |
| **PCS / Ratchet** | MLS key-schedule progression advancing epochs and per-message secrets; compromised state heals after commit |
| **PoP** | Proof of Possession — cryptographic signature proving control of private key corresponding to public key |
| **PRF / PRK / IKM** | Pseudorandom function / pseudorandom key / input keying material in HKDF terminology |
| **PSK** | Pre-Shared Key — here random 32B `inviteSecret` exchanged inside QR for bootstrap authentication |
| **R8** | Android code shrinker/obfuscator/optimizer — minification enabled in release builds |
| **RTM** | Requirements Traceability Matrix — maps requirements ↔ use cases ↔ design ↔ tests |
| **SAS** | Short Authentication String — 6 words (48 bits) compared by humans to detect enrollment MITM |
| **SAF** | Storage Access Framework (`OpenDocument`/`CreateDocument`/`OpenDocumentTree`) — user-mediated file access without broad storage permissions |
| **SBOM** | Software Bill of Materials (CycloneDX) listing exact component versions |
| **SDLC** | Software Development Life Cycle — planning, requirements, analysis, design, implementation, testing, deployment, maintenance |
| **SPKI** | SubjectPublicKeyInfo — public key fingerprint pinned for TLS peer authentication |
| **SQLCipher** | AES-256 encrypted SQLite database library (`net.zetetic:sqlcipher-android`) |
| **STRIDE** | Threat modeling categories: Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege |
| **STUN / TURN / ICE** | NAT session traversal protocols — ICE selects connectivity candidates, STUN discovers reflexive address, TURN relays packets when direct fails |
| **Tink** | Google cryptographic library (`tink-android`) providing high-level misuse-resistant AEAD/StreamingAead/Hybrid primitives |
| **TLS 1.3 / WSS / HTTPS** | Transport encryption protocols — HTTPS used for push POST to ntfy |
| **UAT** | User Acceptance Testing — real user flow verification on isolated QA devices before single production release |
| **UDF / MVVM** | Unidirectional Data Flow / Model-View-ViewModel — UI architecture pattern used in Compose app |
| **UnifiedPush (UP)** | Open standard/protocol for push delivery on Android via pluggable distributor apps without Google FCM |
| **UUI / UUID** | Universally Unique Identifier (128-bit random) used for message/file/session IDs |
| **WAL** | Write-Ahead Logging SQLite journal mode — used with `synchronous=FULL` for transactional durability |
| **WebRTC** | Open-source real-time communication stack providing `PeerConnection`, ICE, DTLS-SRTP media and SCTP DataChannels |
| **P1363** | IEEE P1363 fixed-length ECDSA signature encoding (`r` and `s` each 32-byte big-endian) as opposed to variable-length ASN.1 DER |
| **memfd** | Linux anonymous in-memory file descriptor (`memfd_create`) backed by RAM/tmpfs rather than persistent flash storage — used for seekable `PdfRenderer` input without plaintext disk files |
| **PSS** | Proportional Set Size — Android memory metric (`dumpsys meminfo`) attributing shared pages proportionally across processes; measured in KiB and reported in binary MiB (`KiB/1024`) |
| **WorkManager** | AndroidX deferrable background work API — minimum periodic interval 15 minutes, Doze-inexact |

---

## 17. Technical References

Technical normative and platform sources:

- [ ] **MLS & OpenMLS**
  - [ ] RFC 9420 — Messaging Layer Security: https://www.rfc-editor.org/rfc/rfc9420 (§8.5 Exporters, §10 Key Packages, §16.8 KeyPackage Reuse, epoch authenticator)
  - [ ] RFC 9750 — MLS Architecture: https://www.rfc-editor.org/info/rfc9750 (Authentication Service vs Delivery Service, compromise models, multi-device clients)
  - [ ] OpenMLS docs/book: https://openmls.tech and https://book.openmls.tech
  - [ ] OpenMLS repository: https://github.com/openmls/openmls
  - [ ] OpenMLS crates metadata: https://crates.io/crates/openmls and https://docs.rs/openmls_rust_crypto
  - [ ] `hpke-rs` license (MPL-2.0): https://crates.io/crates/hpke-rs
  - [ ] Rust `jni` crate: https://crates.io/crates/jni
  - [ ] SFrame RFC 9605 (context on why 10+ group video needs SFU and is out of Option B scope): https://www.rfc-editor.org/rfc/rfc9605
- [ ] **Canonical encoding & crypto primitives**
  - [ ] CBOR RFC 8949 (Canonical CBOR §4.2): https://www.rfc-editor.org/rfc/rfc8949
  - [ ] HKDF RFC 5869: https://www.rfc-editor.org/rfc/rfc5869
  - [ ] NIST FIPS 180-4 SHA / FIPS 197 AES / NIST SP 800-38D GCM: https://csrc.nist.gov
  - [ ] Google Tink docs (`StreamingAead`, `HybridEncrypt`/`HybridDecrypt`, supported key types): https://developers.google.com/tink
- [ ] **UnifiedPush, ntfy & Web Push**
  - [ ] UnifiedPush official docs & definitions: https://unifiedpush.org and https://unifiedpush.org/developers/spec/definitions/
  - [ ] UnifiedPush RFC 8291 encryption note (2025): https://unifiedpush.org/news/20250513_push_security_privacy/
  - [ ] UnifiedPush Android connector (Apache-2.0) docs & Maven: https://unifiedpush.org/kdoc/connector/index.html and https://central.sonatype.com/artifact/org.unifiedpush.android/connector
  - [ ] ntfy UnifiedPush distributor & config (`up*` topics): https://unifiedpush.org/users/distributors/ntfy and https://docs.ntfy.sh/config/
  - [ ] RFC 8291 — Web Push Message Encryption (§3.3–§3.4 HKDF formulas, §4 single record, Appendix A test vector): https://www.rfc-editor.org/rfc/rfc8291
  - [ ] RFC 8188 — `aes128gcm` HTTP Content Coding (§2 record delimiter & padding rules, §2.1 header): https://www.rfc-editor.org/rfc/rfc8188
  - [ ] RFC 8292 — VAPID (optional per-install keys only): https://www.rfc-editor.org/rfc/rfc8292
- [ ] **Android Security, Keystore, Biometrics, Calls & Background Work**
  - [ ] Unique identifiers best practices: https://developer.android.com/identity/user-data-ids
  - [ ] `ANDROID_ID` reference: https://developer.android.com/reference/android/provider/Settings.Secure.html#ANDROID_ID
  - [ ] Key attestation verification (roots, revocation CRLs, security levels, boot state): https://developer.android.com/privacy-and-security/security-key-attestation
  - [ ] AndroidX `BiometricPrompt` & `CryptoObject`: https://developer.android.com/reference/androidx/biometric/BiometricPrompt and https://developer.android.com/reference/androidx/biometric/BiometricPrompt.CryptoObject
  - [ ] Foreground service types (`microphone`, `camera`, `phoneCall`): https://developer.android.com/develop/background-work/services/fgs/service-types
  - [ ] Self-managed `ConnectionService` / Telecom: https://developer.android.com/reference/android/telecom/ConnectionService
  - [ ] Background message delivery & Doze: https://developer.android.com/social-and-messaging/guides/communication/receiving-messages
  - [ ] SQLCipher for Android (16 KB support and package `net.zetetic:sqlcipher-android`): https://github.com/sqlcipher/sqlcipher-android
  - [ ] AndroidX Media3 ExoPlayer: https://developer.android.com/media/media3
  - [ ] WebRTC maintained prebuilt candidates: https://github.com/webrtc-sdk/android and https://github.com/getstream/webrtc-android
- [ ] **Reference open-source projects studied during analysis (not embedded)**
  - [ ] libsignal (AGPL-3.0): https://github.com/signalapp/libsignal
  - [ ] Signal-Android: https://github.com/signalapp/Signal-Android
  - [ ] Briar (offline P2P/removable media model): https://briarproject.org
  - [ ] SimpleX Chat (XFTP/no-ID concepts, servers required): https://github.com/simplex-chat/simplex-chat
  - [ ] Jami daemon (P2P stack alternative rejected): https://github.com/savoirfairelinux/jami-daemon
  - [ ] Tox core: https://github.com/TokTok/c-toxcore
  - [ ] `vodozemac` (Apache-2.0 Olm alternative): https://github.com/matrix-org/vodozemac
- [ ] **OWASP standards**
  - [ ] OWASP MASVS (Mobile Application Security Verification Standard): https://mas.owasp.org/MASVS/
  - [ ] OWASP STRIDE threat modeling guidance: https://owasp.org/www-community/Threat_Modeling


---

## 18. Implementation Status Snapshot (2027-01-01)

This section is the single maintained status tracker for the v1.0.0 target above. It records only evidence produced on the maintainer workstation (2027-01-01); it does not mark physical-device, release-signing, or external-audit gates complete.

### Verified on this workstation

- **JVM/Robolectric tests:** 208 tests, 0 failures, 0 errors, across 49 test classes (real-socket TLS tests live in `androidTest`; see below).
- **Static analysis:** `ktlintCheck` and `detekt` pass (`maxIssues: 0`); `ktlintFormat` run separately first.
- **Rust:** `cargo test --release --locked` (10 host tests) and `cargo clippy --workspace --all-targets --locked -- -D warnings` pass; arm64 `libsvaka_jni.so` rebuilt (2,056,240 B). Argon2id matches an independent C `libargon2` known-answer vector in Rust host tests and in the Android instrumented test source.
- **Branch coverage (Kover) for named pure-policy classes:** `GovernanceVerifier` 90.3%, `MembershipPolicy` 94.0%, `SequenceReconciler` 90.0%, `SequenceVector` 94.7%, `InviteNonceMachine` 81.0%, `KeyPackagePoolPolicy` 86.8% (NFR-MAIN-03 target ≥80% met for these classes).
- **Property suite:** seeded tests for P1363↔DER roundtrip (10,000 scalars, zero discards), canonical-CBOR determinism/strictness, blob-interval set algebra against an independent coverage oracle, 500-case wire-envelope roundtrips, model-based GC conservation, and the group-authorization invariant over 2,000 traces with an explicit mutation-sanity check.
- **Release pipeline:** `scripts/release_pipeline.py --skip-rust --through 7` stages R1–R7 pass, including license/MPL/SBOM gates, 7 JNI-only exports, 16 KiB ELF alignment for all bundled `.so` files, ≤60 MB APK budget (measured 22.74 MB), and a byte-identical rebuild hash. R6 signs with the maintainer key when signing secrets are present (GitHub release workflow) and otherwise emits an explicitly unsigned local verification copy.
- **TLS bootstrap enrollment (real-socket loopback, instrumented tests):** pinned TLS 1.3, proof-of-possession verify, portable transcript + HKDF mutual proofs, identical SAS words on both sides, two-sided match committing enrollment in one Room transaction, HMAC mismatch and SAS mismatch/cancel burning the nonce with zero roster rows, attestation rejection leaving the nonce active, and MITM SPKI-pin rejection.
- **Instrumented tests (executed on a local API 35 ARM64 emulator, 2027-01-01):** MainActivity launch, SQLCipher encrypted-at-rest + wrong-key rejection + correct-key reopen, `memfd`+`PdfRenderer` FD-close-on-lock, OpenMLS JNI two-leaf roundtrip/abort, Argon2id C-reference KAT, TLS bootstrap enrollment, enrollment bridge, and LAN TLS loopback tests **pass**. `DeviceKeystoreAndAttestationTest` remains NOT RUN (requires physical StrongBox/TEE hardware; the emulator software keystore correctly fails attestation). The same launch test gates releases in CI (`device-smoke` job).

- **Pending-batch implementation (2027-01-01, host-verified):** official Google attestation roots provisioned (`google-attestation-root-rsa.der`, `google-attestation-root-ec-p384.der`; ML-DSA root excluded — unparseable by Android `CertificateFactory`) with live revocation fetch into persisted `CrlCache`; genesis-time recovery-passphrase sealing + passphrase unlock verification; live SAF vault import (`VaultImportService`: blob + sealed DEK + manifest row); secure image viewer (RAM decode, recycled on lock/dispose) and voice-note playback (ExoPlayer over decrypting `DataSource`, streams closed on lock via `VaultDataSourceRegistry`); SAF `.svbackup` create/restore UI (`BackupService`, staging-authenticated sink); NSD `_svaka._tcp` advertiser on bootstrap invites + joiner discovery fallback and joiner vault-envelope generation in the live starter; calls end-to-end in code (`createAnswer` across AIDL/engine/stub, `CallController` with Algorithm J admission over MLS `CALL_SESSION`/`CALL_SIGNAL`, call screen/route, self-managed Telecom `SvakaConnectionService`); Family Recovery Kit genesis anchoring (opt-in at setup, Keystore-wrapped authority) + SAF export UI; release license gate now fetches POMs on fresh Gradle caches (fixed the CI `generateThirdPartyNotices` failure).
- **Tracker hygiene note:** granular §3/§8/§9/§12 checkboxes are ticked only where the full bullet (including any device-evidence clause) is evidenced; most §12 bullets are compound and remain unticked even where the code landed — the pending column below records the remaining gaps per workstream.

### Completion by workstream (against Sections 3, 4, 9–12 of this file)

| Workstream | State at snapshot |
|---|---|
| W0 — SDLC baseline & gates | Complete except the separate nightly Rust toolchain + pinned `cargo-fuzz`/zeroize-tools host bullet in §12.2. |
| W1 — Technical proofs | Proofs A, B, C (encoder/connector) and E pass on host/JVM; Proof D code is integrated. All physical-device evidence (PSS/idle CPU, SQLCipher-on-device fault runs, real ntfy delivery, WebRTC NAT matrix, on-device `PdfRenderer`/`memfd` snapshot diff) is pending. |
| W2 — Hardware security, lock, vault engine | Host-verified (Keystore wrappers, attestation verifier + CRL cache, lock modes, Strict staging, Room/SQLCipher schema, `.svblob` store, two-phase GC). Done: official Google roots provisioned, live CRL/status fetch with persisted snapshot, image viewer, live SAF vault import, passphrase seal-at-genesis + unlock verification. Pending: on-device Keystore proof on physical StrongBox/TEE hardware, encrypted thumbnail cache, SAF vault export with biometric warning, biometric CryptoObject vault flow fully wired (sealer exists; unlock UI uses prompt callback), vault tags/restore-version/conflict-branch flows. |
| W3 — Genesis/enrollment/governance/recovery/KeyPackages | Domain, persistence, governance/quorum, recovery kit, safety numbers, and real-socket TLS enrollment covered by instrumented tests (NOT RUN until a device is attached). Done: NSD advertiser + joiner discovery fallback, joiner Vault Envelope generation in the live starter, Recovery Kit genesis anchoring + SAF export UI (authority private key retained Keystore-wrapped on the founding device — spec bullet also wants post-export non-retention). Pending: 4-device airplane-mode field enrollment (physical), transparency-log persistence beyond the roster head, admin succession drill on devices. |
| W4 — MLS messaging/chat/search/outbox | Core coordinator, Algorithm C policy gate, receipts/tombstones/disappearing/FTS/outbox verified on Room/Robolectric; chat screens compile and smoke-test. Done: voice-note playback UI (Media3 decrypting stream; seek works via DataSource skip, speed controls/audio-focus still open). Pending: multi-device sequencer Add/Welcome transport between phones (live sessions are still solo-group), history backfill, self-sync settings sync over MLS, storage-manager completeness. (Solo-group live session, tombstones, chat attachment and voice-note send pipelines are wired in `AppServices`/`LiveMlsSessionManager`; live outbox drains through the same honest transport.) |
| W5 — Transports/relays/push/notifications/offline sync | LAN TLS 1.3 with SPKI pinning and cross-certified mutual proof (instrumented socket tests, NOT RUN until a device is attached), UnifiedPush receiver/subscription/OkHttp sender/intake, notification channels/trampoline, sequence reconciliation, and `.svsync` bundles verified on host/loopback. Done: NSD LAN advertiser/discovery code (bootstrap invites; joiner fallback resolving `_svaka._tcp`). Pending: hotspot-session discovery UX, real ntfy distributor enrollment on physical phones, outbound sync wiring into live LAN transports (outbox still honestly reports no-peer-reachable until a transport session exists), relay quotas in production peers (policy constants exist; no enforcing peer cache yet). |
| W6 — Networked vault/backups/media | Local `.svblob`/interval/GC, sealed-DEK intake, `.svbackup`/`.svsync` containers, `memfd` PDF bridge, and Media3 decrypting `DataSource` verified on host. Done: image rendering in the secure viewer, live SAF vault import, SAF `.svbackup` create/restore UI with staging-authenticated restore. Pending: cross-device manifest sync/conflicts, DEK re-seal to a new device envelope on restore, storage-manager completeness, encrypted thumbnail cache. |
| W7 — Calls | Call admission (Algorithm J), DTLS fingerprint binding, state machine, AIDL Binder security, WebRTC engines, and isolated `:calls`/`:syncnet` services compile and unit-test. Done in code: call screen/route, MLS `CALL_SESSION`/`CALL_SIGNAL` signalling with Algorithm J admission (`CallController`), `createAnswer` across AIDL/engine/stub, self-managed Telecom `SvakaConnectionService` + phone-account registration. Pending: physical calls/NAT matrix, UnifiedPush urgent ring tickets, CallStyle notifications, mesh calls, quality labels/ICE-restart handling. |
| W8 — Graphite UI | Theme/components, all routes (incl. call + backup), ViewModels, CameraX/ZXing scanner, SAS BackHandler burn-confirm, Security Center/Settings/offline-help readers compile and smoke-test on host; secure viewer renders images and voice notes play from chat. Pending: on-device Compose tests beyond the emulator smoke set, TalkBack/accessibility pass. |
| W9 — System verification | Host suites, property/mutation suites, and ≥80% branch coverage on the six named policy classes pass. Pending: physical-device matrix, fuzz campaigns (needs nightly + `cargo-fuzz`), performance/battery/thermal tuning, 14-day soak. (Emulator execution passes except the hardware-attestation test.) |
| W10 — Audit & release cut | Local R1–R7 pipeline, SBOM, license/MPL gates, and generated notices pass. Signed releases are produced by `.github/workflows/android-release.yml` (emulator-smoke-gated, secret signing). Pending: independent external security audit and remediation sign-off. |

**Conclusion:** the v1.0.0 target in this file is **not yet complete**. After the 2027-01-01 pending batch the count is **24 checked / 900 open** (was 22/902; this batch ticked only the two bullets whose full text is now evidenced — §12.4 attestation verifier and §15.1 backups-atomic). By section the open items are mostly not code tasks: §8 LLD design statements (212), §3 FF/NFR acceptance text (137+78), §9 test catalog (131, incl. physical-device gates), §12 workstream bullets (96, compound — each needs its device-evidence clause too), §10/§11 runbooks (68+40), §15 invariants/DoD gates (39), §17 references (44). Genuinely-open code gaps: multi-device sequencer Add/Welcome transport + history backfill, outbound LAN sync wiring (outbox still honest-fails without a peer session), relay quota enforcement in peers, vault thumbnail cache + cross-device manifest sync/conflicts, DEK re-seal on restore, settings self-sync, mesh calls. Hard blockers that cannot close on this workstation: physical-device matrix (Keystore/attestation, calls/NAT, ntfy delivery), cargo-fuzz campaigns, 14-day soak, and the independent external audit — Section 15 cannot be signed off until those close.
