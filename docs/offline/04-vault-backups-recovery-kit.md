# Vault, encrypted backups, and the Family Recovery Kit

## Vault

- Files go into a Personal Vault (visible only to your own devices via Self-Sync) or the Family Shared Vault (visible to active family devices).
- Each file version gets a fresh random 256-bit key (DEK), encrypted with Tink `AES256_GCM_HKDF_4KB` streaming encryption and authenticated file metadata (AAD).
- PDFs open in an anonymous RAM `memfd` descriptor rendered by Android's `PdfRenderer`. No decrypted PDF file is ever written to storage.
- Trash items are purged after their retention window, and two-phase garbage collection removes unreferenced encrypted blobs and sealed DEKs only after checking no live reference or partial download points to them.

## Local encrypted backup

- Choose scopes (settings/Self-Sync, Personal Vault, Shared Vault copy, chat history, roster snapshot) and export via Android's file picker (SAF) to USB or local storage.
- The backup is encrypted with Tink `StreamingAead` using an Argon2id key derived from your backup passphrase. Stream parameters are range-checked *before* running Argon2id so a hostile header cannot cause out-of-memory (`E-5006`).
- Restore verifies the entire stream, record hashes, and trailer in staging first. A wrong passphrase or damaged byte (`E-5005`) leaves your live database untouched.
- Restored rosters are treated as historical snapshots only — they never undo a newer device revocation. A restored new phone still needs live admin approval before receiving new MLS epochs.

## Family Recovery Kit (Admin Succession)

The Recovery Kit protects the family against losing **all** admin phones permanently.

- It holds a separate software ECDSA P-256 **Recovery Authority** private key, encrypted with an Argon2id-derived key from your offline kit passphrase.
- Its public key is cross-signed inside the signed Family Genesis. Devices therefore verify kit authority offline against Genesis — there is no hidden manufacturer backdoor.
- **Trust model you must understand**: *anyone* who holds both the exported kit and its passphrase can start an Admin Succession. That is why you print/seal the kit and passphrase separately and never store the kit unencrypted on a phone.
- After guided export, the phone keeps only the public key and verification metadata, not the plaintext private key.
- When a successor imports the kit with the correct passphrase, SVAKA signs a successor admin delegation for that phone's hardware key and broadcasts a signed `ADMIN_RECOVERY_SUCCESSION` event to every active device.
- Every other device verifies the Recovery Authority signature against Genesis and shows a **persistent, unacknowledged security alert** until a person explicitly reviews and acknowledges it.

Source pointers: FF-05, FF-16, UC-14, `RecoveryKit.kt`, `RecoveryPassphraseWrapper.kt`.
