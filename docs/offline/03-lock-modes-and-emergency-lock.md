# Lock modes, auto-lock, and Panic Lock

SVAKA always keeps three lock states: Fully unlocked, Vault locked, and Strict locked.

## Standard Mode (default)
- Closing or locking the vault clears file keys and closes open file viewers from RAM, but keeps the encrypted database open in the background so new encrypted messages can still be received and notified without exposing message text in notifications.

## Strict Mode
- Locking closes the SQLCipher database handle and clears Rust plaintext caches.
- While locked, incoming already-encrypted envelopes are written into small integrity-checked `.stg` ciphertext files (never decrypted, max 50 MiB, and never written below 256 MiB free disk space).
- When staging is full, SVAKA closes connections **without sending delivery acknowledgements**, so senders keep their outbox items and retry later.
- On unlock, SVAKA imports staging in transactions and only deletes each staging segment after the database commit succeeds.

## Panic Lock
- Panic Lock is a **synchronous** action on the lock button: viewers and open file descriptors are closed and RAM keys wiped before the lock state changes. Target UI block time is under 300 ms.
- An optional Emergency Local Key Wipe destroys the local Keystore keys and database. **This cannot be undone** without a backup and a live admin re-adding your device.

## Fingerprint or face changes

Biometric vault keys are invalidated by Android when new biometrics are enrolled. When this happens (`E-5002`), use your **recovery passphrase** to unwrap a copy of your Vault Envelope key and bind a new biometric key. Your messages and files are not lost if you know the passphrase.

Source pointers: FF-03, FF-18, `LockController.kt`, `StrictStagingStore.kt`.
