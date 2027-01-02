# Lock modes, auto-lock, and Panic Lock

SVAKA has three lock states: fully unlocked, vault locked, and strictly locked.

## Standard mode (default)

When you lock the app, open files are closed and their keys are removed from memory. The encrypted database stays available in the background so new encrypted messages can still arrive. Notifications never show message text.

## Strict mode

- Locking closes the encrypted database and clears decrypted data from memory.
- While locked, new encrypted messages are saved in temporary encrypted files and are not opened.
- When there is not enough temporary space or free storage, SVAKA tells the sender it could not deliver, so the sender keeps the message and tries again later.
- On unlock, saved messages are moved into the database one by one. Each temporary file is deleted only after the message is safely saved.

## Panic Lock

- Panic Lock takes effect immediately: open files are closed and keys are wiped from memory before the screen changes.
- The optional Emergency Local Key Wipe destroys the phone's keys and database. **This cannot be undone** unless you have a backup and an active admin re-adds your phone.

## Fingerprint or face changes

Android cancels biometric vault keys when you enroll a new fingerprint or face. If this happens, enter your **recovery passphrase** to regain access and set up biometrics again. Your messages and files are not lost if you know the passphrase.
