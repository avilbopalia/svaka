# Devices, lost phones, and removing a person

Every person can have several phones or tablets. Every phone is a separate device with its own hardware key (`deviceId`).

- **Revoke one device** removes only that phone from the family. The person's other phones keep working. Use this when one phone is lost or replaced.
- **Remove person** removes the human and *all* of their devices across the Family group, every 1:1 group, and their Self-Sync group. Use this when someone leaves the family or loses all their devices.
- **Remove my own phone / Leave family** is signed by your own device key. Leaving this phone removes only that leaf; leaving the family removes all your devices. Your own chat history on the phone is not touched unless you separately choose local wipe.
- **Demote co-admin** removes admin powers without removing their chats or devices. Admin removal/demotion and quorum-policy changes need the family critical quorum (normally 2 admin members once at least 2 exist — counted by *person*, not by number of devices).

## Runbook IR-01 — Phone lost or stolen

1. From another admin phone: open Family → tap the person → **Revoke this device** and confirm with biometrics.
2. An admin sequencer removes that leaf from all groups so it can no longer decrypt new messages or receive new file keys. Its push subscription is deleted from push target tables.
3. Honest limit: messages and files already decrypted on the lost phone before revocation cannot be wiped remotely.
4. If the lost phone had Strict Mode enabled, the encrypted database was closed on lock; in Standard Mode its SQLCipher database key is Keystore-wrapped.

## Other incident notes

- **IR-02 Admin phone suspected compromised**: gather the other admins to revoke it. If there are not enough clean admins to reach quorum, use the offline Family Recovery Kit (see guide 04).
- **IR-03 Push endpoint leak / wake spam**: rotate the UnifiedPush subscription in Settings and re-share only inside your secure Self-Sync group. Push messages are encrypted wake-ups with no message text inside.
- **IR-05 Stuck MLS epoch after crash**: do not clear app data first. Restart SVAKA to reload the last committed group snapshot from SQLCipher and fetch missing `commit_log` entries from a family peer. Emergency local wipe is last resort.
