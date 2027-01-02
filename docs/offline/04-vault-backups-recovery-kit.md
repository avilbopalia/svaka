# Vault, encrypted backups, and the Family Recovery Kit

## Vault

- Files go into a Personal Vault (only your own phones can see it) or the Family Shared Vault (every active phone in the family can see it).
- Every file is encrypted on this phone before it is saved. Each version of a file gets its own key.
- Photos and PDFs open inside SVAKA without making a copy on your phone.
- Deleted files stay in Trash for a while, then are removed for good.

## Local encrypted backup

- Choose what to include: app settings, Personal Vault, Shared Vault, chat history, and family member list. Save the backup file anywhere through the file picker, such as a USB drive.
- The backup is locked with your backup passphrase. If you lose the passphrase, the backup cannot be recovered.
- Restoring checks the whole backup first. A wrong passphrase or a damaged file changes nothing on your phone.
- Restoring never brings back a phone someone already removed. A phone restored from backup still needs an admin's approval before it can receive new messages.

## Family Recovery Kit

The Recovery Kit lets the family recover if every admin phone is lost.

- It is a small file locked with your kit passphrase. Treat it as a master key for your family.
- **Anyone who has both the file and the passphrase can start admin recovery.** Keep them apart. Do not store the file unlocked on a phone.
- After you export the kit, the phone keeps only the public part it needs to check recovery requests.
- When you use the kit on a new phone, SVAKA makes that phone a new admin and announces it to every family phone.
- Every other phone shows a security alert until someone reviews and approves it.
