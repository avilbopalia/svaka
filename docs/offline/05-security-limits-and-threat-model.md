# What SVAKA protects and what it does not

Messages, calls, and files are end-to-end encrypted. Only the phones in your family can read them.

## Protected

- Message text and file contents in transit and on your phone.
- Family membership: adding or removing a phone is checked by the family admins before it is accepted.
- Removed phones cannot read new messages or new files. Messages sent after a phone is removed use fresh keys.
- Your family's identity and group IDs are not shown to the servers that pass messages along.

## Not protected

- Messages and files that were already read or saved on a stolen phone that was unlocked.
- Photos taken of your screen, or malware already running on your phone.
- Basic connection details seen by notification servers: which phone sent something, roughly how big it is, and when. Message text is never visible to them.
- **Delete for everyone** and disappearing messages are best-effort. A phone that is offline applies them after it next connects. Nothing can undo a message a person already copied, saved, or photographed.
- If an admin phone is unreachable and there are not enough admins online to approve a change, chats keep working but family changes wait until an admin is available.
- The release build must ship Google's official device verification data. Without it, SVAKA refuses to add new phones rather than accepting an unverified device.
