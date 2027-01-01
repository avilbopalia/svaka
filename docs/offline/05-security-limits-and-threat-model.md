# What SVAKA protects — and what it does not

SVAKA is end-to-end encrypted using OpenMLS (RFC 9420, cipher suite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`) and per-file Tink keys.

## Protected
- Message contents and file contents in transit and at rest (SQLCipher database and `.svblob` files on flash).
- Membership changes: every MLS Add/Remove commit is checked against the signed roster policy before touching local state.
- Forward secrecy and post-compromise security come from MLS epochs and removal commits — *future* epochs exclude revoked devices.
- Group membership privacy on shared relays: outer relay envelopes carry a rotated `groupTag` and origin device id, not your `groupId` in plaintext.

## Not protected (honest limits)
- **Old data on a stolen unlocked phone** or files already saved/exported by a recipient.
- **Screenshots and photos** of an unlocked screen by another person, or malware already running inside Android on your phone.
- **Metadata seen by relays and network observers**: family relays can see origin device id, approximate message size, and timing (chat messages stay padded only on push bodies — chat frames have variable sizes).
- **Best-effort message deletion**: "Delete for everyone" and disappearing timers send signed tombstones/timers, but an offline recipient's phone only applies them after it syncs. Once a recipient saved, copied, or photographed content, nobody can take it back. Flash wear-leveling also means physical NAND erasure is not guaranteed by `secure_delete` alone (threat-model note in §8.4).
- **Sequencer timing**: if the current sequencer is unreachable and there is no quorum to issue a higher-term grant, chat messages in the current MLS epoch still flow, while *membership changes pause* until a valid higher-term `SequencerGrant` exists. SVAKA never fabricates a higher term on timeout alone.
- **Official root provisioning**: production builds must ship official Google hardware attestation root certificates (see `docs/attestation-roots.md`) and offline CRL data; without roots the attestation verifier refuses enrollment rather than trusting unverified chains.
