# Invites and six-word verification codes

SVAKA has no account server. A person can join your family only with a short-lived QR code from an active family admin.

1. **Two kinds of invite — do not mix them up**
   - *Invite member*: adds a new human to the family (`NEW_MEMBER`). Choose role Member or Co-admin. A Co-admin can invite and help manage the family.
   - *Add device for member*: adds another phone or tablet to an existing person (`ADD_DEVICE_FOR_MEMBER`). Their chats and Self-Sync follow that person.
2. **Biometric confirmation and five-minute timer**: showing an invite QR asks for your fingerprint or face first. The QR stops working five minutes after issue (a 60-second clock difference is tolerated). Only regenerate by letting the old code burn.
3. **Keep the screen private**: the invite screen sets `FLAG_SECURE` to block screenshots and screen sharing. Never photograph or forward the QR.
4. **Local Wi-Fi or hotspot works without internet**: the phone joining connects to the admin's one-time local TLS server. Internet uplink is not needed for this step.
5. **Six words prove it is really you**: both screens show six numbered words (48 bits of randomness) derived from the session transcript, the joiner's hardware key, and its MLS key. Read them aloud in person or on a trusted call.
   - Tap **Codes match** only if every word and its number matches.
   - Tap **Mismatch** — or press Back or Cancel — and the invite is **burned immediately**. Ask the admin for a fresh QR next time. A mismatch never adds a member or device to the roster.
6. **Hardware checks on the admin phone**: before confirming, the admin phone checks that the joining phone's key lives in hardware (StrongBox preferred, TEE allowed by policy — never software-only), the certificate chain reaches a trusted Google hardware root and is not revoked, the challenge matches this invite, and the bootloader state meets your policy. A stale offline revocation list (CRL) shows a warning with its age.

Source pointers: `productmap.md` §8.3.2–8.3.4, UC-02, TC-ENR-01..14.
