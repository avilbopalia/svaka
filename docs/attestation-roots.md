# Hardware attestation trust anchors and CRL policy

## Trust anchors (fail closed)

`TrustAnchorStore` (`app/src/main/java/com/svaka/messenger/security/attestation/TrustAnchorStore.kt`) loads Google hardware attestation root certificates from `app/src/main/assets/security/attestation/*.der`.
If that directory contains no `.der` files, loading throws `TrustAnchorException` (`E-2006`) — SVAKA never falls back to an empty or built-in test root list in production.

### Maintainer release step (required before physical release builds)

1. Obtain the official Google hardware attestation root certificates (currently the Google Hardware Attestation Root RSA and Root EC P-256 certificates) directly from Google's official documentation/repository over a verified TLS connection.
2. Verify their SHA-256 fingerprints out of band (Google publishes the root fingerprints on its Android developer attestation documentation page) and record them in the release verification report.
3. Convert each PEM certificate to DER (`.der`, e.g. via `openssl x509 -in root.pem -outform DER -out root-ec.der`) and place them into `app/src/main/assets/security/attestation/`.
4. Test CA roots live **only** under `app/src/test/resources/attestation/` and are never packaged into release APK assets.

## Chain verification performed

`KeyAttestation.kt` (`AttestationVerifier`, `KeyDescriptionParser`, `Asn1Der.kt`) enforces:
- Strict ASN.1 DER (rejects indefinite lengths, non-minimal lengths/integers, constructed OCTET STRINGs, non-canonical booleans, non-context authorization tags, duplicate tags, trailing bytes, excessive nesting/element sizes before allocation).
- Challenge equality via constant-time comparison: `SHA-256("SVAKA/v1/attest-challenge\0" || inviteId || joinNonce)`.
- Chain certificate signatures, leaf validity window, pinned trusted root anchor, security level TEE/STRONGBOX policy (software rejected), exact `RootOfTrust` parsing, `VerifiedBootState` policy (default VERIFIED only) and `deviceLocked` (default required).
- CRL status via injected `CrlStatusProvider` (default offline `CrlCache` in `CrlCache.kt`): revoked serials rejected, stale or missing cached CRLs produce explicit `CRL_STALE` / `CRL_UNAVAILABLE` warnings or fail closed (`E-2007`) when `blockOnStaleCrl` is set.
