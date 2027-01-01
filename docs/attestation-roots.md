# Hardware attestation trust anchors and CRL policy

## Trust anchors (fail closed)

`TrustAnchorStore` (`app/src/main/java/com/svaka/messenger/security/attestation/TrustAnchorStore.kt`) loads Google hardware attestation root certificates from `app/src/main/assets/security/attestation/*.der`.
If that directory contains no `.der` files, loading throws `TrustAnchorException` (`E-2006`) — SVAKA never falls back to an empty or built-in test root list in production.

### Provisioned roots (2027-01, from https://android.googleapis.com/attestation/root)

Downloaded from Google's official endpoint `https://android.googleapis.com/attestation/root`
(JSON array of PEM certificates) and converted to DER:

| File | Subject | SHA-256 fingerprint |
|---|---|---|
| `google-attestation-root-rsa.der` | `serialNumber=f92009e853b6b045` (RSA, reissued 2022) | `CE:DB:1C:B6:DC:89:6A:E5:EC:79:73:48:BC:E9:28:67:53:C2:B3:8E:E7:1C:E0:FB:E3:4A:9A:12:48:80:0D:FC` |
| `google-attestation-root-ec-p384.der` | `CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US` (ECDSA P-384, 2025) | `6D:9D:B4:CE:6C:5C:0B:29:31:66:D0:89:86:E0:57:74:A8:77:6C:EB:52:5D:9E:43:29:52:0D:E1:2B:A4:BC:C0` |

The third published root (`PQC Key Attestation CA1`, ML-DSA-87) is intentionally **not**
provisioned: Android's `CertificateFactory` cannot parse ML-DSA certificates, and a single
unparseable anchor makes `AttestationVerifier` fail every chain. Revisit when the platform
gains ML-DSA support; self-signed-only PQC chains are rejected until then (fail closed).

Refresh procedure: re-fetch the endpoint over TLS, verify fingerprints against Google's
published values, replace the `.der` files, and re-run
`DeviceKeystoreAndAttestationTest` on hardware.

### Live revocation feed

`GoogleAttestationStatusFetcher` fetches `https://android.googleapis.com/attestation/status`
(revoked attestation serials as JSON) into `CrlCache` and persists the snapshot to
`crl_snapshot.cbor` in app-private storage; `AppServices` restores that snapshot at startup and
refreshes on a daemon thread when `CrlCache.shouldRefresh` is due. Test CA roots live **only**
under `app/src/test/resources/attestation/` and are never packaged into release APK assets.

## Chain verification performed

`KeyAttestation.kt` (`AttestationVerifier`, `KeyDescriptionParser`, `Asn1Der.kt`) enforces:
- Strict ASN.1 DER (rejects indefinite lengths, non-minimal lengths/integers, constructed OCTET STRINGs, non-canonical booleans, non-context authorization tags, duplicate tags, trailing bytes, excessive nesting/element sizes before allocation).
- Challenge equality via constant-time comparison: `SHA-256("SVAKA/v1/attest-challenge\0" || inviteId || joinNonce)`.
- Chain certificate signatures, leaf validity window, pinned trusted root anchor, security level TEE/STRONGBOX policy (software rejected), exact `RootOfTrust` parsing, `VerifiedBootState` policy (default VERIFIED only) and `deviceLocked` (default required).
- CRL status via injected `CrlStatusProvider` (`CrlCache` in `CrlCache.kt`, refreshed live from Google's attestation status feed by `GoogleAttestationStatusFetcher`): revoked serials rejected, stale or missing cached CRLs produce explicit `CRL_STALE` / `CRL_UNAVAILABLE` warnings or fail closed (`E-2007`) when `blockOnStaleCrl` is set.
