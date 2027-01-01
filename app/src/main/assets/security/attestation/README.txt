Place official Google hardware attestation root certificates here as DER files (*.der)
before building a production release (root-ec.der, root-rsa.der from Google's official
Android Hardware Attestation root repository).

TrustAnchorStore intentionally fails closed when this directory contains zero .der files.
Never place test or self-generated CA roots here. Verify SHA-256 pins out of band and record
them in docs/attestation-roots.md. Test fixtures live under app/src/test/resources/attestation only.
