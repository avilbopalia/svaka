# ADR 0001 — Canonical CBOR wire format and PDF rendering strategy

- Status: accepted
- Date: 2027-01-01

## Context

W0 must lock one canonical encoding for all signed blobs and one zero-plaintext PDF rendering strategy for minSdk 30.

## Decision

### Wire format

Use **CBOR canonical (RFC 8949 §4.2)** for every signed or hashed protocol structure. Deterministic Protobuf is rejected.

Rules:

1. Structures are definite-length CBOR maps keyed by unsigned integer field numbers from the schemas in `productmap.md` §8.3. Canonical map-key order follows RFC 8949 §4.2 core deterministic encoding: keys are sorted by unsigned bytewise lexicographic order of their deterministic encodings (not length-first), which for keys 1..15 is ascending numeric.
2. No indefinite-length items, floats, tags, or non-preferred integer/length encodings. Byte strings and text strings are definite length.
3. Decoders reject duplicate keys, trailing bytes, non-minimal integers/lengths, and unsorted map keys. For signed objects the verifier also re-encodes the parsed structure and requires byte equality with the received canonical fields.
4. Domain tags are the ASCII+NUL constants in `productmap.md` §8.3.1, prefixed to the exact canonical bytes before signing/hashing.
5. Indefinite or non-canonical payloads fail with `E-1001 WIRE_MALFORMED` and are dropped before any state mutation.

### PDF rendering

Use Android framework `PdfRenderer` over a seekable `memfd` file descriptor on API 30+ (minSdk is 30, so no fallback path is needed for v1.0.0):

1. Decrypt PDF bytes from the Tink `StreamingAead` pipeline into an anonymous `memfd_create` descriptor through a minimal JNI helper. No path is exposed to the filesystem and no plaintext cache file is created.
2. `PdfRenderer(ParcelFileDescriptor)` renders pages; the renderer and descriptor are closed on viewer close, vault lock, or Panic Lock.
3. Open FDs are tracked by a vault FD registry so lock closes them; tests snapshot the app data directory and `/proc/self/fd` before, during and after viewing.

Alternatives considered: third-party PDF engines (rejected: larger native/license surface and unclear cache behavior) and temporary app-private PDF files (rejected: violates NFR-SEC-10 zero persistent plaintext).
