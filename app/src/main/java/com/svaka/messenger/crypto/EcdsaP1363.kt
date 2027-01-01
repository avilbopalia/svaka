package com.svaka.messenger.crypto

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Strict conversion between fixed 64-byte IEEE P1363 ECDSA signatures
 * (`r[32] big-endian || s[32] big-endian`) and ASN.1 DER, for secp256r1 (P-256),
 * plus low-S (signature malleability) normalization helpers.
 *
 * Spec: productmap.md §8.3.11.
 *
 * ## Exact API contract
 *
 * - [p1363ToDer] — fixed 64-byte raw → canonical (strict, minimal) DER.
 *   Throws [IllegalArgumentException] when the input is not exactly
 *   [RAW_SIGNATURE_LENGTH] bytes, or when `r`/`s` is zero or `>= n`.
 *
 * - [derToP1363Strict] — canonical DER → fixed 64-byte raw.
 *   Throws [DerFormatException] (an [IllegalArgumentException]) on **any**
 *   malformed input: wrong SEQUENCE/INTEGER tags, truncated input, indefinite
 *   length encoding, non-minimal length encodings (long form where short form
 *   fits, long form with redundant leading octets), trailing bytes inside or
 *   after the SEQUENCE, zero-length INTEGERs, negative INTEGERs (top bit set
 *   without a single leading `0x00`), non-minimal leading zeros, INTEGER
 *   content longer than 33 raw bytes (or more than 32 bytes after stripping a
 *   single leading `0x00`), `r == 0`, `s == 0`, `r >= n`, `s >= n`.
 *   It does **not** enforce low-S (it is a format-level converter; use
 *   [derToP1363StrictLowS] on the verify side).
 *
 * - [derToP1363StrictLowS] — verify-side gate: performs the same strict parse
 *   and additionally returns `null` when `s > n/2` (malleable high-S
 *   signature, `E-1001`); throws [DerFormatException] when the DER itself is
 *   malformed. Callers must treat `null` as *signature invalid*.
 *
 * - [normalizeLowS] — sign-side: returns a copy of `raw64` with
 *   `s := n - s` when `s > halfN`, so emitted signatures are always canonical
 *   low-S. Throws [IllegalArgumentException] on malformed raw input.
 *
 * - [isLowS] — `true` iff `s <= halfN`; throws [IllegalArgumentException] on
 *   malformed raw input.
 *
 * - [constantTimeEquals] — constant-time byte comparison for MAC/tag/proof
 *   checks via [MessageDigest.isEqual]. Never use `==`/`contentEquals` on
 *   secret-derived tags (§8.3.11).
 *
 * BigInteger arithmetic over `r`/`s` is safe: both are public signature
 * scalars, never secret key material (§8.3.11).
 */
object EcdsaP1363 {
    /** Fixed P1363 signature length: 32-byte `r` || 32-byte `s`. */
    const val RAW_SIGNATURE_LENGTH: Int = 64

    /** Length of each scalar (`r` or `s`) in the fixed P1363 encoding. */
    const val SCALAR_LENGTH: Int = 32

    /** DER `SEQUENCE` tag. */
    private const val SEQUENCE_TAG: Int = 0x30

    /** DER `INTEGER` tag. */
    private const val INTEGER_TAG: Int = 0x02

    /** secp256r1 group order `n`. */
    val N: BigInteger =
        BigInteger(
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
            16,
        )

    /** `halfN = n >> 1`; canonical signatures satisfy `s <= HALF_N`. */
    val HALF_N: BigInteger = N.shiftRight(1)

    /**
     * Thrown when input is not a strictly well-formed DER ECDSA signature, or
     * when a scalar is zero / `>= n`, or (for the low-S gate) when `s > n/2`.
     * Extends [IllegalArgumentException] so callers can catch either type.
     */
    class DerFormatException(message: String) : IllegalArgumentException(message)

    // ---------------------------------------------------------------------
    // Sign side
    // ---------------------------------------------------------------------

    /**
     * Converts a fixed 64-byte P1363 signature (`r || s`) to canonical minimal
     * ASN.1 DER (`SEQUENCE { INTEGER r, INTEGER s }`).
     *
     * @throws IllegalArgumentException if `raw64` is not exactly
     *   [RAW_SIGNATURE_LENGTH] bytes, or `r`/`s` is zero or `>= n`.
     */
    fun p1363ToDer(raw64: ByteArray): ByteArray {
        val (r, s) = decodeRaw(raw64)
        val content = encodeInteger(r) + encodeInteger(s)
        return byteArrayOf(SEQUENCE_TAG.toByte()) + encodeLength(content.size) + content
    }

    /**
     * Sign-side low-S normalization: returns a copy of [raw64] with
     * `s := n - s` if and only if `s > halfN`; `r` is untouched. Idempotent:
     * `normalizeLowS(normalizeLowS(x)) == normalizeLowS(x)`.
     *
     * @throws IllegalArgumentException if `raw64` is malformed (wrong length,
     *   zero or `>= n` scalar).
     */
    fun normalizeLowS(raw64: ByteArray): ByteArray {
        val (r, s) = decodeRaw(raw64)
        val normalized = if (s > HALF_N) N.subtract(s) else s
        return leftPad(r) + leftPad(normalized)
    }

    // ---------------------------------------------------------------------
    // Verify side
    // ---------------------------------------------------------------------

    /**
     * Strict DER → fixed 64-byte P1363 conversion (format-level only; does not
     * enforce low-S).
     *
     * @throws DerFormatException on any malformed input (see class docs).
     */
    fun derToP1363Strict(der: ByteArray): ByteArray {
        if (der.isEmpty()) throw DerFormatException("empty DER input")
        if ((der[0].toInt() and 0xFF) != SEQUENCE_TAG) {
            throw DerFormatException("expected DER SEQUENCE tag 0x30")
        }
        val (sequenceLength, contentStart) = readLength(der, 1)
        val contentEnd = contentStart + sequenceLength
        if (contentEnd > der.size) throw DerFormatException("truncated SEQUENCE content")
        if (contentEnd < der.size) throw DerFormatException("trailing bytes after SEQUENCE")

        var position = contentStart
        val (r, rEnd) = readInteger(der, position, contentEnd, "r")
        position = rEnd
        val (s, sEnd) = readInteger(der, position, contentEnd, "s")
        position = sEnd
        if (position != contentEnd) {
            throw DerFormatException("trailing bytes inside SEQUENCE")
        }
        return leftPad(r) + leftPad(s)
    }

    /**
     * Verify-side strict gate: strict DER parse plus low-S enforcement.
     *
     * @return the fixed 64-byte P1363 signature when the DER is well-formed
     *   **and** `s <= halfN`; `null` when `s > halfN` (malleable high-S
     *   signature → treat as invalid).
     * @throws DerFormatException when the DER itself is malformed.
     */
    fun derToP1363StrictLowS(der: ByteArray): ByteArray? {
        val raw = derToP1363Strict(der)
        return if (isLowS(raw)) raw else null
    }

    /**
     * Returns `true` iff the fixed 64-byte signature is in canonical low-S
     * form (`s <= halfN`).
     *
     * @throws IllegalArgumentException if `raw64` is malformed.
     */
    fun isLowS(raw64: ByteArray): Boolean {
        val (_, s) = decodeRaw(raw64)
        return s <= HALF_N
    }

    // ---------------------------------------------------------------------
    // Constant-time comparison
    // ---------------------------------------------------------------------

    /**
     * Constant-time equality for MACs, HMACs, tags, challenge proofs and key
     * hashes ([MessageDigest.isEqual]). Use this — never `==` or
     * `contentEquals` — for secret-derived byte tags (§8.3.11).
     */
    fun constantTimeEquals(
        a: ByteArray,
        b: ByteArray,
    ): Boolean = MessageDigest.isEqual(a, b)

    // ---------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------

    /** Splits and validates a fixed 64-byte raw signature into `r`, `s`. */
    private fun decodeRaw(raw64: ByteArray): Pair<BigInteger, BigInteger> {
        if (raw64.size != RAW_SIGNATURE_LENGTH) {
            throw IllegalArgumentException(
                "raw signature must be $RAW_SIGNATURE_LENGTH bytes, got ${raw64.size}",
            )
        }
        val r = decodeScalar(raw64, 0, "r")
        val s = decodeScalar(raw64, SCALAR_LENGTH, "s")
        return r to s
    }

    private fun decodeScalar(
        raw: ByteArray,
        offset: Int,
        name: String,
    ): BigInteger {
        val value = BigInteger(1, raw.copyOfRange(offset, offset + SCALAR_LENGTH))
        if (value.signum() == 0) throw IllegalArgumentException("$name must not be zero")
        if (value >= N) throw IllegalArgumentException("$name must be < curve order n")
        return value
    }

    /** Left-pads a scalar `0 <= v < 2^256` to exactly 32 big-endian bytes. */
    private fun leftPad(value: BigInteger): ByteArray {
        val twosComplement = value.toByteArray()
        val unsigned =
            if (twosComplement.size > 1 && twosComplement[0].toInt() == 0) {
                twosComplement.copyOfRange(1, twosComplement.size)
            } else {
                twosComplement
            }
        if (unsigned.size > SCALAR_LENGTH) {
            throw IllegalArgumentException("scalar does not fit in $SCALAR_LENGTH bytes")
        }
        val out = ByteArray(SCALAR_LENGTH)
        System.arraycopy(unsigned, 0, out, SCALAR_LENGTH - unsigned.size, unsigned.size)
        return out
    }

    /** Minimal DER INTEGER encoding of a positive scalar. */
    private fun encodeInteger(value: BigInteger): ByteArray {
        val body = value.toByteArray() // minimal two's-complement; prepends 0x00 when MSB set
        return byteArrayOf(INTEGER_TAG.toByte()) + encodeLength(body.size) + body
    }

    /** Strict DER length encoding: short form `< 0x80`, otherwise minimal long form. */
    private fun encodeLength(length: Int): ByteArray {
        require(length >= 0) { "negative length" }
        if (length < 0x80) return byteArrayOf(length.toByte())
        var remaining = length
        val octets = ArrayList<Byte>(4)
        while (remaining > 0) {
            octets.add(0, (remaining and 0xFF).toByte())
            remaining = remaining ushr 8
        }
        val out = ByteArray(octets.size + 1)
        out[0] = (0x80 or octets.size).toByte()
        for (i in octets.indices) out[i + 1] = octets[i]
        return out
    }

    /**
     * Strictly reads a DER length at [at]; returns `(length, nextPosition)`.
     * Rejects indefinite lengths, over-long fields and non-minimal encodings.
     */
    private fun readLength(
        der: ByteArray,
        at: Int,
    ): Pair<Int, Int> {
        if (at >= der.size) throw DerFormatException("truncated length field")
        val first = der[at].toInt() and 0xFF
        if (first < 0x80) return first to (at + 1)
        if (first == 0x80) throw DerFormatException("indefinite length encoding forbidden")
        val count = first and 0x7F
        if (count > 4) throw DerFormatException("length field too long ($count octets)")
        if (at + 1 + count > der.size) throw DerFormatException("truncated length octets")
        var value = 0L
        for (i in 0 until count) {
            value = (value shl 8) or (der[at + 1 + i].toLong() and 0xFF)
        }
        val minimum = if (count == 1) 0x80L else 1L shl (8 * (count - 1))
        if (value < minimum) throw DerFormatException("non-minimal length encoding")
        if (value > Int.MAX_VALUE) throw DerFormatException("length too large")
        return value.toInt() to (at + 1 + count)
    }

    /**
     * Strictly reads one DER INTEGER within `[at, end)`; returns
     * `(value, nextPosition)`. Enforces minimal encoding, positivity and the
     * `0 < value < n` range for both scalars.
     */
    private fun readInteger(
        der: ByteArray,
        at: Int,
        end: Int,
        name: String,
    ): Pair<BigInteger, Int> {
        if (at >= end) throw DerFormatException("missing INTEGER for $name")
        if ((der[at].toInt() and 0xFF) != INTEGER_TAG) {
            throw DerFormatException("expected INTEGER tag 0x02 for $name")
        }
        val (length, contentStart) = readLength(der, at + 1)
        if (length == 0) throw DerFormatException("zero-length INTEGER for $name")
        if (length > SCALAR_LENGTH + 1) {
            throw DerFormatException("$name INTEGER too long ($length bytes)")
        }
        val contentEnd = contentStart + length
        if (contentEnd > end) throw DerFormatException("truncated INTEGER for $name")

        val content = der.copyOfRange(contentStart, contentEnd)
        var start = 0
        val first = content[0].toInt() and 0xFF
        if (first == 0) {
            if (length == 1) throw DerFormatException("$name must not be zero")
            // A leading 0x00 is only legal when the next octet has its top bit set.
            if ((content[1].toInt() and 0x80) == 0) {
                throw DerFormatException("non-minimal INTEGER encoding for $name")
            }
            start = 1
        } else if ((first and 0x80) != 0) {
            throw DerFormatException("negative INTEGER for $name")
        }
        if (length - start > SCALAR_LENGTH) {
            throw DerFormatException("$name INTEGER exceeds 32 significant bytes")
        }

        val value = BigInteger(1, content.copyOfRange(start, length))
        if (value.signum() == 0) throw DerFormatException("$name must not be zero")
        if (value >= N) throw DerFormatException("$name must be < curve order n")
        return value to contentEnd
    }
}
