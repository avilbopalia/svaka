package com.svaka.messenger.wire

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CanonicalCborTest {
    @Test
    fun roundTripsDeterministicValuesAndSortsMapKeysByEncodedBytes() {
        val map = CborMapBuilder()
            .put(100, "hundred")
            .put(2, byteArrayOf(0x01, 0x02, 0x03))
            .put(1, true)
            .put(24, CborValue.Arr(listOf(CanonicalCbor.int(0), CanonicalCbor.int(23), CanonicalCbor.int(24), CborValue.Null)))
            .put(256, CborValue.Bool(false))
            .build()

        val encoded = CanonicalCbor.encode(map)
        val decoded = CanonicalCbor.decodeCanonical(encoded).asMap()

        assertEquals(setOf(1, 2, 24, 100, 256), decoded.fieldNumbers())
        assertEquals(true, decoded.bool(1))
        assertArrayEquals(byteArrayOf(0x01, 0x02, 0x03), decoded.bytes(2))
        assertEquals("hundred", decoded.text(100))
        assertEquals(false, decoded.bool(256))
        assertArrayEquals(encoded, CanonicalCbor.encode(decoded))
        // Key ordering: 1 (0x01), 2 (0x02), 24 (0x18 0x18), 100 (0x18 0x64), 256 (0x19 0x01 0x00)
        assertEquals(
            listOf(1uL, 2uL, 24uL, 100uL, 256uL),
            decoded.entries.map { (k, _) -> (k as CborValue.UInt).value },
        )
    }

    @Test
    fun rejectsNonCanonicalIntegersNegativeIntsTagsFloatsIndefiniteAndTrailingBytes() {
        // Negative integer -1 (major 1, 0x20)
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(byteArrayOf(0x20)) }
        // Non-minimal 1-byte int encoding for value 5: 0x18 0x05 instead of 0x05
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(byteArrayOf(0x18, 0x05)) }
        // Non-minimal 2-byte int encoding for value 200: 0x19 0x00 0xc8
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(byteArrayOf(0x19, 0x00, 0xc8.toByte())) }
        // Tag 0 (major 6, 0xc0)
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(byteArrayOf(0xc0.toByte(), 0x00)) }
        // Float / simple value 0xf9 (half-precision float)
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(byteArrayOf(0xf9.toByte(), 0x00, 0x00)) }
        // Indefinite-length array (0x9f ... 0xff)
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(byteArrayOf(0x9f.toByte(), 0xff.toByte())) }
        // Trailing bytes after valid CBOR
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(byteArrayOf(0x01, 0x02)) }
        // Invalid UTF-8 in text string (0x61 0xff)
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(byteArrayOf(0x61, 0xff.toByte())) }
    }

    @Test
    fun rejectsUnsortedOrDuplicateMapKeysAndStrictSchemaViolations() {
        // Map with keys 2 then 1: {2: true, 1: false} = a2 02 f5 01 f4
        val unsorted = byteArrayOf(0xa2.toByte(), 0x02, 0xf5.toByte(), 0x01, 0xf4.toByte())
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(unsorted) }

        // Duplicate keys via builder
        assertThrows(WireFormatException::class.java) {
            CborMapBuilder().put(1, 10).put(1, 20).build()
        }

        // CborStrict checks
        val map = CborMapBuilder()
            .put(1, 42)
            .put(2, ByteArray(16) { 0x5a })
            .put(3, "ok")
            .put(4, CborValue.Null)
            .build()
        val decoded = decodeCanonicalMap(CanonicalCbor.encode(map))
        decoded.requireFields(setOf(1, 2, 3, 4))
        assertEquals(42uL, decoded.uintIn(1, 1uL, 100uL))
        assertThrows(WireFormatException::class.java) { decoded.uintIn(1, 50uL, 100uL) }
        assertEquals(16, decoded.bytesExact(2, 16).size)
        assertThrows(WireFormatException::class.java) { decoded.bytesExact(2, 32) }
        assertEquals("ok", decoded.textMax(3, 2))
        assertThrows(WireFormatException::class.java) { decoded.textMax(3, 1) }
        assertNull(decoded.nullableText(4, 16))
        assertThrows(WireFormatException::class.java) { decoded.requireFields(setOf(1, 2, 3)) }
        assertTrue(UnsignedBytes.COMPARATOR.compare(byteArrayOf(0x01), byteArrayOf(0xff.toByte())) < 0)
    }
}
