package com.svaka.messenger.wire

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class CanonicalCborTest {
    private fun hex(s: String): ByteArray = s.replace(" ", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun ByteArray.h(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    @Test
    fun rfc8949_examples_and_extended_lengths() {
        assertEquals("00", CanonicalCbor.encode(CborValue.UInt(0u)).h())
        assertEquals("17", CanonicalCbor.encode(CborValue.UInt(23u)).h())
        assertEquals("1818", CanonicalCbor.encode(CborValue.UInt(24u)).h())
        assertEquals("1864", CanonicalCbor.encode(CborValue.UInt(100u)).h())
        assertEquals("1903e8", CanonicalCbor.encode(CborValue.UInt(1000u)).h())
        assertEquals("1a000f4240", CanonicalCbor.encode(CborValue.UInt(1_000_000u)).h())
        assertEquals("1b0000000100000000", CanonicalCbor.encode(CborValue.UInt(0x1_0000_0000u)).h())
        assertEquals("40", CanonicalCbor.encode(CborValue.Bytes(ByteArray(0))).h())
        assertEquals("60", CanonicalCbor.encode(CborValue.Text("")).h())
        assertEquals("6161", CanonicalCbor.encode(CborValue.Text("a")).h())
        assertEquals("f4", CanonicalCbor.encode(CborValue.Bool(false)).h())
        assertEquals("f5", CanonicalCbor.encode(CborValue.Bool(true)).h())
        assertEquals("f6", CanonicalCbor.encode(CborValue.Null).h())
    }

    @Test
    fun map_keys_use_bytewise_lexicographic_order_not_length_first() {
        // RFC 8949 4.2.1: 10 (0x0a) < 100 (0x1864) < -1 (0x20, rejected here) -> just check 10 < 100.
        val m =
            CborValue.Map(
                listOf(
                    CborValue.UInt(100u) to CborValue.Text("hundred"),
                    CborValue.UInt(10u) to CborValue.Text("ten"),
                ),
            )
        val encoded = CanonicalCbor.encode(m)
        val decoded = CanonicalCbor.decodeCanonical(encoded) as CborValue.Map
        assertEquals(10uL, (decoded.entries[0].first as CborValue.UInt).value)
        assertEquals(100uL, (decoded.entries[1].first as CborValue.UInt).value)
        assertThrows(WireFormatException::class.java) {
            // Length-first (0x1864 before 0x0a) is not RFC 8949 core deterministic order.
            CanonicalCbor.decodeCanonical(hex("a2 1864 67 68756e64726564 0a 63 74656e"))
        }
        CanonicalCbor.decodeCanonical(hex("a2 0a 63 74656e 1864 67 68756e64726564"))
    }

    @Test
    fun rejects_noncanonical_encodings_duplicate_keys_and_trailing_bytes() {
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("1817")) } // non-minimal 23
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("1900ff")) } // non-minimal 255
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("1a0000ffff")) } // non-minimal
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("9f ff")) } // indefinite array
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("5f 4100 ff")) } // indefinite bytes
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("a2 01 01 01 02")) } // duplicate key
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("a2 02 01 01 02")) } // unsorted keys
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("01 02")) } // trailing bytes
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("c0 01")) } // tag
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("20")) } // negative int
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("f97e00")) } // float
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("63 ff fe fd")) } // invalid UTF-8
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("62 c328")) } // invalid UTF-8
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(hex("1c")) } // reserved ai
        assertThrows(WireFormatException::class.java) { CanonicalCbor.decode(ByteArray(0)) }
    }

    @Test
    fun roundtrip_nested_maps_and_field_helpers() {
        val map =
            CborMapBuilder()
                .put(10, "ten")
                .put(1, 1)
                .put(2, ByteArray(32) { it.toByte() })
                .put(3, CborValue.Arr(listOf(CborValue.Null, CborValue.Text("x"), CanonicalCbor.int(9))))
                .put(4, CborValue.Map(listOf(CborValue.Text("z") to CborValue.Bool(true), CborValue.Text("a") to CanonicalCbor.int(5))))
                .build()
        val bytes = CanonicalCbor.encode(map)
        assertArrayEquals(bytes, CanonicalCbor.encode(CanonicalCbor.decode(bytes)))
        val decoded = CanonicalCbor.decodeCanonical(bytes).asMap()
        assertEquals(1uL, decoded.uint(1))
        assertEquals(32, decoded.bytes(2).size)
        assertEquals("ten", decoded.text(10))
        assertEquals(null, decoded.nullableBytes(99))

        // Reflection-free duplicate check via a raw map containing duplicate keys.
        assertThrows(WireFormatException::class.java) {
            CanonicalCbor.encode(
                CborValue.Map(
                    listOf(
                        CanonicalCbor.int(1) to CanonicalCbor.int(1),
                        CanonicalCbor.int(1) to CanonicalCbor.int(2),
                    ),
                ),
            )
        }
        // builder API prevents duplicates too
        val b = CborMapBuilder().put(1, 1)
        // no duplicate via builder test because put(int,...) overload cannot be duplicated implicitly
        assertEquals(1uL, (b.build().get(1u) as CborValue.UInt).value)
    }
}
