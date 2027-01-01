package com.svaka.messenger.wire

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

class WireFormatException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Minimal CBOR model for SVAKA signed structures. Unsigned integers only; negative
 * integers, floats, tags and indefinite-length items are rejected by design.
 */
sealed interface CborValue {
    data class UInt(val value: ULong) : CborValue

    data class Bytes(val value: ByteArray) : CborValue {
        override fun equals(other: Any?): Boolean = other is Bytes && value.contentEquals(other.value)

        override fun hashCode(): Int = value.contentHashCode()
    }

    data class Text(val value: String) : CborValue

    data class Arr(val items: List<CborValue>) : CborValue

    data class Map(val entries: List<Pair<CborValue, CborValue>>) : CborValue {
        fun get(key: ULong): CborValue? = entries.firstOrNull { (k, _) -> k is UInt && k.value == key }?.second
    }

    data class Bool(val value: Boolean) : CborValue

    data object Null : CborValue
}

/**
 * RFC 8949 section 4.2 deterministic CBOR (core deterministic encoding):
 * preferred/minimal integer and length encodings, definite lengths only, and map keys
 * sorted by unsigned bytewise lexicographic order of their deterministic encodings.
 * Decoding is strict and round-trips encode(decode(bytes)) == bytes for accepted input.
 */
object CanonicalCbor {
    const val MAX_BYTES = 16 * 1024 * 1024
    const val MAX_ITEMS = 65_536
    const val MAX_DEPTH = 64

    fun encode(value: CborValue): ByteArray {
        val out = ByteArrayOutputStream()
        write(out, value, 0)
        return out.toByteArray()
    }

    fun decode(bytes: ByteArray): CborValue {
        if (bytes.size > MAX_BYTES) throw WireFormatException("CBOR input exceeds $MAX_BYTES bytes")
        val reader = Reader(bytes)
        val value = reader.read(0)
        if (!reader.atEnd()) throw WireFormatException("trailing bytes after CBOR item")
        return value
    }

    /** Parses and additionally requires the exact input bytes to be canonical on re-encoding. */
    fun decodeCanonical(bytes: ByteArray): CborValue {
        val value = decode(bytes)
        val reencoded = encode(value)
        if (!reencoded.contentEquals(bytes)) throw WireFormatException("non-canonical CBOR encoding")
        return value
    }

    fun int(value: Int): CborValue.UInt {
        if (value < 0) throw WireFormatException("negative integers are not supported")
        return CborValue.UInt(value.toULong())
    }

    fun int(value: Long): CborValue.UInt {
        if (value < 0) throw WireFormatException("negative integers are not supported")
        return CborValue.UInt(value.toULong())
    }

    private fun write(
        out: ByteArrayOutputStream,
        value: CborValue,
        depth: Int,
    ) {
        if (depth > MAX_DEPTH) throw WireFormatException("CBOR nesting exceeds $MAX_DEPTH")
        when (value) {
            is CborValue.UInt -> writeTypeAndLength(out, 0, value.value)
            is CborValue.Bytes -> {
                writeTypeAndLength(out, 2, value.value.size.toULong())
                out.write(value.value)
            }
            is CborValue.Text -> {
                val utf8 = value.value.toByteArray(StandardCharsets.UTF_8)
                writeTypeAndLength(out, 3, utf8.size.toULong())
                out.write(utf8)
            }
            is CborValue.Arr -> {
                if (value.items.size > MAX_ITEMS) throw WireFormatException("array exceeds $MAX_ITEMS items")
                writeTypeAndLength(out, 4, value.items.size.toULong())
                for (item in value.items) write(out, item, depth + 1)
            }
            is CborValue.Map -> {
                if (value.entries.size > MAX_ITEMS) throw WireFormatException("map exceeds $MAX_ITEMS entries")
                val encoded =
                    value.entries.map { (k, v) ->
                        val kb = ByteArrayOutputStream().also { write(it, k, depth + 1) }.toByteArray()
                        val vb = ByteArrayOutputStream().also { write(it, v, depth + 1) }.toByteArray()
                        kb to vb
                    }.sortedWith { a, b -> compareBytesUnsigned(a.first, b.first) }
                for (i in 1 until encoded.size) {
                    if (encoded[i].first.contentEquals(encoded[i - 1].first)) {
                        throw WireFormatException("duplicate CBOR map key")
                    }
                }
                writeTypeAndLength(out, 5, encoded.size.toULong())
                for ((kb, vb) in encoded) {
                    out.write(kb, 0, kb.size)
                    out.write(vb, 0, vb.size)
                }
            }
            is CborValue.Bool -> out.write(if (value.value) 0xf5 else 0xf4)
            CborValue.Null -> out.write(0xf6)
        }
    }

    private fun writeTypeAndLength(
        out: ByteArrayOutputStream,
        major: Int,
        length: ULong,
    ) {
        val prefix = major shl 5
        when {
            length < 24uL -> out.write(prefix or length.toInt())
            length <= 0xffuL -> {
                out.write(prefix or 24)
                out.write(length.toInt())
            }
            length <= 0xffffuL -> {
                out.write(prefix or 25)
                out.write((length shr 8).toInt() and 0xff)
                out.write(length.toInt() and 0xff)
            }
            length <= 0xffff_ffffuL -> {
                out.write(prefix or 26)
                out.write(((length shr 24) and 0xffuL).toInt())
                out.write(((length shr 16) and 0xffuL).toInt())
                out.write(((length shr 8) and 0xffuL).toInt())
                out.write((length and 0xffuL).toInt())
            }
            else -> {
                out.write(prefix or 27)
                for (shift in 56 downTo 0 step 8) out.write(((length shr shift) and 0xffuL).toInt())
            }
        }
    }

    private fun compareBytesUnsigned(
        a: ByteArray,
        b: ByteArray,
    ): Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val x = a[i].toInt() and 0xff
            val y = b[i].toInt() and 0xff
            if (x != y) return x.compareTo(y)
        }
        return a.size.compareTo(b.size)
    }

    private class Reader(private val data: ByteArray) {
        private var pos = 0

        fun atEnd(): Boolean = pos == data.size

        fun read(depth: Int): CborValue {
            if (depth > MAX_DEPTH) throw WireFormatException("CBOR nesting exceeds $MAX_DEPTH")
            val initial = byte()
            val major = initial ushr 5
            val ai = initial and 0x1f
            if (ai in 28..30) throw WireFormatException("reserved CBOR additional info")
            if (ai == 31) throw WireFormatException("indefinite-length CBOR is forbidden")
            return when (major) {
                0 -> CborValue.UInt(readArgument(ai))
                1 -> throw WireFormatException("negative integers are forbidden")
                2 -> {
                    val len = checkedLen(readArgument(ai))
                    CborValue.Bytes(take(len).copyOf())
                }
                3 -> {
                    val len = checkedLen(readArgument(ai))
                    CborValue.Text(decodeUtf8Strict(take(len)))
                }
                4 -> {
                    val count = checkedCount(readArgument(ai))
                    val items = ArrayList<CborValue>(count)
                    repeat(count) { items += read(depth + 1) }
                    CborValue.Arr(items)
                }
                5 -> {
                    val count = checkedCount(readArgument(ai))
                    val entries = ArrayList<Pair<CborValue, CborValue>>(count)
                    var prevKeyBytes: ByteArray? = null
                    repeat(count) {
                        val start = pos
                        val key = read(depth + 1)
                        val keyBytes = data.copyOfRange(start, pos)
                        prevKeyBytes?.let { prev ->
                            if (compareBytesUnsigned(prev, keyBytes) >= 0) {
                                throw WireFormatException("CBOR map keys not strictly sorted canonically")
                            }
                        }
                        prevKeyBytes = keyBytes
                        val value = read(depth + 1)
                        entries += key to value
                    }
                    CborValue.Map(entries)
                }
                6 -> throw WireFormatException("CBOR tags are forbidden")
                else ->
                    when (ai) {
                        20 -> CborValue.Bool(false)
                        21 -> CborValue.Bool(true)
                        22 -> CborValue.Null
                        else -> throw WireFormatException("unsupported CBOR simple/float value")
                    }
            }
        }

        private fun readArgument(ai: Int): ULong =
            when {
                ai < 24 -> ai.toULong()
                ai == 24 -> {
                    val v = byte().toULong()
                    if (v < 24uL) throw WireFormatException("non-minimal CBOR integer/length")
                    v
                }
                ai == 25 -> {
                    val v = ((byte().toULong() shl 8) or byte().toULong())
                    if (v <= 0xffuL) throw WireFormatException("non-minimal CBOR integer/length")
                    v
                }
                ai == 26 -> {
                    val v = (
                        (byte().toULong() shl 24) or (byte().toULong() shl 16) or
                            (byte().toULong() shl 8) or byte().toULong()
                    )
                    if (v <= 0xffffuL) throw WireFormatException("non-minimal CBOR integer/length")
                    v
                }
                ai == 27 -> {
                    var v = 0uL
                    repeat(8) { v = (v shl 8) or byte().toULong() }
                    if (v <= 0xffff_ffffuL) throw WireFormatException("non-minimal CBOR integer/length")
                    v
                }
                else -> throw WireFormatException("invalid CBOR additional info")
            }

        private fun checkedLen(value: ULong): Int {
            if (value > MAX_BYTES.toULong()) throw WireFormatException("CBOR byte/text length exceeds cap")
            return value.toInt()
        }

        private fun checkedCount(value: ULong): Int {
            if (value > MAX_ITEMS.toULong()) throw WireFormatException("CBOR collection exceeds cap")
            return value.toInt()
        }

        private fun byte(): Int {
            if (pos >= data.size) throw WireFormatException("truncated CBOR")
            return data[pos++].toInt() and 0xff
        }

        private fun take(n: Int): ByteArray {
            if (n < 0 || pos > data.size - n) throw WireFormatException("truncated CBOR")
            val s = data.copyOfRange(pos, pos + n)
            pos += n
            return s
        }
    }

    private fun decodeUtf8Strict(bytes: ByteArray): String {
        val decoder =
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (e: CharacterCodingException) {
            throw WireFormatException("invalid UTF-8 in CBOR text", e)
        }
    }
}

/** Small helpers for building integer-keyed CBOR maps used by protocol schemas. */
class CborMapBuilder {
    private val entries = ArrayList<Pair<CborValue, CborValue>>()

    fun put(
        field: Int,
        value: CborValue,
    ): CborMapBuilder {
        if (field < 0) throw WireFormatException("negative field number")
        entries += CanonicalCbor.int(field) to value
        return this
    }

    fun put(
        field: Int,
        value: ULong,
    ): CborMapBuilder = put(field, CborValue.UInt(value))

    fun put(
        field: Int,
        value: Long,
    ): CborMapBuilder = put(field, CanonicalCbor.int(value))

    fun put(
        field: Int,
        value: Int,
    ): CborMapBuilder = put(field, CanonicalCbor.int(value))

    fun put(
        field: Int,
        value: ByteArray,
    ): CborMapBuilder = put(field, CborValue.Bytes(value))

    fun put(
        field: Int,
        value: String,
    ): CborMapBuilder = put(field, CborValue.Text(value))

    fun put(
        field: Int,
        value: Boolean,
    ): CborMapBuilder = put(field, CborValue.Bool(value))

    fun build(): CborValue.Map {
        val fields = entries.map { (k, _) -> (k as CborValue.UInt).value }
        if (fields.toSet().size != fields.size) throw WireFormatException("duplicate field number")
        return CborValue.Map(entries)
    }
}

fun CborValue.asMap(): CborValue.Map =
    this as? CborValue.Map
        ?: throw WireFormatException("expected CBOR map")

fun CborValue.Map.uint(field: Int): ULong =
    (get(field.toULong()) as? CborValue.UInt)?.value
        ?: throw WireFormatException("missing uint field $field")

fun CborValue.Map.bytes(field: Int): ByteArray =
    (get(field.toULong()) as? CborValue.Bytes)?.value
        ?: throw WireFormatException("missing bytes field $field")

fun CborValue.Map.text(field: Int): String =
    (get(field.toULong()) as? CborValue.Text)?.value
        ?: throw WireFormatException("missing text field $field")

fun CborValue.Map.bool(field: Int): Boolean =
    (get(field.toULong()) as? CborValue.Bool)?.value
        ?: throw WireFormatException("missing bool field $field")

fun CborValue.Map.nullableBytes(field: Int): ByteArray? =
    when (val v = get(field.toULong())) {
        null, CborValue.Null -> null
        is CborValue.Bytes -> v.value
        else -> throw WireFormatException("field $field is not bytes or null")
    }
