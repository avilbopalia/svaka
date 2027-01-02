package com.svaka.messenger.wire

/** Strict field accessors shared by canonical signed protocol records. */
fun CborValue.Map.fieldNumbers(): Set<Int> = entries.map { (k, _) ->
    val v = (k as CborValue.UInt).value
    require(v <= Int.MAX_VALUE.toULong()) { "field number out of range" }
    v.toInt()
}.toSet()

fun CborValue.Map.requireFields(expected: Set<Int>) {
    val actual = fieldNumbers()
    if (actual != expected) {
        throw WireFormatException("unexpected field set: expected $expected, got $actual")
    }
}

fun CborValue.Map.uintIn(field: Int, min: ULong, max: ULong): ULong {
    val value = uint(field)
    if (value < min || value > max) throw WireFormatException("field $field out of range [$min..$max]")
    return value
}

fun CborValue.Map.bytesExact(field: Int, length: Int): ByteArray {
    val value = bytes(field)
    if (value.size != length) throw WireFormatException("field $field must be $length bytes")
    return value
}

fun CborValue.Map.bytesMax(field: Int, min: Int, max: Int): ByteArray {
    val value = bytes(field)
    if (value.size < min || value.size > max) throw WireFormatException("field $field length out of range [$min..$max]")
    return value
}

fun CborValue.Map.array(field: Int): List<CborValue> =
    (get(field.toULong()) as? CborValue.Arr)?.items
        ?: throw WireFormatException("field $field must be an array")

fun CborValue.Map.textMax(field: Int, maxBytes: Int): String {
    val value = text(field)
    if (value.toByteArray(Charsets.UTF_8).size > maxBytes) throw WireFormatException("field $field exceeds $maxBytes bytes")
    return value
}

fun CborValue.Map.nullableText(field: Int, maxBytes: Int): String? =
    when (val value = get(field.toULong())) {
        null, CborValue.Null -> null
        is CborValue.Text -> {
            if (value.value.toByteArray(Charsets.UTF_8).size > maxBytes) {
                throw WireFormatException("field $field exceeds $maxBytes bytes")
            }
            value.value
        }
        else -> throw WireFormatException("field $field must be text or null")
    }

fun CborValue.Map.boolean(field: Int): Boolean = bool(field)

/** Decodes a canonical CBOR map and rejects all duplicate/non-canonical encodings. */
fun decodeCanonicalMap(bytes: ByteArray): CborValue.Map = CanonicalCbor.decodeCanonical(bytes).asMap()

/** Unsigned lexicographic byte order (§8.3.1 rule 5). */
object UnsignedBytes {
    val COMPARATOR: Comparator<ByteArray> = Comparator { a, b ->
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val x = a[i].toInt() and 0xff
            val y = b[i].toInt() and 0xff
            if (x != y) return@Comparator x.compareTo(y)
        }
        a.size.compareTo(b.size)
    }
}

/** Explicit helper for call sites that avoid star imports. */
fun bytes(map: CborValue.Map, field: Int): ByteArray = map.bytes(field)
