package com.svaka.messenger.security.attestation

import java.math.BigInteger

class DerFormatException(message: String) : Exception(message)

/**
 * Minimal strict DER reader for Android key attestation data (ASN.1 X.690).
 *
 * Defensive limits apply to every certificate extension and fuzzed input: no indefinite lengths,
 * no non-minimal lengths, no constructed primitive-string forms, bounded depth and element count,
 * and no trailing bytes. Tags are returned as class/constructed/number.
 */
class DerReader internal constructor(
    private val data: ByteArray,
    private var pos: Int,
    private val limit: Int,
    private val depth: Int,
) {
    constructor(data: ByteArray) : this(data, 0, data.size, 0)

    private fun remaining(): Int = limit - pos

    fun hasMore(): Boolean = pos < limit

    fun readElement(): DerElement {
        if (depth > MAX_DEPTH) throw DerFormatException("DER nesting exceeds $MAX_DEPTH")
        if (remaining() < 2) throw DerFormatException("truncated DER element")
        val start = pos
        val first = data[pos++].toInt() and 0xff
        val tagClass = first ushr 6
        val constructed = (first and 0x20) != 0
        var tagNumber = first and 0x1f
        if (tagNumber == 0x1f) {
            tagNumber = 0
            var count = 0
            while (true) {
                if (remaining() <= 0) throw DerFormatException("truncated high tag")
                val b = data[pos++].toInt() and 0xff
                if (count == 0 && (b and 0x7f) == 0) throw DerFormatException("non-minimal high tag")
                if (++count > 4) throw DerFormatException("tag number too large")
                tagNumber = (tagNumber shl 7) or (b and 0x7f)
                if ((b and 0x80) == 0) break
            }
            if (tagNumber < 31) throw DerFormatException("non-minimal tag encoding")
        }
        if (remaining() <= 0) throw DerFormatException("missing DER length")
        val lenByte = data[pos++].toInt() and 0xff
        val length: Int
        if ((lenByte and 0x80) == 0) {
            length = lenByte
        } else {
            val count = lenByte and 0x7f
            if (count == 0) throw DerFormatException("indefinite length not permitted in DER")
            if (count > 4) throw DerFormatException("length field too large")
            if (remaining() < count) throw DerFormatException("truncated DER length")
            if ((data[pos].toInt() and 0xff) == 0) throw DerFormatException("non-minimal DER length")
            var l = 0
            repeat(count) { l = (l shl 8) or (data[pos++].toInt() and 0xff) }
            if (l < 0) throw DerFormatException("DER length overflow")
            if (l < 0x80) throw DerFormatException("non-minimal long-form DER length")
            length = l
        }
        if (length > remaining()) throw DerFormatException("DER element extends past container")
        if (length > MAX_ELEMENT_BYTES) throw DerFormatException("DER element exceeds max size")
        val contentStart = pos
        val contentEnd = pos + length
        pos = contentEnd
        val raw = data.copyOfRange(start, contentEnd)
        val content = data.copyOfRange(contentStart, contentEnd)
        validatePrimitive(tagClass, constructed, tagNumber, content)
        return DerElement(tagClass, constructed, tagNumber, content, raw, depth)
    }

    fun readExpected(tagClass: Int, tagNumber: Int, constructed: Boolean? = null): DerElement {
        val e = readElement()
        if (e.tagClass != tagClass || e.tagNumber != tagNumber) {
            throw DerFormatException("unexpected DER tag class=${e.tagClass} number=${e.tagNumber}")
        }
        if (constructed != null && e.constructed != constructed) {
            throw DerFormatException("unexpected DER form for tag ${e.tagNumber}")
        }
        return e
    }

    fun readSequence(): DerReader {
        val e = readExpected(CLASS_UNIVERSAL, TAG_SEQUENCE, constructed = true)
        return e.reader()
    }

    fun readInteger(): BigInteger {
        val e = readExpected(CLASS_UNIVERSAL, TAG_INTEGER, constructed = false)
        if (e.content.isEmpty()) throw DerFormatException("empty INTEGER")
        if (e.content.size > 1) {
            val a = e.content[0].toInt() and 0xff
            val b = e.content[1].toInt() and 0xff
            if ((a == 0x00 && (b and 0x80) == 0) || (a == 0xff && (b and 0x80) != 0)) {
                throw DerFormatException("non-minimal INTEGER")
            }
        }
        return BigInteger(e.content)
    }

    fun readInt(): Int {
        val v = readInteger()
        if (v.bitLength() > 31) throw DerFormatException("INTEGER exceeds Int range")
        return v.toInt()
    }

    fun readEnumerated(): Int {
        val e = readExpected(CLASS_UNIVERSAL, TAG_ENUMERATED, constructed = false)
        if (e.content.isEmpty()) throw DerFormatException("empty ENUMERATED")
        val v = BigInteger(e.content)
        if (v.bitLength() > 31) throw DerFormatException("ENUMERATED exceeds Int range")
        return v.toInt()
    }

    fun readOctetString(): ByteArray = readExpected(CLASS_UNIVERSAL, TAG_OCTET_STRING, constructed = false).content

    fun readBoolean(): Boolean {
        val e = readExpected(CLASS_UNIVERSAL, TAG_BOOLEAN, constructed = false)
        if (e.content.size != 1) throw DerFormatException("BOOLEAN must be one byte")
        return when (e.content[0].toInt() and 0xff) {
            0x00 -> false
            0xff -> true
            else -> throw DerFormatException("non-canonical BOOLEAN")
        }
    }

    fun readNull() {
        val e = readExpected(CLASS_UNIVERSAL, TAG_NULL, constructed = false)
        if (e.content.isNotEmpty()) throw DerFormatException("NULL must have empty content")
    }

    fun assertEnd() {
        if (pos != limit) throw DerFormatException("trailing DER bytes")
    }

    fun readAllElements(): List<DerElement> {
        if (depth > MAX_DEPTH) throw DerFormatException("DER nesting exceeds $MAX_DEPTH")
        val out = ArrayList<DerElement>()
        while (hasMore()) {
            if (out.size >= MAX_ELEMENTS) throw DerFormatException("too many DER elements")
            out += readElement()
        }
        return out
    }

    private fun validatePrimitive(tagClass: Int, constructed: Boolean, tagNumber: Int, content: ByteArray) {
        if (tagClass != CLASS_UNIVERSAL) return
        when (tagNumber) {
            TAG_BOOLEAN -> {
                if (constructed || content.size != 1) throw DerFormatException("invalid BOOLEAN")
                val v = content[0].toInt() and 0xff
                if (v != 0x00 && v != 0xff) throw DerFormatException("non-canonical BOOLEAN")
            }
            TAG_INTEGER, TAG_ENUMERATED -> {
                if (constructed || content.isEmpty()) throw DerFormatException("invalid INTEGER/ENUMERATED")
                if (content.size > 1) {
                    val a = content[0].toInt() and 0xff
                    val b = content[1].toInt() and 0xff
                    if ((a == 0x00 && (b and 0x80) == 0) || (a == 0xff && (b and 0x80) != 0)) {
                        throw DerFormatException("non-minimal INTEGER/ENUMERATED")
                    }
                }
            }
            TAG_OCTET_STRING -> {
                if (constructed) throw DerFormatException("constructed OCTET STRING not permitted in DER")
            }
            TAG_NULL -> {
                if (constructed || content.isNotEmpty()) throw DerFormatException("invalid NULL")
            }
            TAG_SEQUENCE, TAG_SET -> {
                if (!constructed) throw DerFormatException("SEQUENCE/SET must be constructed")
            }
        }
    }

    companion object {
        const val CLASS_UNIVERSAL = 0
        const val CLASS_APPLICATION = 1
        const val CLASS_CONTEXT = 2
        const val CLASS_PRIVATE = 3
        const val TAG_BOOLEAN = 1
        const val TAG_INTEGER = 2
        const val TAG_OCTET_STRING = 4
        const val TAG_NULL = 5
        const val TAG_ENUMERATED = 10
        const val TAG_SEQUENCE = 16
        const val TAG_SET = 17
        const val MAX_DEPTH = 24
        const val MAX_ELEMENTS = 512
        const val MAX_ELEMENT_BYTES = 64 * 1024
    }
}

data class DerElement(
    val tagClass: Int,
    val constructed: Boolean,
    val tagNumber: Int,
    val content: ByteArray,
    val raw: ByteArray,
    private val depth: Int,
) {
    fun reader(): DerReader = DerReader(content, 0, content.size, depth + 1)
}
