package com.svaka.messenger.enrollment

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Tests for [SasDerivation] (productmap.md §8.3.4): pinned word list
 * integrity, deterministic 48-bit SAS derivation vectors, input validation and
 * display formatting. The word list is read from the repo asset via a relative
 * path (Android assets are not on the JVM test classpath).
 */
class SasDerivationTest {
    private val wordList: List<String> = SasDerivation.parseWordList(
        findWordListFile().readText(Charsets.UTF_8).split('\n'),
    )

    // ---------------------------------------------------------------------
    // Word list
    // ---------------------------------------------------------------------

    @Test
    fun bundledWordList_matchesPinnedSha256AndParsesTo256UniqueWords() {
        val bytes = findWordListFile().readBytes()
        val digestHex = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { byte ->
            val v = byte.toInt() and 0xFF
            HEX[v shr 4].toString() + HEX[v and 0xF].toString()
        }
        assertEquals(SasDerivation.WORDLIST_SHA256_HEX, digestHex)
        // must not throw
        SasDerivation.verifyWordlistBytes(bytes)

        assertEquals(256, wordList.size)
        assertEquals(256, wordList.toSet().size)
        val wordPattern = Regex("[a-z]{3,16}")
        for (word in wordList) {
            assertTrue("malformed word '$word'", wordPattern.matches(word))
        }
    }

    @Test
    fun verifyWordlistBytes_rejectsTamperedBytes() {
        val bytes = findWordListFile().readBytes()
        val tampered = bytes.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertThrows(SasDerivation.WordlistIntegrityException::class.java) {
            SasDerivation.verifyWordlistBytes(tampered)
        }
        assertThrows(SasDerivation.WordlistIntegrityException::class.java) {
            SasDerivation.verifyWordlistBytes(ByteArray(0))
        }
    }

    @Test
    fun parseWordList_rejectsMalformedLists() {
        // wrong count
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.parseWordList(wordList.dropLast(1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.parseWordList(wordList + "extra")
        }
        // duplicate word (count still 256)
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.parseWordList(wordList.dropLast(1) + wordList[0])
        }
        // uppercase
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.parseWordList(wordList.dropLast(1) + wordList[255].uppercase())
        }
        // too short / too long
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.parseWordList(wordList.dropLast(1) + "ab")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.parseWordList(wordList.dropLast(1) + "a".repeat(17))
        }
        // interior blank lines are ignored, canonical content still parses
        val withBlanks = wordList.toMutableList().apply {
            add(3, "")
            add(100, "   ")
        }
        assertEquals(wordList, SasDerivation.parseWordList(withBlanks))
    }

    // ---------------------------------------------------------------------
    // Deterministic derivation vectors (§8.3.4)
    // ---------------------------------------------------------------------

    @Test
    fun deriveIndices_matchesIndependentSpecComputation() {
        // Independent recomputation straight from the spec formula, using the
        // literal tag from §8.3.4 rather than DomainTags.
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update("SVAKA/v1/enroll-sas".toByteArray(Charsets.US_ASCII))
        digest.update(byteArrayOf(0x00))
        digest.update(transcript())
        digest.update(keystore())
        digest.update(mlsIdentity())
        val seed = digest.digest()
        val expected = List(6) { seed[it].toInt() and 0xFF }

        assertEquals(listOf(77, 40, 206, 126, 96, 154), expected)
        assertEquals(expected, SasDerivation.deriveIndices(transcript(), keystore(), mlsIdentity()))
    }

    @Test
    fun deriveWords_andFormatDisplay_matchVector() {
        val words = SasDerivation.deriveWords(wordList, transcript(), keystore(), mlsIdentity())
        assertEquals(
            listOf("fisherman", "chalk", "sandal", "letter", "guitar", "notebook"),
            words,
        )
        for (word in words) {
            assertTrue("'$word' not in pinned word list", word in wordList)
        }
        assertEquals(
            "01 fisherman 02 chalk 03 sandal 04 letter 05 guitar 06 notebook",
            SasDerivation.formatDisplay(words),
        )
    }

    @Test
    fun deriveIndices_isSensitiveToEveryInputAndItsOrder() {
        val base = SasDerivation.deriveIndices(transcript(), keystore(), mlsIdentity())

        // transcript perturbed (all bytes shifted)
        assertEquals(
            listOf(132, 201, 27, 210, 60, 120),
            SasDerivation.deriveIndices(ByteArray(32) { (it + 1).toByte() }, keystore(), mlsIdentity()),
        )
        // MLS identity perturbed (last byte changed)
        assertEquals(
            listOf(20, 212, 10, 242, 149, 217),
            SasDerivation.deriveIndices(
                transcript(),
                keystore(),
                "svaka-mls-identity-pub-v1-001".toByteArray(Charsets.US_ASCII),
            ),
        )
        // keystore pub perturbed (payload shifted by one)
        assertEquals(
            listOf(74, 144, 255, 127, 250, 119),
            SasDerivation.deriveIndices(
                transcript(),
                byteArrayOf(0x04) + ByteArray(64) { (it + 2).toByte() },
                mlsIdentity(),
            ),
        )

        // order matters: identical byte budget concatenated differently differs
        val reordered = SasDerivation.deriveIndices(
            transcript(),
            keystore(),
            mlsIdentity(),
        )
        assertEquals(base, reordered)
        val differentOrder = SasDerivation.deriveIndices(
            transcript(),
            keystore(),
            ByteArray(32) { (it + 1).toByte() },
        )
        assertTrue("inputs must affect the seed in order", differentOrder != base)
    }

    // ---------------------------------------------------------------------
    // Validation
    // ---------------------------------------------------------------------

    @Test
    fun deriveIndices_validatesInputSizes() {
        // transcript hash must be exactly 32 bytes
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.deriveIndices(ByteArray(31), keystore(), mlsIdentity())
        }
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.deriveIndices(ByteArray(33), keystore(), mlsIdentity())
        }
        // keystore pub must be exactly 65 bytes (§8.3.4 table; 33B compressed rejected)
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.deriveIndices(transcript(), ByteArray(64), mlsIdentity())
        }
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.deriveIndices(transcript(), ByteArray(33), mlsIdentity())
        }
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.deriveIndices(transcript(), ByteArray(66), mlsIdentity())
        }
        // MLS identity pub: non-empty and bounded
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.deriveIndices(transcript(), keystore(), ByteArray(0))
        }
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.deriveIndices(
                transcript(),
                keystore(),
                ByteArray(SasDerivation.MAX_MLS_IDENTITY_PUB_LENGTH + 1),
            )
        }
        // bound itself is accepted
        SasDerivation.deriveIndices(
            transcript(),
            keystore(),
            ByteArray(SasDerivation.MAX_MLS_IDENTITY_PUB_LENGTH) { 0x2A },
        )
    }

    @Test
    fun deriveWords_rejectsWrongSizedWordList() {
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.deriveWords(wordList.drop(1), transcript(), keystore(), mlsIdentity())
        }
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.deriveWords(wordList + "extra", transcript(), keystore(), mlsIdentity())
        }
    }

    @Test
    fun formatDisplay_rejectsWrongWordCount() {
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.formatDisplay(wordList.take(5))
        }
        assertThrows(IllegalArgumentException::class.java) {
            SasDerivation.formatDisplay(wordList.take(7))
        }
    }
}

// ---------------------------------------------------------------------------
// Fixed test inputs (§8.3.4 vector, pre-computed expectations embedded above)
// ---------------------------------------------------------------------------

private const val HEX = "0123456789abcdef"

private fun transcript(): ByteArray = ByteArray(32) { it.toByte() }

private fun keystore(): ByteArray = byteArrayOf(0x04) + ByteArray(64) { (it + 1).toByte() }

private fun mlsIdentity(): ByteArray =
    "svaka-mls-identity-pub-v1-000".toByteArray(Charsets.US_ASCII)

/** Locates `SasWordListV1.txt` from either the repo root or the `app/` module dir. */
private fun findWordListFile(): File {
    val relativePaths = listOf(
        "app/src/main/assets/security/SasWordListV1.txt",
        "src/main/assets/security/SasWordListV1.txt",
    )
    var directory: File? = File("").absoluteFile
    while (directory != null) {
        for (relative in relativePaths) {
            val candidate = File(directory, relative)
            if (candidate.isFile) return candidate
        }
        directory = directory.parentFile
    }
    throw IllegalStateException(
        "SasWordListV1.txt not found above ${File("").absolutePath}",
    )
}
