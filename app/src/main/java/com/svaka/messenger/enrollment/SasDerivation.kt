package com.svaka.messenger.enrollment

import android.content.Context
import com.svaka.messenger.crypto.DomainTags
import java.security.MessageDigest

/**
 * Canonical enrollment SAS (short authentication string) derivation,
 * spec productmap.md §8.3.4:
 *
 * ```
 * sasSeed  = SHA-256("SVAKA/v1/enroll-sas\u0000" || transcriptHash(32B)
 *                    || joinerKeystorePubSec1(65B) || joinerMlsIdentityPub)
 * indices  = first 6 bytes of sasSeed, each read as an unsigned index 0..255
 * words    = wordList[indices[0]] .. wordList[indices[5]]   // SasWordListV1, 256 words
 * display  = "01 word ... 06 word"                          // fixed order, both devices
 * ```
 *
 * Entropy: `log2(256^6) = 48` bits (§8.3.4).
 *
 * ## API
 *
 * - [deriveIndices] — pure derivation: validates all inputs, returns the six
 *   unsigned byte indices in seed order.
 * - [deriveWords] — [deriveIndices] mapped through a word list; the
 *   `wordList` overload is pure (unit-testable), the `context` overload loads
 *   and verifies the bundled asset first.
 * - [formatDisplay] — renders `01 <word> 02 <word> ... 06 <word>`.
 * - [parseWordList] — strict parser: exactly 256 unique lowercase words.
 * - [loadFromAssets] — Android loader: reads
 *   [WORDLIST_ASSET_PATH], verifies the pinned SHA-256, then parses.
 * - [verifyWordlistBytes] — constant-time check against [WORDLIST_SHA256_HEX].
 *
 * Validation failures throw [IllegalArgumentException]; a word-list hash
 * mismatch throws [WordlistIntegrityException].
 */
object SasDerivation {
    /** Number of SAS words displayed (48 bits of entropy). */
    const val WORD_COUNT: Int = 6

    /** The bundled word list contains exactly 256 words (8 bits per index). */
    const val WORDLIST_SIZE: Int = 256

    /** Asset path of `SasWordListV1`. */
    const val WORDLIST_ASSET_PATH: String = "security/SasWordListV1.txt"

    /**
     * Pinned SHA-256 (lowercase hex) of the exact bytes of
     * [WORDLIST_ASSET_PATH]. All builds must produce identical words
     * (§8.3.4 "wordlistVersion = 1 ... hashed in protocol spec").
     */
    const val WORDLIST_SHA256_HEX: String =
        "0e23610dc5b0810165cf3bf4f2b32693d3cb44d8fef46a0123228166717ff77a"

    /** `transcriptHash` is always a SHA-256 output (§8.3.4). */
    const val TRANSCRIPT_HASH_LENGTH: Int = 32

    /** `joinerKeystorePubSec1` is an uncompressed P-256 SEC1 point (§8.3.4). */
    const val KEYSTORE_PUB_SEC1_LENGTH: Int = 65

    /**
     * Upper bound for `joinerMlsIdentityPub` (MLS HPKE/identity keys are far
     * smaller; the bound rejects accidental garbage input without pinning a
     * single MLS suite).
     */
    const val MAX_MLS_IDENTITY_PUB_LENGTH: Int = 1024

    /** A bundled word-list file whose SHA-256 does not match the pin. */
    class WordlistIntegrityException(message: String) : IllegalStateException(message)

    @Volatile
    private var cachedWordList: List<String>? = null

    // ---------------------------------------------------------------------
    // Derivation
    // ---------------------------------------------------------------------

    /**
     * Pure derivation of the six unsigned word-list indices from the SAS seed.
     *
     * @throws IllegalArgumentException if `transcriptHash` is not exactly
     *   [TRANSCRIPT_HASH_LENGTH] bytes, `joinerKeystorePubSec1` is not exactly
     *   [KEYSTORE_PUB_SEC1_LENGTH] bytes, or `joinerMlsIdentityPub` is empty
     *   or longer than [MAX_MLS_IDENTITY_PUB_LENGTH] bytes.
     */
    fun deriveIndices(
        transcriptHash: ByteArray,
        joinerKeystorePubSec1: ByteArray,
        joinerMlsIdentityPub: ByteArray,
    ): List<Int> {
        require(transcriptHash.size == TRANSCRIPT_HASH_LENGTH) {
            "transcriptHash must be $TRANSCRIPT_HASH_LENGTH bytes, got ${transcriptHash.size}"
        }
        require(joinerKeystorePubSec1.size == KEYSTORE_PUB_SEC1_LENGTH) {
            "joinerKeystorePubSec1 must be $KEYSTORE_PUB_SEC1_LENGTH bytes " +
                "(uncompressed SEC1), got ${joinerKeystorePubSec1.size}"
        }
        require(joinerMlsIdentityPub.isNotEmpty()) {
            "joinerMlsIdentityPub must not be empty"
        }
        require(joinerMlsIdentityPub.size <= MAX_MLS_IDENTITY_PUB_LENGTH) {
            "joinerMlsIdentityPub exceeds $MAX_MLS_IDENTITY_PUB_LENGTH bytes"
        }

        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(DomainTags.ENROLL_SAS)
        digest.update(transcriptHash)
        digest.update(joinerKeystorePubSec1)
        digest.update(joinerMlsIdentityPub)
        val seed = digest.digest()
        return List(WORD_COUNT) { seed[it].toInt() and 0xFF }
    }

    /**
     * Maps [deriveIndices] through [wordList] and returns the six SAS words in
     * seed order.
     *
     * @param wordList exactly 256 words (see [parseWordList]).
     * @throws IllegalArgumentException on invalid derivation inputs or an
     *   invalid word list.
     */
    fun deriveWords(
        wordList: List<String>,
        transcriptHash: ByteArray,
        joinerKeystorePubSec1: ByteArray,
        joinerMlsIdentityPub: ByteArray,
    ): List<String> {
        require(wordList.size == WORDLIST_SIZE) {
            "wordList must contain $WORDLIST_SIZE words, got ${wordList.size}"
        }
        val indices = deriveIndices(transcriptHash, joinerKeystorePubSec1, joinerMlsIdentityPub)
        return indices.map { wordList[it] }
    }

    /**
     * Convenience overload that loads (and integrity-checks) the bundled
     * [WORDLIST_ASSET_PATH] from [context] before deriving.
     */
    fun deriveWords(
        context: Context,
        transcriptHash: ByteArray,
        joinerKeystorePubSec1: ByteArray,
        joinerMlsIdentityPub: ByteArray,
    ): List<String> = deriveWords(
        loadFromAssets(context),
        transcriptHash,
        joinerKeystorePubSec1,
        joinerMlsIdentityPub,
    )

    /**
     * Renders the six words with fixed two-digit position prefixes so
     * transposition between devices is obvious (§8.3.4 step 4):
     * `01 wordA 02 wordB ... 06 wordF`.
     *
     * @throws IllegalArgumentException if [words] does not contain exactly
     *   [WORD_COUNT] entries.
     */
    fun formatDisplay(words: List<String>): String {
        require(words.size == WORD_COUNT) {
            "expected $WORD_COUNT SAS words, got ${words.size}"
        }
        return words.mapIndexed { index, word -> "${(index + 1).toString().padStart(2, '0')} $word" }
            .joinToString(" ")
    }

    // ---------------------------------------------------------------------
    // Word list
    // ---------------------------------------------------------------------

    /**
     * Strictly parses the raw lines of `SasWordListV1` into the canonical
     * 256-word list. Blank lines (e.g. a trailing newline) are ignored; every
     * remaining line must be a lowercase ASCII word of 3–16 letters and all
     * words must be unique.
     *
     * @throws IllegalArgumentException unless exactly [WORDLIST_SIZE] unique,
     *   well-formed words are present.
     */
    fun parseWordList(lines: List<String>): List<String> {
        val words = lines.map { it.trim() }.filter { it.isNotEmpty() }
        require(words.size == WORDLIST_SIZE) {
            "word list must contain exactly $WORDLIST_SIZE words, got ${words.size}"
        }
        val wordPattern = Regex("[a-z]{3,16}")
        for (word in words) {
            require(wordPattern.matches(word)) { "malformed word list entry: '$word'" }
        }
        require(words.toSet().size == WORDLIST_SIZE) { "word list contains duplicate words" }
        return words
    }

    /**
     * Verifies [bytes] against the pinned [WORDLIST_SHA256_HEX] using a
     * constant-time comparison ([MessageDigest.isEqual]).
     *
     * @throws WordlistIntegrityException if the hash does not match.
     */
    fun verifyWordlistBytes(bytes: ByteArray) {
        val expected = hexToBytes(WORDLIST_SHA256_HEX)
        val actual = MessageDigest.getInstance("SHA-256").digest(bytes)
        if (!MessageDigest.isEqual(actual, expected)) {
            throw WordlistIntegrityException(
                "word list SHA-256 mismatch: expected $WORDLIST_SHA256_HEX",
            )
        }
    }

    /**
     * Loads, integrity-verifies and parses the bundled word list. The parsed
     * list is cached in memory after the first successful load.
     *
     * @throws WordlistIntegrityException if the asset bytes do not hash to
     *   [WORDLIST_SHA256_HEX].
     * @throws IllegalArgumentException if the verified bytes do not parse to
     *   256 unique words.
     */
    fun loadFromAssets(context: Context): List<String> {
        cachedWordList?.let { return it }
        val bytes = context.assets.open(WORDLIST_ASSET_PATH).use { it.readBytes() }
        verifyWordlistBytes(bytes)
        val words = parseWordList(String(bytes, Charsets.UTF_8).split('\n'))
        cachedWordList = words
        return words
    }

    /** Decodes lowercase/uppercase hex to bytes. */
    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "hex string must have even length" }
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[2 * i], 16)
            val lo = Character.digit(hex[2 * i + 1], 16)
            require(hi >= 0 && lo >= 0) { "invalid hex character at index ${2 * i}" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
