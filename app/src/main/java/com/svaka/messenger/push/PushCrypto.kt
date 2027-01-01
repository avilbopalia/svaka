package com.svaka.messenger.push

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * RFC 8291 (Web Push Message Encryption) encoder/decoder built on the RFC 8188 `aes128gcm`
 * content coding.
 *
 * Production shape (LLD §8.3.8): every push body is a *single* AES-128-GCM record of exactly
 * [RECORD_SIZE] octets, so the HTTP body is always [BODY_LENGTH] bytes and its length leaks
 * nothing about the ticket inside.
 *
 * ```
 * body      = header(86) || ciphertext(3072)
 * header    = salt(16) || rs(4, BE) || idlen(1, 0x41) || keyid = as_public(65)
 * record pt = ticket(P) || 0x02 || 0x00 * (RECORD_SIZE - 17 - P)
 * ciphertext= AES-128-GCM(CEK, NONCE, record pt)          // 16-octet tag appended
 * ```
 *
 * Key material follows RFC 8291 §3.3 and RFC 8188 §2.3:
 *
 * ```
 * ecdh_secret = ECDH(as_private, ua_public)                     // JCA KeyAgreement("ECDH")
 * PRK_key     = HMAC-SHA-256(auth_secret, ecdh_secret)          // HKDF-Extract
 * IKM         = HKDF-Expand(PRK_key, "WebPush: info" || 0x00 || ua_public || as_public, 32)
 * PRK         = HMAC-SHA-256(salt, IKM)                         // HKDF-Extract
 * CEK         = HKDF-Expand(PRK, "Content-Encoding: aes128gcm" || 0x00, 16)
 * NONCE       = HKDF-Expand(PRK, "Content-Encoding: nonce" || 0x00, 12) XOR SEQ
 * ```
 *
 * Pure Kotlin/JVM standard library plus JCA only (`Mac`, `Cipher`, `KeyAgreement`), so the
 * same code runs on a JVM unit test and on Android (API 30+): no BouncyCastle, no
 * Conscrypt-specific API, no Tink. Tink's `Aead` generates its own nonce and therefore cannot
 * produce the RFC 8188 deterministic nonce.
 *
 * Secret intermediates (ECDH secret, IKM, PRK, CEK, record plaintext) are wiped in `finally`
 * blocks where feasible; the JVM offers no guarantee beyond best effort.
 */
object PushCrypto {
    /** Content coding name sent in the `Content-Encoding` request header. */
    const val CONTENT_ENCODING: String = "aes128gcm"

    /** Fixed record size used for every production push body. */
    const val RECORD_SIZE: Int = 3072

    /** `salt` field length (RFC 8188 §2.1). */
    const val SALT_LENGTH: Int = 16

    /** RFC 8291 §3.2: the authentication secret is exactly 16 octets. */
    const val AUTH_SECRET_LENGTH: Int = 16

    /** Uncompressed SEC1 P-256 point: `0x04 || X(32) || Y(32)`. */
    const val PUBLIC_KEY_LENGTH: Int = 65

    /** `salt(16) + rs(4) + idlen(1) + keyid(65)`. */
    const val HEADER_LENGTH: Int = SALT_LENGTH + 4 + 1 + PUBLIC_KEY_LENGTH

    /** `HEADER_LENGTH + RECORD_SIZE` — the only body size a production push ever emits. */
    const val BODY_LENGTH: Int = HEADER_LENGTH + RECORD_SIZE

    /**
     * Largest ticket that fits one record: content is capped at `rs - 17` (RFC 8188 §2) so that
     * `content || 0x02 || zeros` still leaves room for the 16-octet GCM tag. For [RECORD_SIZE]
     * this is 3055 octets.
     */
    const val MAX_PLAINTEXT_LENGTH: Int = RECORD_SIZE - 17

    /** AES-128 key length. */
    const val CEK_LENGTH: Int = 16

    /** 96-bit GCM nonce length. */
    const val NONCE_LENGTH: Int = 12

    /** GCM authentication tag length in octets. */
    const val TAG_LENGTH_BYTES: Int = 16

    /** GCM authentication tag length in bits (`GCMParameterSpec` argument). */
    const val TAG_LENGTH_BITS: Int = TAG_LENGTH_BYTES * 8

    /** P-256 scalar length in octets. */
    const val SCALAR_LENGTH: Int = 32

    /**
     * Minimum valid `rs`: one padding-delimiter octet plus the 16-octet tag. A record cannot be
     * smaller than this, and a record plaintext cannot exceed `rs - 16` octets.
     */
    const val MIN_RECORD_SIZE: Int = 1 + TAG_LENGTH_BYTES

    /** Upper bound accepted by [decrypt], to cap allocation on hostile input. */
    const val MAX_BODY_LENGTH: Int = 1 shl 20

    /** Padding delimiter for a record that is *not* the last one (RFC 8188 §2.2). */
    const val PADDING_DELIMITER_INTERMEDIATE: Int = 0x01

    /** Padding delimiter for the final record (RFC 8188 §2.2). */
    const val PADDING_DELIMITER_FINAL: Int = 0x02

    private const val CURVE_NAME = "secp256r1"
    private const val KEY_INFO_PREFIX = "WebPush: info"
    private val KEY_INFO_SEPARATOR: ByteArray = byteArrayOf(0x00)
    private val CEK_INFO: ByteArray =
        "Content-Encoding: aes128gcm".toByteArray(Charsets.US_ASCII) + KEY_INFO_SEPARATOR
    private val NONCE_INFO: ByteArray =
        "Content-Encoding: nonce".toByteArray(Charsets.US_ASCII) + KEY_INFO_SEPARATOR
    private val HKDF_COUNTER_ONE: ByteArray = byteArrayOf(0x01)
    private const val HKDF_HASH_LENGTH: Int = 32
    private const val HKDF_MAX_OUTPUT: Int = 255 * HKDF_HASH_LENGTH

    private val secureRandom = SecureRandom()

    /**
     * P-256 domain parameters resolved once from the platform EC provider. Reading them from a
     * generated key pair (rather than `AlgorithmParameters.getInstance("EC")`) keeps the code
     * portable across the JVM and the Android providers.
     */
    private val p256: ECParameterSpec by lazy { loadP256Parameters() }

    private fun loadP256Parameters(): ECParameterSpec {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec(CURVE_NAME), secureRandom)
        val keyPair = generator.generateKeyPair()
        return (keyPair.public as ECPublicKey).params
    }

    // ---------------------------------------------------------------------------------------
    // Encryption
    // ---------------------------------------------------------------------------------------

    /** Fresh 16-octet salt. A new salt MUST be used for every body (RFC 8188 §2.1). */
    fun generateSalt(): ByteArray = ByteArray(SALT_LENGTH).also { secureRandom.nextBytes(it) }

    /**
     * Encrypts [plaintext] into the fixed 3,158-octet production body.
     *
     * @param uaPublic uncompressed 65-octet user-agent (receiver) public key.
     * @param authSecret 16-octet authentication secret shared with the receiver.
     * @param salt 16-octet salt; must be unique per body for the same input keying material.
     * @param plaintext ticket bytes, at most [MAX_PLAINTEXT_LENGTH].
     * @param ephemeral fresh P-256 key pair; its public key becomes the RFC 8188 `keyid`.
     * @return `header(86) || ciphertext(3072)`, exactly [BODY_LENGTH] octets.
     * @throws IllegalArgumentException if an input has the wrong length, [plaintext] exceeds
     * [MAX_PLAINTEXT_LENGTH], or a public key is not a valid P-256 point.
     */
    fun encrypt(
        uaPublic: ByteArray,
        authSecret: ByteArray,
        salt: ByteArray,
        plaintext: ByteArray,
        ephemeral: EphemeralKeyPair,
    ): ByteArray {
        require(plaintext.size <= MAX_PLAINTEXT_LENGTH) {
            "plaintext of ${plaintext.size} octets exceeds the $MAX_PLAINTEXT_LENGTH octet maximum for rs=$RECORD_SIZE"
        }
        return encodeBody(
            uaPublic = uaPublic,
            authSecret = authSecret,
            salt = salt,
            plaintext = plaintext,
            ephemeral = ephemeral,
            recordSize = RECORD_SIZE,
            padToRecordSize = true,
        )
    }

    /** [encrypt] that generates the ephemeral P-256 key pair internally. */
    fun encryptWithFreshEphemeral(
        uaPublic: ByteArray,
        authSecret: ByteArray,
        salt: ByteArray,
        plaintext: ByteArray,
    ): ByteArray = encrypt(uaPublic, authSecret, salt, plaintext, EphemeralKeyPair.generate())

    /**
     * Low-level RFC 8188 single-record encoder.
     *
     * Exposed so tests can reproduce the RFC 8291 §5 example byte for byte: that example uses
     * `rs = 4096` and a final record carrying only the delimiter octet, which RFC 8188 allows
     * ("the final record can be smaller than the record size"). Production callers use
     * [encrypt], which always emits [RECORD_SIZE]-octet records with full padding.
     *
     * @param recordSize the `rs` value written into the header; must be >= [MIN_RECORD_SIZE].
     * @param padToRecordSize when `true` the record plaintext is zero-padded to
     * `recordSize - TAG_LENGTH_BYTES`; when `false` only the `0x02` delimiter is appended.
     */
    fun encodeBody(
        uaPublic: ByteArray,
        authSecret: ByteArray,
        salt: ByteArray,
        plaintext: ByteArray,
        ephemeral: EphemeralKeyPair,
        recordSize: Int = RECORD_SIZE,
        padToRecordSize: Boolean = true,
    ): ByteArray {
        require(recordSize >= MIN_RECORD_SIZE) {
            "record size $recordSize is below the $MIN_RECORD_SIZE octet minimum"
        }
        require(plaintext.size <= recordSize - 17) {
            "plaintext of ${plaintext.size} octets exceeds the ${recordSize - 17} octet maximum for rs=$recordSize"
        }
        decodePublicPoint(uaPublic)
        decodePublicPoint(ephemeral.publicPoint)
        require(authSecret.size == AUTH_SECRET_LENGTH) {
            "authentication secret must be $AUTH_SECRET_LENGTH octets, was ${authSecret.size}"
        }
        require(salt.size == SALT_LENGTH) { "salt must be $SALT_LENGTH octets, was ${salt.size}" }

        val ecdhSecret = ecdhSharedSecret(ephemeral.privateScalar, uaPublic)
        val keys = deriveContentKeys(authSecret, salt, ecdhSecret, uaPublic, ephemeral.publicPoint)
        var recordPlain: ByteArray? = null
        try {
            recordPlain = buildRecordPlaintext(plaintext, recordSize, padToRecordSize)
            val sealed = seal(keys.cek, keys.nonce, recordPlain)
            return buildHeader(salt, recordSize, ephemeral.publicPoint) + sealed
        } finally {
            zeroize(ecdhSecret)
            keys.zeroize()
            recordPlain?.let { zeroize(it) }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Decryption (receiver side / self-test)
    // ---------------------------------------------------------------------------------------

    /**
     * Decrypts an `aes128gcm` body produced for the receiver identified by [uaPrivateScalar].
     *
     * Handles any number of records: every record but the last is exactly `rs` octets, the final
     * record may be shorter. Per-record nonces XOR the record sequence number into the derived
     * nonce (RFC 8188 §2.3) and padding is stripped by locating the last non-zero octet of each
     * record (RFC 8188 §2.2).
     *
     * @param uaPrivateScalar 32-octet receiver P-256 private scalar; its public key is derived
     * locally for the RFC 8291 `key_info` string.
     * @throws IllegalArgumentException on structural errors (lengths, key id, record sizes).
     * @throws javax.crypto.AEADBadTagException if authentication fails.
     */
    fun decrypt(body: ByteArray, uaPrivateScalar: ByteArray, authSecret: ByteArray): ByteArray {
        require(body.size >= HEADER_LENGTH + MIN_RECORD_SIZE) {
            "aes128gcm body is too short: ${body.size} octets"
        }
        require(body.size <= MAX_BODY_LENGTH) {
            "aes128gcm body of ${body.size} octets exceeds the $MAX_BODY_LENGTH octet limit"
        }
        require(authSecret.size == AUTH_SECRET_LENGTH) {
            "authentication secret must be $AUTH_SECRET_LENGTH octets, was ${authSecret.size}"
        }

        val salt = body.copyOfRange(0, SALT_LENGTH)
        val recordSize = readUint32(body, SALT_LENGTH)
        val keyIdLength = body[SALT_LENGTH + 4].toInt() and 0xFF
        require(keyIdLength == PUBLIC_KEY_LENGTH) {
            "unsupported aes128gcm key identifier length: $keyIdLength"
        }
        val asPublic = body.copyOfRange(SALT_LENGTH + 5, HEADER_LENGTH)
        decodePublicPoint(asPublic)
        require(recordSize >= MIN_RECORD_SIZE) {
            "record size $recordSize is below the $MIN_RECORD_SIZE octet minimum"
        }

        val records = body.copyOfRange(HEADER_LENGTH, body.size)
        val trailing = records.size % recordSize
        require(trailing == 0 || trailing >= MIN_RECORD_SIZE) {
            "final record of $trailing octets is too short to hold a delimiter and a tag"
        }

        val uaPublic = publicPointFromScalar(uaPrivateScalar)
        val ecdhSecret = ecdhSharedSecret(uaPrivateScalar, asPublic)
        val keys = deriveContentKeys(authSecret, salt, ecdhSecret, uaPublic, asPublic)
        try {
            val plaintext = ByteArrayOutputStream(records.size)
            var offset = 0
            var sequence = 0L
            while (offset < records.size) {
                val length = minOf(recordSize, records.size - offset)
                val isFinal = offset + length == records.size
                val nonce = nonceForSequence(keys.prk, sequence)
                val recordPlain = open(keys.cek, nonce, records.copyOfRange(offset, offset + length))
                try {
                    plaintext.write(stripPadding(recordPlain, isFinal))
                } finally {
                    zeroize(recordPlain)
                }
                offset += length
                sequence++
            }
            return plaintext.toByteArray()
        } finally {
            zeroize(ecdhSecret)
            keys.zeroize()
        }
    }

    // ---------------------------------------------------------------------------------------
    // Key derivation primitives
    // ---------------------------------------------------------------------------------------

    /**
     * P-256 ECDH over JCA `KeyAgreement("ECDH")`.
     *
     * @return the 32-octet shared secret (affine X coordinate).
     * @throws IllegalArgumentException if the scalar is not a valid P-256 scalar or the peer key
     * is not a 65-octet uncompressed point on the curve.
     */
    fun ecdhSharedSecret(privateScalar: ByteArray, peerPublicPoint: ByteArray): ByteArray {
        val scalar = requireScalar(privateScalar)
        val peerPoint = decodePublicPoint(peerPublicPoint)
        val keyFactory = KeyFactory.getInstance("EC")
        val privateKey = keyFactory.generatePrivate(ECPrivateKeySpec(scalar, p256))
        val publicKey = keyFactory.generatePublic(ECPublicKeySpec(peerPoint, p256))
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(privateKey)
        agreement.doPhase(publicKey, true)
        return agreement.generateSecret()
    }

    /**
     * Derives the uncompressed public point belonging to [privateScalar]. The receiver needs its
     * own public key for the RFC 8291 `key_info` string, and RFC 8291 §7 requires validating
     * every public key received from the network.
     */
    fun publicPointFromScalar(privateScalar: ByteArray): ByteArray {
        val scalar = requireScalar(privateScalar)
        val point = multiply(scalar, p256.generator)
            ?: error("P-256 scalar multiplication produced the point at infinity")
        return encodePoint(point)
    }

    /**
     * Validates an uncompressed P-256 point per RFC 8291 §7 and X9.62 §4.3.7: correct length and
     * `0x04` prefix, both coordinates inside the field, and a solution of the curve equation.
     * The point at infinity has no 65-octet encoding. Subgroup membership is not checked, which
     * X9.62 permits for prime-order curves such as P-256.
     *
     * @throws IllegalArgumentException if [point] is not a valid P-256 public key.
     */
    fun validatePublicPoint(point: ByteArray) {
        decodePublicPoint(point)
    }

    /**
     * RFC 8291 §3.3 + RFC 8188 §2.3 key derivation.
     *
     * @param ecdhSecret output of [ecdhSharedSecret].
     * @return the CEK and the PRK; the PRK is retained so callers can derive per-record nonces.
     * Call [ContentKeys.zeroize] when finished.
     */
    fun deriveContentKeys(
        authSecret: ByteArray,
        salt: ByteArray,
        ecdhSecret: ByteArray,
        uaPublic: ByteArray,
        asPublic: ByteArray,
    ): ContentKeys {
        require(authSecret.size == AUTH_SECRET_LENGTH) {
            "authentication secret must be $AUTH_SECRET_LENGTH octets, was ${authSecret.size}"
        }
        require(salt.size == SALT_LENGTH) { "salt must be $SALT_LENGTH octets, was ${salt.size}" }
        decodePublicPoint(uaPublic)
        decodePublicPoint(asPublic)

        // key_info = "WebPush: info" || 0x00 || ua_public || as_public   (RFC 8291 §3.3)
        val keyInfo = KEY_INFO_PREFIX.toByteArray(Charsets.US_ASCII) +
            KEY_INFO_SEPARATOR + uaPublic + asPublic
        var prkKey: ByteArray? = null
        var ikm: ByteArray? = null
        try {
            prkKey = hmacSha256(authSecret, ecdhSecret)
            ikm = hkdfExpand(prkKey, keyInfo, HKDF_HASH_LENGTH)
            val prk = hmacSha256(salt, ikm)
            val cek = hkdfExpand(prk, CEK_INFO, CEK_LENGTH)
            return ContentKeys(cek, prk)
        } finally {
            zeroize(keyInfo)
            prkKey?.let { zeroize(it) }
            ikm?.let { zeroize(it) }
        }
    }

    /**
     * RFC 8188 §2.3 record nonce: `HMAC-SHA-256(PRK, nonce_info || 0x01)` truncated to 12
     * octets, XOR the 96-bit big-endian record sequence number.
     */
    fun nonceForSequence(prk: ByteArray, sequence: Long): ByteArray {
        require(sequence >= 0) { "record sequence number must not be negative, was $sequence" }
        val nonce = hmacSha256(prk, NONCE_INFO + HKDF_COUNTER_ONE).copyOf(NONCE_LENGTH)
        for (index in 0 until NONCE_LENGTH) {
            // The 96-bit sequence number has four leading zero octets; only the low 64 bits move.
            val sequenceOctet = if (index < 4) {
                0
            } else {
                ((sequence ushr (8 * (NONCE_LENGTH - 1 - index))) and 0xFFL).toInt()
            }
            nonce[index] = ((nonce[index].toInt() and 0xFF) xor sequenceOctet).toByte()
        }
        return nonce
    }

    /**
     * Best-effort wipe of [buffer]. The JVM gives no guarantee that copies are not retained, but
     * clearing the arrays we own keeps secrets out of the heap for as long as possible.
     */
    fun zeroize(buffer: ByteArray?) {
        if (buffer != null && buffer.isNotEmpty()) buffer.fill(0)
    }

    // ---------------------------------------------------------------------------------------
    // Nested types
    // ---------------------------------------------------------------------------------------

    /**
     * P-256 key pair used as the RFC 8291 application-server (sender) key. Its public key is
     * transmitted as the RFC 8188 `keyid`, so both halves must stay consistent — the constructor
     * is private and only the factories can build one.
     */
    class EphemeralKeyPair private constructor(
        /** 32-octet big-endian private scalar. Secret; wipe with [zeroize]. */
        val privateScalar: ByteArray,
        /** 65-octet uncompressed public point, published in the body header. */
        val publicPoint: ByteArray,
    ) {
        override fun toString(): String =
            "EphemeralKeyPair(privateScalar=<${privateScalar.size} octets>, " +
                "publicPoint=<${publicPoint.size} octets>)"

        companion object {
            /** Fresh key pair from the platform CSPRNG. */
            fun generate(): EphemeralKeyPair {
                val generator = KeyPairGenerator.getInstance("EC")
                generator.initialize(ECGenParameterSpec(CURVE_NAME), secureRandom)
                val keyPair = generator.generateKeyPair()
                val privateKey = keyPair.private as ECPrivateKey
                val publicKey = keyPair.public as ECPublicKey
                return EphemeralKeyPair(fixedWidth(privateKey.s), encodePoint(publicKey.w))
            }

            /**
             * Rebuilds a key pair from its private scalar, deriving the public half. Used to
             * replay published test vectors whose key pair is given as a scalar.
             */
            fun fromPrivateScalar(scalar: ByteArray): EphemeralKeyPair =
                EphemeralKeyPair(scalar.copyOf(), publicPointFromScalar(scalar))
        }
    }

    /**
     * Content-encryption key material for one `aes128gcm` body (RFC 8188 §2.3).
     *
     * The PRK is kept because it derives the nonce of *every* record; [nonce] is the sequence-0
     * nonce, i.e. the only one a single-record body ever uses. [toString] never leaks key bytes.
     */
    class ContentKeys internal constructor(
        /** 16-octet AES-128 content-encryption key. */
        val cek: ByteArray,
        /** 32-octet pseudorandom key; source of every record nonce. */
        val prk: ByteArray,
    ) {
        /** NONCE for record sequence number 0 (RFC 8188 §2.3). */
        val nonce: ByteArray
            get() = nonceForSequence(prk, 0L)

        fun zeroize() {
            PushCrypto.zeroize(cek)
            PushCrypto.zeroize(prk)
        }

        override fun toString(): String =
            "ContentKeys(cek=<${cek.size} octets>, prk=<${prk.size} octets>)"
    }

    // ---------------------------------------------------------------------------------------
    // Private helpers
    // ---------------------------------------------------------------------------------------

    private fun buildHeader(salt: ByteArray, recordSize: Int, asPublic: ByteArray): ByteArray {
        val header = ByteArray(HEADER_LENGTH)
        System.arraycopy(salt, 0, header, 0, SALT_LENGTH)
        header[SALT_LENGTH] = (recordSize ushr 24).toByte()
        header[SALT_LENGTH + 1] = (recordSize ushr 16).toByte()
        header[SALT_LENGTH + 2] = (recordSize ushr 8).toByte()
        header[SALT_LENGTH + 3] = recordSize.toByte()
        header[SALT_LENGTH + 4] = PUBLIC_KEY_LENGTH.toByte()
        System.arraycopy(asPublic, 0, header, SALT_LENGTH + 5, PUBLIC_KEY_LENGTH)
        return header
    }

    /** `content || 0x02 || zeros` (RFC 8188 §2.2), optionally truncated to the delimiter only. */
    private fun buildRecordPlaintext(
        plaintext: ByteArray,
        recordSize: Int,
        padToRecordSize: Boolean,
    ): ByteArray {
        val length = if (padToRecordSize) {
            recordSize - TAG_LENGTH_BYTES
        } else {
            plaintext.size + 1
        }
        return ByteArray(length) { index ->
            when {
                index < plaintext.size -> plaintext[index]
                index == plaintext.size -> PADDING_DELIMITER_FINAL.toByte()
                else -> 0
            }
        }
    }

    private fun seal(cek: ByteArray, nonce: ByteArray, recordPlain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(cek, "AES"),
            GCMParameterSpec(TAG_LENGTH_BITS, nonce),
        )
        return cipher.doFinal(recordPlain)
    }

    private fun open(cek: ByteArray, nonce: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(cek, "AES"),
            GCMParameterSpec(TAG_LENGTH_BITS, nonce),
        )
        return cipher.doFinal(ciphertext)
    }

    /**
     * RFC 8188 §2.2 padding removal: the delimiter is the last non-zero octet of the record; the
     * final record must carry `0x02`, every other record `0x01`.
     */
    private fun stripPadding(recordPlain: ByteArray, isFinalRecord: Boolean): ByteArray {
        var lastNonZero = recordPlain.size - 1
        while (lastNonZero >= 0 && recordPlain[lastNonZero].toInt() == 0) lastNonZero--
        require(lastNonZero >= 0) { "record contains no padding delimiter octet" }
        val delimiter = recordPlain[lastNonZero].toInt() and 0xFF
        if (isFinalRecord) {
            require(delimiter == PADDING_DELIMITER_FINAL) {
                "final record padding delimiter is $delimiter, expected $PADDING_DELIMITER_FINAL"
            }
        } else {
            require(delimiter == PADDING_DELIMITER_INTERMEDIATE) {
                "intermediate record padding delimiter is $delimiter, expected $PADDING_DELIMITER_INTERMEDIATE"
            }
        }
        return recordPlain.copyOf(lastNonZero)
    }

    private fun readUint32(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 24) or
            ((bytes[offset + 1].toInt() and 0xFF) shl 16) or
            ((bytes[offset + 2].toInt() and 0xFF) shl 8) or
            (bytes[offset + 3].toInt() and 0xFF)

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /** HKDF-Expand (RFC 5869 §2.3) with the SHA-256 PRK. */
    private fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..HKDF_MAX_OUTPUT) {
            "HKDF output length $length is outside 1..$HKDF_MAX_OUTPUT"
        }
        val out = ByteArray(length)
        var offset = 0
        var previous = ByteArray(0)
        var counter = 1
        while (offset < length) {
            previous = hmacSha256(prk, previous + info + byteArrayOf(counter.toByte()))
            val copied = minOf(previous.size, length - offset)
            System.arraycopy(previous, 0, out, offset, copied)
            offset += copied
            counter++
        }
        zeroize(previous)
        return out
    }

    private fun requireScalar(privateScalar: ByteArray): BigInteger {
        require(privateScalar.size == SCALAR_LENGTH) {
            "P-256 private scalar must be $SCALAR_LENGTH octets, was ${privateScalar.size}"
        }
        val scalar = BigInteger(1, privateScalar)
        require(scalar.signum() > 0 && scalar < p256.order) {
            "P-256 private scalar is outside the valid range"
        }
        return scalar
    }

    private fun decodePublicPoint(point: ByteArray): ECPoint {
        require(point.size == PUBLIC_KEY_LENGTH) {
            "P-256 public key must be $PUBLIC_KEY_LENGTH octets (uncompressed), was ${point.size}"
        }
        require((point[0].toInt() and 0xFF) == 0x04) {
            "P-256 public key must use the uncompressed point format (0x04)"
        }
        val x = BigInteger(1, point.copyOfRange(1, 33))
        val y = BigInteger(1, point.copyOfRange(33, 65))
        require(isOnCurve(x, y)) { "public key is not a valid P-256 point" }
        return ECPoint(x, y)
    }

    /** X9.62 §4.3.7 steps 2 and 3: coordinates in range and on the curve. */
    private fun isOnCurve(x: BigInteger, y: BigInteger): Boolean {
        val field = p256.curve.field
        if (field !is ECFieldFp) return false
        val p = field.p
        if (x.signum() < 0 || y.signum() < 0 || x >= p || y >= p) return false
        val left = y.multiply(y).mod(p)
        val right = x.multiply(x).multiply(x)
            .add(p256.curve.a.multiply(x))
            .add(p256.curve.b)
            .mod(p)
        return left == right
    }

    private fun encodePoint(point: ECPoint): ByteArray {
        val x = point.affineX ?: error("cannot encode the point at infinity")
        val y = point.affineY ?: error("cannot encode the point at infinity")
        val out = ByteArray(PUBLIC_KEY_LENGTH)
        out[0] = 0x04
        writeFixedWidth(x, out, 1)
        writeFixedWidth(y, out, 33)
        return out
    }

    private fun writeFixedWidth(value: BigInteger, out: ByteArray, offset: Int) {
        val bytes = value.toByteArray()
        val strip = bytes.size - SCALAR_LENGTH
        require(strip <= 1) { "coordinate does not fit in $SCALAR_LENGTH octets" }
        if (strip > 0) {
            System.arraycopy(bytes, strip, out, offset, SCALAR_LENGTH)
        } else {
            System.arraycopy(bytes, 0, out, offset + SCALAR_LENGTH - bytes.size, bytes.size)
        }
    }

    private fun fixedWidth(value: BigInteger): ByteArray =
        ByteArray(SCALAR_LENGTH).also { writeFixedWidth(value, it, 0) }

    /**
     * Affine point addition on the curve (used only to derive a public key from a scalar, since
     * `KeyAgreement` returns just the X coordinate).
     */
    private fun add(p1: ECPoint?, p2: ECPoint?): ECPoint? {
        if (p1 == null) return p2
        if (p2 == null) return p1
        val x1 = p1.affineX ?: return p2
        val y1 = p1.affineY ?: return p2
        val x2 = p2.affineX ?: return p1
        val y2 = p2.affineY ?: return p1
        val field = p256.curve.field
        if (field !is ECFieldFp) return null
        val p = field.p
        val slope = when {
            x1 == x2 -> {
                if ((y1 + y2).mod(p).signum() == 0) return null // p2 == -p1
                if (y1.mod(p).signum() == 0) return null // group has no order-2 point
                val numerator = x1.multiply(x1).multiply(BigInteger.valueOf(3)).add(p256.curve.a)
                val denominator = y1.shiftLeft(1)
                numerator.multiply(denominator.modInverse(p)).mod(p)
            }
            else -> y2.subtract(y1).multiply(x2.subtract(x1).modInverse(p)).mod(p)
        }
        val x3 = slope.multiply(slope).subtract(x1).subtract(x2).mod(p)
        val y3 = slope.multiply(x1.subtract(x3)).subtract(y1).mod(p)
        return ECPoint(x3, y3)
    }

    /** Double-and-add scalar multiplication; returns `null` for the point at infinity. */
    private fun multiply(scalar: BigInteger, point: ECPoint): ECPoint? {
        var result: ECPoint? = null
        var addend: ECPoint? = point
        var remaining = scalar
        while (remaining.signum() > 0) {
            if (remaining.testBit(0)) result = add(result, addend)
            addend = add(addend, addend)
            remaining = remaining.shiftRight(1)
        }
        return result
    }
}
