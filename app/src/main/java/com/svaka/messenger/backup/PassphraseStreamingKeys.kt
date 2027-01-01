package com.svaka.messenger.backup

import com.google.crypto.tink.CleartextKeysetHandle
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.proto.AesGcmHkdfStreamingKey
import com.google.crypto.tink.shaded.protobuf.ByteString
import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.security.kdf.Argon2idKdf
import java.util.Arrays

/** Builds a deterministic Tink `AES256_GCM_HKDF_4KB` keyset from a raw 32-byte Argon2id-derived KEK. */
object PassphraseStreamingKeys {
    init {
        com.svaka.messenger.vault.crypto.VaultCrypto.ensureRegistered()
    }

    const val TYPE_URL = "type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey"
    const val TEMPLATE_NAME = "AES256_GCM_HKDF_4KB"
    const val SEGMENT_SIZE_BYTES = 4096
    const val SALT_SIZE_BYTES = 16
    const val KEY_SIZE_BYTES = 32

    @Suppress("DEPRECATION")
    fun keysetFromRawKey(kek32: ByteArray): KeysetHandle {
        require(kek32.size == KEY_SIZE_BYTES) { "StreamingAead KEK must be 32 bytes" }
        // Clone exact proto structure of a real Tink template keyset (params + output prefix + key data type),
        // substituting only the raw derived key bytes so keyset encoding is 100% Tink-native.
        val reference = com.svaka.messenger.vault.crypto.VaultCrypto.generateStreamingKey()
        val refKeyset = CleartextKeysetHandle.getKeyset(reference)
        val origKeyData = refKeyset.getKey(0).keyData
        val streamKey = AesGcmHkdfStreamingKey.parseFrom(origKeyData.value).toBuilder()
            .setKeyValue(ByteString.copyFrom(kek32))
            .build()
        val keyData = origKeyData.toBuilder()
            .setValue(streamKey.toByteString())
            .build()
        val keyEntry = refKeyset.getKey(0).toBuilder().setKeyData(keyData).build()
        val keyset = refKeyset.toBuilder().clearKey().addKey(keyEntry).build()
        return CleartextKeysetHandle.fromKeyset(keyset)
    }

    fun deriveKeyset(
        passphrase: ByteArray,
        salt: ByteArray,
        params: Argon2Params,
        kdf: (ByteArray, ByteArray, Argon2Params, Int) -> ByteArray = { p, s, prm, o ->
            Argon2idKdf.derive(p, s, prm, o)
        },
    ): KeysetHandle {
        val kek = kdf(passphrase, salt, params, KEY_SIZE_BYTES)
        try {
            require(kek.size == KEY_SIZE_BYTES) { "KDF returned wrong key length" }
            return keysetFromRawKey(kek)
        } finally {
            Arrays.fill(kek, 0)
        }
    }
}
