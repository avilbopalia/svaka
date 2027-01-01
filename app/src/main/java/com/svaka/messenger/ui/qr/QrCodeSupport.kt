package com.svaka.messenger.ui.qr

import android.graphics.Bitmap
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.Base64

/**
 * QR payload codec: QR strings carry URL-safe base64 (`SVAKAQ1:<base64url>`) so canonical CBOR
 * invite bytes survive text QR encodings losslessly, with prefix domain separation.
 */
object QrPayloadCodec {
    const val INVITE_PREFIX = "SVAKAQ1:"
    private const val MAX_ENCODED_CHARS = 8192

    fun encodeInviteBytes(bytes: ByteArray): String {
        require(bytes.isNotEmpty() && bytes.size <= 4096) { "invite payload size out of bounds" }
        return INVITE_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    fun decodeInvitePayload(scannedText: String): ByteArray? {
        val t = scannedText.trim()
        if (!t.startsWith(INVITE_PREFIX) || t.length > MAX_ENCODED_CHARS) return null
        return try {
            val raw = Base64.getUrlDecoder().decode(t.removePrefix(INVITE_PREFIX))
            if (raw.isEmpty() || raw.size > 4096) null else raw
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}

object QrBitmapEncoder {
    const val DEFAULT_QUIET_ZONE_MODULES = 4 // QR spec standard 4-module quiet zone
    const val DEFAULT_SIZE_PX = 640

    /** Renders black-on-white QR Bitmap with ECC level M and ≥4 module quiet zone (FF-02). */
    fun render(text: String, sizePx: Int = DEFAULT_SIZE_PX, quietZoneModules: Int = DEFAULT_QUIET_ZONE_MODULES): Bitmap {
        require(sizePx in 128..2048)
        require(quietZoneModules >= 4) { "quiet zone must be at least 4 modules" }
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to quietZoneModules,
            EncodeHintType.CHARACTER_SET to "UTF-8",
        )
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val w = matrix.width
        val h = matrix.height
        val pixels = IntArray(w * h)
        for (y in 0 until h) {
            val row = y * w
            for (x in 0 until w) {
                pixels[row + x] = if (matrix[x, y]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
            }
        }
        return Bitmap.createBitmap(pixels, w, h, Bitmap.Config.ARGB_8888)
    }

    /** Decodes a rendered bitmap with ZXing (test helper and still-image scan fallback). */
    fun decodeBitmap(bitmap: Bitmap): String? {
        val w = bitmap.width
        val h = bitmap.height
        val pixels = IntArray(w * h)
        bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
        val source = RGBLuminanceSource(w, h, pixels)
        return decodeBinary(BinaryBitmap(HybridBinarizer(source)))
    }

    /** Row-stride aware variant for YUV_420_888 plane[0] where dataWidth = rowStride. */
    fun decodeLuminancePlaneWithStride(yBytes: ByteArray, dataWidth: Int, dataHeight: Int, cropWidth: Int, cropHeight: Int): String? {
        if (dataWidth <= 0 || cropWidth <= 0 || cropHeight <= 0 || yBytes.size < dataWidth.toLong() * dataHeight.toLong()) return null
        val source = PlanarYUVLuminanceSource(yBytes, dataWidth, dataHeight, 0, 0, cropWidth, cropHeight, false)
        return try {
            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))).text
        } catch (_: Exception) {
            null
        }
    }

    /** Decodes raw Y-plane luminance bytes from CameraX ImageProxy without allocating a Bitmap. */
    fun decodeLuminancePlane(yBytes: ByteArray, width: Int, height: Int): String? {
        if (width <= 0 || height <= 0 || yBytes.size < width.toLong() * height.toLong()) return null
        val source = PlanarYUVLuminanceSource(yBytes, width, height, 0, 0, width, height, false)
        return try {
            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))).text
        } catch (_: ReaderException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun decodeBinary(bitmap: BinaryBitmap): String? = try {
        QRCodeReader().decode(bitmap, mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))).text
    } catch (_: ReaderException) {
        null
    }
}
