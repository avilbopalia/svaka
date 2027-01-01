package com.svaka.messenger.ui

import androidx.compose.ui.graphics.toArgb
import com.svaka.messenger.ui.qr.QrBitmapEncoder
import com.svaka.messenger.ui.qr.QrPayloadCodec
import com.svaka.messenger.ui.theme.ContrastMath
import com.svaka.messenger.ui.theme.GraphiteColors
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class GraphiteThemeAndQrTest {
    @Test
    fun spec_color_tokens_exact_and_interactive_and_text_contrast_pass_wcag() {
        assertEquals(0xFF3D4560.toInt(), GraphiteColors.Border.toArgb())
        assertEquals(0xFF12141C.toInt(), GraphiteColors.Bg.toArgb())
        assertEquals(0xFF1A1D29.toInt(), GraphiteColors.Surface.toArgb())
        assertEquals(0xFFDCE1F2.toInt(), GraphiteColors.TextPrimary.toArgb())
        assertEquals(0xFF9AA3C0.toInt(), GraphiteColors.TextSecondary.toArgb())

        val bg = GraphiteColors.Bg
        val surface = GraphiteColors.Surface
        // Interactive border is sole boundary on buttons -> >=3:1 on BOTH Bg and Surface.
        assertTrue("InteractiveBorder/Bg = ${ContrastMath.ratio(GraphiteColors.InteractiveBorder, bg)}", ContrastMath.ratio(GraphiteColors.InteractiveBorder, bg) >= 3.0)
        assertTrue("InteractiveBorder/Surface = ${ContrastMath.ratio(GraphiteColors.InteractiveBorder, surface)}", ContrastMath.ratio(GraphiteColors.InteractiveBorder, surface) >= 3.0)
        // Text contrast >= 4.5:1 AA.
        for (textColor in listOf(GraphiteColors.TextPrimary, GraphiteColors.TextSecondary, GraphiteColors.Accent, GraphiteColors.Verified, GraphiteColors.Warning, GraphiteColors.Danger)) {
            assertTrue("text contrast ${ContrastMath.ratio(textColor, bg)}", ContrastMath.ratio(textColor, bg) >= 4.5)
            assertTrue("surface contrast ${ContrastMath.ratio(textColor, surface)}", ContrastMath.ratio(textColor, surface) >= 4.5)
        }
        // Documented finding: spec raw Border alone is 1.94:1 (kept only for non-sole-interactive borders).
        assertTrue(ContrastMath.ratio(GraphiteColors.Border, bg) < 2.0)
    }

    @Test
    fun qr_bitmap_and_camera_y_plane_both_decode_exact_invite_bytes() {
        val inviteBytes = ByteArray(290) { ((it * 17 + 3) and 0xff).toByte() }
        val text = QrPayloadCodec.encodeInviteBytes(inviteBytes)
        assertTrue(text.startsWith("SVAKAQ1:"))
        val bitmap = QrBitmapEncoder.render(text, sizePx = 480)
        assertEquals(480, bitmap.width)
        val decoded = QrBitmapEncoder.decodeBitmap(bitmap)
        assertEquals(text, decoded)
        assertArrayEquals(inviteBytes, QrPayloadCodec.decodeInvitePayload(decoded!!))

        // Convert to grayscale Y plane like CameraX YUV_420_888 plane[0] (without retention/bitmap copy in analyzer).
        val w = bitmap.width
        val h = bitmap.height
        val y = ByteArray(w * h)
        for (row in 0 until h) {
            for (col in 0 until w) {
                val px = bitmap.getPixel(col, row)
                val isBlack = (px and 0x00FFFFFF) == 0
                y[row * w + col] = if (isBlack) 0 else 255.toByte()
            }
        }
        val fromY = QrBitmapEncoder.decodeLuminancePlane(y, w, h)
        assertEquals(text, fromY)
        assertArrayEquals(inviteBytes, QrPayloadCodec.decodeInvitePayload(fromY!!))

        // Random noise plane returns null without throwing (camera per-frame behavior).
        assertNull(QrBitmapEncoder.decodeLuminancePlane(ByteArray(256 * 256) { 120.toByte() }, 256, 256))
        assertNull(QrPayloadCodec.decodeInvitePayload("garbage"))
        assertNull(QrPayloadCodec.decodeInvitePayload("SVAKAQ1:not_valid_base64!!!"))
    }
}
