package com.svaka.messenger.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.pow

/** Exact `productmap.md` §8.9 `Graphite` color tokens (plus contrast-verified InteractiveBorder). */
object GraphiteColors {
    val Bg = Color(0xFF0B0C10)
    val Surface = Color(0xFF13151C)
    val SurfaceActive = Color(0xFF1C1F2A)
    val Border = Color(0xFF2C3142)
    val BorderSubtle = Color(0xFF1D202B)
    val TextPrimary = Color(0xFFEEF0F6)
    val TextSecondary = Color(0xFF8E96AC)
    val Accent = Color(0xFF7AA2F7)
    val Verified = Color(0xFF9ECE6A)
    val Warning = Color(0xFFE0AF68)
    val Danger = Color(0xFFF7768E)

    /** WCAG 1.4.11 ≥3:1 verified sole-interactive boundary color (ADR 0002). */
    val InteractiveBorder = Color(0xFF5F6884)
    val OledBg = Color(0xFF000000)
    val AmberAccent = Color(0xFFD8A657)

    /** Outgoing chat bubble: deep accent tint with paired light foreground. */
    val OutgoingBubble = Color(0xFF1E2C4D)
    val OnOutgoingBubble = Color(0xFFE7EEFF)

    /** Incoming chat bubble on the near-black canvas. */
    val IncomingBubble = Color(0xFF1A1D27)
}

/** Shared corner radii so cards, buttons, fields and bubbles never drift apart. */
object GraphiteRadii {
    val card = RoundedCornerShape(14.dp)
    val button = RoundedCornerShape(12.dp)
    val field = RoundedCornerShape(12.dp)
    val pill = RoundedCornerShape(24.dp)
    val chip = RoundedCornerShape(8.dp)
    val thumb = RoundedCornerShape(10.dp)
    val sheet = RoundedCornerShape(20.dp)
    val bubbleOutgoing = RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp, bottomStart = 18.dp, bottomEnd = 4.dp)
    val bubbleIncoming = RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp, bottomStart = 4.dp, bottomEnd = 18.dp)
}

/** Pure WCAG relative-luminance contrast math (unit-tested in CI token test). */
object ContrastMath {
    fun relativeLuminance(color: Color): Double {
        fun lin(c: Float): Double {
            val v = c.toDouble()
            return if (v <= 0.04045) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * lin(color.red) + 0.7152 * lin(color.green) + 0.0722 * lin(color.blue)
    }

    fun ratio(fg: Color, bg: Color): Double {
        val a = relativeLuminance(fg)
        val b = relativeLuminance(bg)
        val hi = maxOf(a, b)
        val lo = minOf(a, b)
        return (hi + 0.05) / (lo + 0.05)
    }
}

private val GraphiteShapes = Shapes(
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
)

private val GraphiteTypography = Typography(
    bodyLarge = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 16.sp, color = GraphiteColors.TextPrimary),
    bodyMedium = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 14.sp, color = GraphiteColors.TextSecondary),
    titleLarge = TextStyle(fontFamily = FontFamily.SansSerif, fontSize = 20.sp, fontWeight = FontWeight.SemiBold, color = GraphiteColors.TextPrimary),
    labelSmall = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = GraphiteColors.TextSecondary),
)

@Composable
fun GraphiteTheme(
    oledBlack: Boolean = false,
    amberAccent: Boolean = false,
    content: @Composable () -> Unit,
) {
    val accent = if (amberAccent) GraphiteColors.AmberAccent else GraphiteColors.Accent
    val scheme = darkColorScheme(
        background = if (oledBlack) GraphiteColors.OledBg else GraphiteColors.Bg,
        surface = GraphiteColors.Surface,
        surfaceVariant = GraphiteColors.SurfaceActive,
        surfaceContainerLowest = if (oledBlack) GraphiteColors.OledBg else GraphiteColors.Bg,
        surfaceContainerLow = GraphiteColors.Surface,
        surfaceContainer = GraphiteColors.Surface,
        surfaceContainerHigh = GraphiteColors.SurfaceActive,
        surfaceContainerHighest = GraphiteColors.SurfaceActive,
        onBackground = GraphiteColors.TextPrimary,
        onSurface = GraphiteColors.TextPrimary,
        onSurfaceVariant = GraphiteColors.TextSecondary,
        primary = accent,
        onPrimary = GraphiteColors.Bg,
        primaryContainer = GraphiteColors.OutgoingBubble,
        onPrimaryContainer = GraphiteColors.OnOutgoingBubble,
        secondaryContainer = GraphiteColors.SurfaceActive,
        onSecondaryContainer = GraphiteColors.TextPrimary,
        tertiaryContainer = GraphiteColors.SurfaceActive,
        onTertiaryContainer = GraphiteColors.TextPrimary,
        outline = GraphiteColors.InteractiveBorder,
        outlineVariant = GraphiteColors.BorderSubtle,
        error = GraphiteColors.Danger,
        onError = GraphiteColors.Bg,
    )
    MaterialTheme(
        colorScheme = scheme,
        shapes = GraphiteShapes,
        typography = GraphiteTypography,
        content = content,
    )
}
