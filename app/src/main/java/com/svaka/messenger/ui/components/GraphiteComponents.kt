package com.svaka.messenger.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.theme.GraphiteRadii

/** Shared input styling: quiet tonal surface, pill outline hidden until focus. */
@Composable
fun svakaTextFieldColors() = TextFieldDefaults.colors(
    focusedContainerColor = MaterialTheme.colorScheme.surface,
    unfocusedContainerColor = MaterialTheme.colorScheme.surface,
    disabledContainerColor = MaterialTheme.colorScheme.surface,
    focusedIndicatorColor = MaterialTheme.colorScheme.primary,
    unfocusedIndicatorColor = Color.Transparent,
    disabledIndicatorColor = Color.Transparent,
    cursorColor = MaterialTheme.colorScheme.primary,
)

/** Low-elevation surface card used for content groups (flat 1 dp hairline border). */
@Composable
fun FlatPanel(
    modifier: Modifier = Modifier,
    borderColor: Color = MaterialTheme.colorScheme.outlineVariant,
    contentPadding: Dp = 14.dp,
    backgroundColor: Color = MaterialTheme.colorScheme.surface,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier = modifier
            .background(backgroundColor, GraphiteRadii.card)
            .border(1.dp, borderColor, GraphiteRadii.card)
            .padding(contentPadding),
        content = content,
    )
}

/** List row with ≥56 dp touch height and an inset hairline divider. */
@Composable
fun HairlineRow(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    verticalPadding: Dp = 12.dp,
    dividerStart: Dp = 16.dp,
    content: @Composable RowScope.() -> Unit,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        val clickMod = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 56.dp)
                .then(clickMod)
                .padding(horizontal = 16.dp, vertical = verticalPadding),
            verticalAlignment = Alignment.CenterVertically,
            content = content,
        )
        HorizontalDivider(
            modifier = Modifier.padding(start = dividerStart),
            thickness = 1.dp,
            color = MaterialTheme.colorScheme.outlineVariant,
        )
    }
}

/** 48 dp icon button for top-bar and inline actions (accessible content description). */
@Composable
fun GraphiteIconButton(
    icon: ImageVector,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    tint: Color = MaterialTheme.colorScheme.onSurface,
    iconSize: Dp = 24.dp,
) {
    IconButton(onClick = onClick, enabled = enabled, modifier = modifier.size(48.dp)) {
        Icon(icon, contentDescription = contentDescription, tint = tint, modifier = Modifier.size(iconSize))
    }
}

enum class SquareButtonStyle { Accent, Plain, Destructive }

/**
 * Standard action button: filled for the primary action, outlined for secondary, error
 * outline for destructive. Always icon (optional) + label, min 48 dp height, 12 dp corners.
 */
@Composable
fun SquareButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    style: SquareButtonStyle = SquareButtonStyle.Plain,
    enabled: Boolean = true,
    icon: ImageVector? = null,
) {
    val container = when (style) {
        SquareButtonStyle.Accent -> MaterialTheme.colorScheme.primary
        SquareButtonStyle.Plain -> Color.Transparent
        SquareButtonStyle.Destructive -> Color.Transparent
    }
    val contentColor = when (style) {
        SquareButtonStyle.Accent -> MaterialTheme.colorScheme.onPrimary
        SquareButtonStyle.Plain -> MaterialTheme.colorScheme.onSurface
        SquareButtonStyle.Destructive -> MaterialTheme.colorScheme.error
    }
    val borderColor = when (style) {
        SquareButtonStyle.Accent -> MaterialTheme.colorScheme.primary
        SquareButtonStyle.Plain -> MaterialTheme.colorScheme.outline
        SquareButtonStyle.Destructive -> MaterialTheme.colorScheme.error
    }
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.heightIn(min = 48.dp),
        shape = GraphiteRadii.button,
        border = BorderStroke(1.dp, if (enabled) borderColor else MaterialTheme.colorScheme.outlineVariant),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = container,
            contentColor = contentColor,
            disabledContainerColor = if (style == SquareButtonStyle.Accent) {
                MaterialTheme.colorScheme.surfaceVariant
            } else {
                Color.Transparent
            },
            disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
        ),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = text,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            color = if (enabled) contentColor else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

enum class StatusLevel { VERIFIED, WARNING, DANGER, NEUTRAL }

/** Status chip always includes text label (never a color dot alone). */
@Composable
fun StatusChip(label: String, level: StatusLevel, modifier: Modifier = Modifier) {
    val c = when (level) {
        StatusLevel.VERIFIED -> GraphiteColors.Verified
        StatusLevel.WARNING -> GraphiteColors.Warning
        StatusLevel.DANGER -> GraphiteColors.Danger
        StatusLevel.NEUTRAL -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Box(
        modifier = modifier
            .background(MaterialTheme.colorScheme.surfaceVariant, GraphiteRadii.chip)
            .border(1.dp, c.copy(alpha = 0.5f), GraphiteRadii.chip)
            .padding(horizontal = 8.dp, vertical = 3.dp),
    ) {
        Text(text = label, fontSize = 12.sp, fontWeight = FontWeight.Medium, color = c, maxLines = 1)
    }
}

@Composable
fun MonospaceText(
    text: String,
    color: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    modifier: Modifier = Modifier,
    style: TextStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
) {
    Text(text = text, color = color, style = style, modifier = modifier)
}

/** Material 3 style top app bar: leading back icon button, title, trailing actions. */
@Composable
fun GraphiteTopBar(
    title: String,
    modifier: Modifier = Modifier,
    onBack: (() -> Unit)? = null,
    actions: @Composable RowScope.() -> Unit = {},
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.background)
            .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal)),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 56.dp)
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Start,
        ) {
            if (onBack != null) {
                GraphiteIconButton(
                    icon = Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = "Back",
                    onClick = onBack,
                )
            } else {
                Spacer(Modifier.width(12.dp))
            }
            Text(
                text = title,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f).padding(start = 4.dp),
            )
            actions()
            Spacer(Modifier.width(4.dp))
        }
    }
}
