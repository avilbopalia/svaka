package com.svaka.messenger.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.svaka.messenger.ui.theme.GraphiteColors

/** Flat 0-elevation panel with 1 dp border and 2 dp radius. */
@Composable
fun FlatPanel(
    modifier: Modifier = Modifier,
    borderColor: Color = GraphiteColors.Border,
    contentPadding: Dp = 12.dp,
    backgroundColor: Color = MaterialTheme.colorScheme.surface,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier = modifier
            .background(backgroundColor, RoundedCornerShape(2.dp))
            .border(1.dp, borderColor, RoundedCornerShape(2.dp))
            .padding(contentPadding),
        content = content,
    )
}

/** Hairline-separated row with ≥56 dp touch height and bottom 1 dp subtle divider. */
@Composable
fun HairlineRow(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    verticalPadding: Dp = 14.dp,
    content: @Composable RowScope.() -> Unit,
) {
    Column(modifier = modifier.fillMaxWidth().background(MaterialTheme.colorScheme.background)) {
        val clickMod = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 56.dp)
                .then(clickMod)
                .padding(horizontal = 12.dp, vertical = verticalPadding),
            verticalAlignment = Alignment.CenterVertically,
            content = content,
        )
        HorizontalDivider(thickness = 1.dp, color = GraphiteColors.BorderSubtle)
    }
}

enum class SquareButtonStyle { Accent, Plain, Destructive }

/** Outlined 2 dp corner button, min 48 dp height, InteractiveBorder when Plain (sole boundary ≥3:1). */
@Composable
fun SquareButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    style: SquareButtonStyle = SquareButtonStyle.Plain,
    enabled: Boolean = true,
) {
    val borderColor = when (style) {
        SquareButtonStyle.Accent -> MaterialTheme.colorScheme.primary
        SquareButtonStyle.Plain -> MaterialTheme.colorScheme.outline
        SquareButtonStyle.Destructive -> GraphiteColors.Danger
    }
    val textColor = when (style) {
        SquareButtonStyle.Accent -> MaterialTheme.colorScheme.primary
        SquareButtonStyle.Plain -> MaterialTheme.colorScheme.onSurface
        SquareButtonStyle.Destructive -> GraphiteColors.Danger
    }
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.heightIn(min = 48.dp),
        shape = RoundedCornerShape(2.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, borderColor),
        colors = androidx.compose.material3.ButtonDefaults.outlinedButtonColors(
            containerColor = Color.Transparent,
            contentColor = textColor,
            disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
        ),
    ) {
        Text(text = text, fontSize = 14.sp, color = textColor)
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
            .background(MaterialTheme.colorScheme.surface, RoundedCornerShape(2.dp))
            .border(1.dp, c, RoundedCornerShape(2.dp))
            .padding(horizontal = 6.dp, vertical = 3.dp),
    ) {
        Text(text = label, fontSize = 12.sp, fontFamily = FontFamily.Monospace, color = c)
    }
}

@Composable
fun MonospaceText(
    text: String,
    color: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    modifier: Modifier = Modifier,
    style: TextStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
) {
    Text(text = text, color = color, style = style, modifier = modifier)
}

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
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (onBack != null) {
                SquareButton(text = "Back", onClick = onBack)
            }
            Text(
                text = title,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 18.sp,
                modifier = Modifier
                    .weight(1f)
                    .padding(start = if (onBack != null) 12.dp else 0.dp),
            )
            actions()
        }
        HorizontalDivider(thickness = 1.dp, color = GraphiteColors.BorderSubtle)
    }
}
