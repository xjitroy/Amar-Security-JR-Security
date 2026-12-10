package com.appcontrol.pro.ui.v2.components

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.sp

/**
 * Single-line text that shrinks its font size to fit [maxWidth]
 * instead of ellipsizing (v2.1.4 selector-row fixes).
 *
 * Used where the container is a fixed shape that cannot grow — the
 * DNS radial satellites (circles) and DNS pills — so labels like
 * "Cloudflare" stay whole at 320 dp and font-scale 1.3 instead of
 * truncating to "Cloudfl…". The size is measured with the real text
 * measurer (density + font scale included), binary-searched between
 * [minFontSize] and the style's size; ellipsis remains only as the
 * last-resort guard below [minFontSize].
 */
@Composable
fun AutoFitText(
    text: String,
    style: TextStyle,
    maxWidth: Dp,
    modifier: Modifier = Modifier,
    color: Color = Color.Unspecified,
    fontWeight: FontWeight? = null,
    textAlign: TextAlign? = null,
    minFontSize: TextUnit = 9.sp,
) {
    val measurer = rememberTextMeasurer()
    val density = LocalDensity.current
    val maxWidthPx = with(density) { maxWidth.roundToPx() }.coerceAtLeast(1)
    val baseStyle = remember(style, color, fontWeight) {
        style.copy(
            color = if (color == Color.Unspecified) style.color else color,
            fontWeight = fontWeight ?: style.fontWeight,
        )
    }
    val fittedSp = remember(text, maxWidthPx, baseStyle, minFontSize, density.fontScale) {
        val maxSp = if (baseStyle.fontSize == TextUnit.Unspecified) {
            14f
        } else {
            baseStyle.fontSize.value
        }
        val minSp = minFontSize.value.coerceAtMost(maxSp)
        fun widthAt(sizeSp: Float): Int = measurer.measure(
            text = AnnotatedString(text),
            style = baseStyle.copy(fontSize = sizeSp.sp),
            maxLines = 1,
            softWrap = false,
            constraints = Constraints(maxWidth = Int.MAX_VALUE),
        ).size.width
        if (widthAt(maxSp) <= maxWidthPx) {
            maxSp
        } else {
            var lo = minSp
            var hi = maxSp
            repeat(10) {
                val mid = (lo + hi) / 2f
                if (widthAt(mid) <= maxWidthPx) lo = mid else hi = mid
            }
            lo
        }
    }
    Text(
        text = text,
        style = baseStyle.copy(fontSize = fittedSp.sp),
        modifier = modifier,
        maxLines = 1,
        softWrap = false,
        overflow = TextOverflow.Ellipsis,
        textAlign = textAlign,
    )
}
