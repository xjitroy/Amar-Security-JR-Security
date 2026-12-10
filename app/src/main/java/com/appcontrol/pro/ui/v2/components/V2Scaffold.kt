package com.appcontrol.pro.ui.v2.components

import androidx.compose.ui.unit.dp
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.V2DesignTokens

/**
 * Shared full-screen scaffolding for v2 screens (v2.1.3).
 *
 * One pattern everywhere: [GlassBackdrop] (edge-to-edge background +
 * safe-inset content) → fixed [V2TopBar] header → content filling
 * the remaining height → optional sticky [V2BottomBar] above the
 * gesture bar. The header never scrolls away and content never
 * renders under the status bar: the list viewport starts below the
 * header, so scrolled rows clip at the header edge instead of
 * sliding under the status icons.
 *
 * Screens adopting this scaffold:
 * - remove the top-bar item from their LazyColumn (the header is
 *   fixed here) and drop `Modifier.padding(horizontal = 0.dp)`
 *   overrides on the top bar;
 * - pass the [PaddingValues] handed to [content] as their
 *   LazyColumn `contentPadding` (or use [v2ListPadding]);
 * - keep stable `key` + `contentType` on every lazy item.
 */
@Composable
fun V2ScreenScaffold(
    modifier: Modifier = Modifier,
    title: String? = null,
    subtitle: String? = null,
    onBack: (() -> Unit)? = null,
    actions: @Composable RowScope.() -> Unit = {},
    bottomBar: (@Composable () -> Unit)? = null,
    content: @Composable (PaddingValues) -> Unit,
) {
    GlassBackdrop(modifier = modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            if (title != null) {
                V2TopBar(
                    title = title,
                    subtitle = subtitle,
                    onBack = onBack,
                    actions = actions,
                    horizontalPadding = com.appcontrol.pro.ui.v2.theme.innerGeometry().screenGutter,
                )
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
            ) {
                content(
                    v2ListPadding(
                        // With a sticky bar in flow, the list only
                        // needs breathing room above the bar; the
                        // bar itself clears the gesture bar.
                        bottom = if (bottomBar != null) {
                            V2DesignTokens.SpaceMd
                        } else {
                            V2DesignTokens.ListBottomPadding
                        },
                    ),
                )
                // Top edge fade (v2.1.4): a scrolled list's
                // viewport edge can cut through a tall item
                // mid-line, leaving stray text fragments at
                // the top ("r/", "A…"). Fading the top strip
                // into the backdrop makes clipped content
                // dissolve instead of ending in a hard sliver.
                // Draw-only (no pointer input), so touches pass
                // through to the list below.
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(24.dp)
                        .background(
                            Brush.verticalGradient(
                                0f to MaterialTheme.colorScheme.background,
                                0.55f to MaterialTheme.colorScheme.background
                                    .copy(alpha = 0.45f),
                                1f to Color.Transparent,
                            ),
                        ),
                )
            }
            if (bottomBar != null) {
                V2BottomBar { bottomBar() }
            }
        }
    }
}

/**
 * The one list padding rhythm: the Halo [InnerGeometry]
 * gutter/top/bottom, shared by every screen. Explicit
 * arguments still win.
 */
@Composable
fun v2ListPadding(
    top: Dp? = null,
    bottom: Dp? = null,
    horizontal: Dp? = null,
): PaddingValues {
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    return PaddingValues(
        start = horizontal ?: geometry.screenGutter,
        top = top ?: geometry.listTopPadding,
        end = horizontal ?: geometry.screenGutter,
        bottom = bottom ?: geometry.listBottomPadding,
    )
}

/**
 * Sticky bottom action bar (e.g. bulk-apply confirm): strong glass
 * surface with a top hairline, screen-gutter padding. Placed inside
 * [GlassBackdrop]'s inset area by [V2ScreenScaffold], so it always
 * sits above the navigation/gesture bar — never add
 * navigationBarsPadding inside it.
 */
@Composable
fun V2BottomBar(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    val tokens = LocalGlassTokens.current
    val geometry = com.appcontrol.pro.ui.v2.theme.innerGeometry()
    Column(modifier = modifier.fillMaxWidth()) {
        V2Divider()
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(tokens.surfaceStrong)
                .padding(
                    horizontal = geometry.screenGutter,
                    vertical = V2DesignTokens.SpaceMd,
                ),
        ) {
            Column(content = content)
        }
    }
}
