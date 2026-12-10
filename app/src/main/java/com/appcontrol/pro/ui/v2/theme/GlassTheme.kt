package com.appcontrol.pro.ui.v2.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import com.appcontrol.pro.ui.v2.state.V2ThemeMode

/**
 * Amar Security design system — Halo, the app's one design
 * (v2.1.7, Jit 9 Dec 2026).
 *
 * Premium blue theme from Jit's Halo prototype: clean light
 * surfaces / deep navy dark surfaces, rounded cards with soft
 * per-tool tints (see [CardTints]), one geometry rhythm on the
 * dashboard and every inner screen. AMOLED mode keeps
 * pure-black surfaces. Glass tokens are exposed through
 * [LocalGlassTokens] so components never hard-code
 * translucency values.
 */

// Brand anchors (also used by the splash; keep in sync with SplashOverlay).
val BrandDark = Color(0xFF0B1210)
val BrandMint = Color(0xFF7FEBC0)
val BrandTealDark = BrandMint
val BrandTealLight = Color(0xFF056350)
val BrandOnDark = Color(0xFFEDF6F0)
val BrandOnMint = Color(0xFF0A2016)

/**
 * Score / severity colors.
 *
 * The vivid values ([Critical], [High], [Warning], [Good], [Excellent])
 * are theme-independent and are for *graphics* — the score ring arc,
 * icon tints, filled radio discs, tint washes. They are NOT readable as
 * text on light surfaces (mint on white is ~1.6:1), so any *text* in a
 * severity color must use the `*Text(isDark)` variants below, which keep
 * the same hue family at WCAG AA contrast (≥ 4.5:1) on both the dark
 * glass tints and the light pastel tints.
 */
object ScoreColors {
    val Critical = Color(0xFFFF6B6B)
    val High = Color(0xFFFF8A5C)
    val Warning = Color(0xFFFFB648)
    val Good = Color(0xFF5FD8A8)
    val Excellent = BrandMint
    val TrackDark = Color(0xFF1E2B25)
    val TrackLight = Color(0xFFE3EDE7)

    /** Inner well of the score ring on dark (light uses `surface`). */
    val DiscDark = Color(0xFF0E2019)

    // Text-safe variants: vivid hues read fine on dark glass; on light
    // they darken into the same hue family at AA contrast.
    fun criticalText(isDark: Boolean): Color = if (isDark) Color(0xFFFFA8A0) else Color(0xFFA51F1A)
    fun highText(isDark: Boolean): Color = if (isDark) Color(0xFFFFB08A) else Color(0xFF9C3D14)
    fun warningText(isDark: Boolean): Color = if (isDark) Color(0xFFFFC97A) else Color(0xFF7A4E00)
    fun goodText(isDark: Boolean): Color = if (isDark) Color(0xFF8FE8C0) else Color(0xFF166B3F)
    fun excellentText(isDark: Boolean): Color = if (isDark) Excellent else BrandTealLight

    fun forScore(score: Int): Color = when {
        score >= 90 -> Excellent
        score >= 75 -> Good
        score >= 50 -> Warning
        else -> Critical
    }

    /** Text-safe counterpart of [forScore] (band words, score chips). */
    fun forScoreText(score: Int, isDark: Boolean): Color = when {
        score >= 90 -> excellentText(isDark)
        score >= 75 -> goodText(isDark)
        score >= 50 -> warningText(isDark)
        else -> criticalText(isDark)
    }
}

/**
 * Connection-status dot colors (Shizuku button). Graphics only — dots
 * sit on a contrasting ring, never carry text. Warning/error reuse the
 * severity hues so "amber = needs action, red = problem" means the
 * same thing everywhere in the app.
 */
object StatusColors {
    val Connected = Color(0xFF3DDC84)
    val Connecting = Color(0xFF65D9B9)
    val NeedsAction = ScoreColors.Warning
    val Problem = ScoreColors.Critical
    val Neutral = Color(0xFF9AA7A0)
}

/**
 * The one spacing / radius / icon rhythm for v2 (v2.1.1 consistency
 * pass). Screens and components take these instead of ad-hoc dp values:
 *
 * - Card padding: [CardPadding] 18 dp standard, [CardPaddingCompact]
 *   16 dp for dense list cards, [CardPaddingHero] 20 dp for hero cards.
 * - Card radius: `MaterialTheme.shapes.extraLarge` (32 dp) hero /
 *   standard cards, `shapes.large` (28 dp) compact cards,
 *   `shapes.medium` (20 dp) inner panels, `shapes.small` (14 dp) rows
 *   and fields, `shapes.extraSmall` (10 dp) thumbnails. Pills/chips
 *   always use a 50% corner (CircleShape / RoundedCornerShape(50)).
 * - Borders: [BorderHairline] 1 dp everywhere; [BorderEmphasis] 2 dp
 *   only for selected/focal outlines.
 * - Icons: [IconChip] in chips, [IconInline] beside text,
 *   [IconSmall] in buttons, [IconMedium] standalone,
 *   [IconLarge] in empty-state medallions.
 */
object V2DesignTokens {
    // Spacing scale (4 dp base rhythm).
    val SpaceXs = 4.dp
    val SpaceSm = 8.dp
    val SpaceMd = 12.dp
    val SpaceLg = 16.dp
    val SpaceXl = 20.dp
    val Space2xl = 24.dp
    val Space3xl = 32.dp

    /**
     * Horizontal screen gutter shared by every v2 screen (v2.1.3: the
     * canonical gutter is 16 dp — the value every screen list already
     * used; the old 20 dp token was only referenced by a preview, so
     * aligning the token removes the token/screen mismatch).
     */
    val ScreenPadding = 16.dp

    /** Alias of [ScreenPadding] naming the gutter role explicitly. */
    val ScreenGutter = 16.dp

    /** Top breathing room of a screen list, below the fixed header. */
    val ListTopPadding = 12.dp

    /** Bottom breathing room of a screen list, above the gesture bar. */
    val ListBottomPadding = 24.dp

    /** Vertical gap between stacked cards in a screen list. */
    val CardSpacing = 12.dp

    /** Vertical gap between screen sections (same rhythm as cards). */
    val SectionSpacing = 12.dp

    val CardPaddingCompact = 16.dp
    val CardPadding = 18.dp
    val CardPaddingHero = 20.dp

    val BorderHairline = 1.dp
    val BorderEmphasis = 2.dp

    /** Ring width around status dots (Shizuku button). */
    val DotRingWidth = 1.5.dp

    val IconChip = 14.dp
    val IconInline = 16.dp
    val IconSmall = 20.dp
    val IconMedium = 24.dp
    val IconLarge = 28.dp

    /** Circular icon medallion in cards / grant rows. */
    val IconBadgeSize = 44.dp

    /** Smaller medallion for settings-style rows. */
    val IconBadgeSizeSmall = 40.dp

    /** App icon in list rows (letter-avatar fallback matches). */
    val AppIconSize = 44.dp

    /** App icon in dense rows (offenders, history). */
    val AppIconSizeSmall = 36.dp

    /** Minimum height of an app/settings row (touch + rhythm). */
    val RowMinHeight = 64.dp

    /** Minimum touch target for any tappable element. */
    val MinTouchTarget = 48.dp

    /** Primary pill (MintButton) height; secondary/destructive use 48. */
    val ButtonHeightPrimary = 56.dp
    val ButtonHeight = 48.dp
}

data class GlassTokens(
    /** Translucent card fill. */
    val surface: Color,
    /** Stronger fill for hero cards / bottom bars. */
    val surfaceStrong: Color,
    /** Hairline border (top-lit). */
    val border: Color,
    /** Secondary border (bottom/shadow side). */
    val borderDim: Color,
    /** Ambient teal glow used behind hero content. */
    val glow: Color,
    /** Secondary ambient glow (cool blue) for backdrop gradients. */
    val glowSecondary: Color,
    val isDark: Boolean,
)

val LocalGlassTokens = staticCompositionLocalOf<GlassTokens> {
    error("GlassTokens not provided — wrap content in AmarV2Theme")
}

private fun glassTokens(
    dark: Boolean,
    amoled: Boolean,
    scheme: ColorScheme,
): GlassTokens =
    // Halo glass: near-solid design surfaces with the design
    // line color as the hairline, so inner-screen cards read as
    // the prototype's white/navy cards.
    if (dark) {
        GlassTokens(
            surface = Color(0xFF14273C).copy(alpha = if (amoled) 0.65f else 0.82f),
            surfaceStrong = Color(0xFF16283C).copy(alpha = 0.95f),
            border = Color.White.copy(alpha = 0.12f),
            borderDim = Color.White.copy(alpha = 0.05f),
            glow = scheme.primary.copy(alpha = 0.16f),
            glowSecondary = scheme.secondary.copy(alpha = 0.14f),
            isDark = true,
        )
    } else {
        GlassTokens(
            surface = Color.White.copy(alpha = 0.88f),
            surfaceStrong = Color.White.copy(alpha = 0.96f),
            border = Color(0xFFE1E8EF),
            borderDim = Color(0xFF172C3D).copy(alpha = 0.06f),
            glow = scheme.primary.copy(alpha = 0.08f),
            glowSecondary = scheme.secondary.copy(alpha = 0.08f),
            isDark = false,
        )
    }

// Halo radius family: Material shapes mirror [InnerGeometry]
// so stock Material surfaces (dialogs, fields, menus) share the
// dashboard's geometry on every screen.
private val HaloShapes = Shapes(
    extraSmall = RoundedCornerShape(10.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(24.dp),
)

// Type roles — use these, never raw sp sizes. Line heights keep extra
// room for Bengali glyphs (matras/joined forms) at small sizes.
private val V2Typography = Typography(
    displayLarge = TextStyle(fontWeight = FontWeight.Bold, fontSize = 57.sp, lineHeight = 64.sp),
    displayMedium = TextStyle(fontWeight = FontWeight.Bold, fontSize = 45.sp, lineHeight = 52.sp),
    displaySmall = TextStyle(fontWeight = FontWeight.Bold, fontSize = 36.sp, lineHeight = 42.sp),
    headlineLarge = TextStyle(fontWeight = FontWeight.Bold, fontSize = 32.sp, lineHeight = 38.sp),
    headlineMedium = TextStyle(fontWeight = FontWeight.Bold, fontSize = 26.sp, lineHeight = 32.sp),
    headlineSmall = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 22.sp, lineHeight = 28.sp),
    titleLarge = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 19.sp, lineHeight = 25.sp),
    titleMedium = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 22.sp),
    titleSmall = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 19.sp),
    bodyLarge = TextStyle(fontWeight = FontWeight.Normal, fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp),
    bodySmall = TextStyle(fontWeight = FontWeight.Normal, fontSize = 12.sp, lineHeight = 17.sp),
    labelLarge = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 18.sp),
    labelMedium = TextStyle(
        fontWeight = FontWeight.SemiBold, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.5.sp,
    ),
    labelSmall = TextStyle(
        fontWeight = FontWeight.SemiBold, fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 0.4.sp,
    ),
)

/** Hero score numeral inside the ring (larger than displayLarge by design). */
val ScoreNumberStyle = TextStyle(fontWeight = FontWeight.Bold, fontSize = 72.sp, lineHeight = 76.sp)

/** "—" placeholder numeral before the first scan. */
val ScorePlaceholderStyle = TextStyle(fontWeight = FontWeight.Bold, fontSize = 64.sp, lineHeight = 70.sp)

/** "OUT OF 100" caption under the score numeral (tracked caps). */
val ScoreCaptionStyle = TextStyle(
    fontWeight = FontWeight.SemiBold, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 1.5.sp,
)

// Halo schemes: the blue design system from Jit's prototype.
// Every role is specified so dialogs/sheets/fields never leak
// baseline hues. The palette is fixed — the design's identity
// never washes out.
private val HaloLightScheme = lightColorScheme(
    primary = Color(0xFF2A4F92),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE5EDF6),
    onPrimaryContainer = Color(0xFF294B77),
    secondary = Color(0xFF28786E),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE0F2EC),
    onSecondaryContainer = Color(0xFF1B4D45),
    tertiary = Color(0xFF4987C4),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFDBE9F7),
    onTertiaryContainer = Color(0xFF274E73),
    background = Color(0xFFF3F7FA),
    onBackground = Color(0xFF172C3D),
    surface = Color.White,
    onSurface = Color(0xFF172C3D),
    surfaceVariant = Color(0xFFEEF3F8),
    onSurfaceVariant = Color(0xFF566B7C),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFF8FBFF),
    surfaceContainer = Color(0xFFF0F5FA),
    surfaceContainerHigh = Color(0xFFE7EEF6),
    surfaceContainerHighest = Color(0xFFDDE7F1),
    inverseSurface = Color(0xFF172C3D),
    inverseOnSurface = Color(0xFFEEF4F8),
    inversePrimary = Color(0xFF88B3ED),
    outline = Color(0xFF6B8299),
    outlineVariant = Color(0xFFE1E8EF),
    scrim = Color.Black,
    error = Color(0xFFB3261E),
    onError = Color.White,
    errorContainer = Color(0xFFF9E6E8),
    onErrorContainer = Color(0xFF7A1F28),
)

private val HaloDarkScheme = darkColorScheme(
    primary = Color(0xFF9CC8F5),
    onPrimary = Color(0xFF0A1A2C),
    primaryContainer = Color(0xFF1C3A5C),
    onPrimaryContainer = Color(0xFFCFE4FB),
    secondary = Color(0xFF4FC4AE),
    onSecondary = Color(0xFF0B2E28),
    secondaryContainer = Color(0xFF14382F),
    onSecondaryContainer = Color(0xFFC4EFE4),
    tertiary = Color(0xFF88B3ED),
    onTertiary = Color(0xFF12365C),
    tertiaryContainer = Color(0xFF1E4066),
    onTertiaryContainer = Color(0xFFD6E8FA),
    background = Color(0xFF0D1B29),
    onBackground = Color(0xFFE8F1F8),
    surface = Color(0xFF122334),
    onSurface = Color(0xFFE8F1F8),
    surfaceVariant = Color(0xFF1A2F44),
    onSurfaceVariant = Color(0xFF9DB4C8),
    surfaceContainerLowest = Color(0xFF08111C),
    surfaceContainerLow = Color(0xFF0E1E30),
    surfaceContainer = Color(0xFF122334),
    surfaceContainerHigh = Color(0xFF183048),
    surfaceContainerHighest = Color(0xFF1E3A56),
    inverseSurface = Color(0xFFE8F1F8),
    inverseOnSurface = Color(0xFF172C3D),
    inversePrimary = Color(0xFF2A4F92),
    outline = Color(0xFF5B7A99),
    outlineVariant = Color(0xFF1E3448),
    scrim = Color.Black,
    error = Color(0xFFF2B8B5),
    onError = Color(0xFF601410),
    errorContainer = Color(0xFF4A1F22),
    onErrorContainer = Color(0xFFFFD9D4),
)

private val HaloAmoledScheme = HaloDarkScheme.copy(
    background = Color.Black,
    surface = Color(0xFF05090F),
    surfaceVariant = Color(0xFF0B1622),
    surfaceContainerLowest = Color.Black,
    surfaceContainerLow = Color(0xFF03060A),
    surfaceContainer = Color(0xFF05090F),
    surfaceContainerHigh = Color(0xFF0A1420),
    surfaceContainerHighest = Color(0xFF101E2E),
)

@Composable
fun AmarV2Theme(
    mode: V2ThemeMode = V2ThemeMode.SYSTEM,
    content: @Composable () -> Unit,
) {
    val systemDark = isSystemInDarkTheme()
    val dark = when (mode) {
        V2ThemeMode.SYSTEM -> systemDark
        V2ThemeMode.LIGHT -> false
        V2ThemeMode.DARK, V2ThemeMode.AMOLED -> true
    }
    val amoled = mode == V2ThemeMode.AMOLED
    val context = LocalContext.current

    // Halo is the one design (v2.1.7): its fixed blue schemes
    // serve every theme mode, so every screen matches.
    val scheme: ColorScheme = when {
        amoled -> HaloAmoledScheme
        dark -> HaloDarkScheme
        else -> HaloLightScheme
    }

    // Edge-to-edge system bars (v2.1.3): MainActivity calls
    // enableEdgeToEdge() so content draws behind transparent bars on
    // every API level; the bar icon contrast must follow the *app*
    // theme (light/dark/AMOLED override), not just the system night
    // mode enableEdgeToEdge() guesses from. Bars stay transparent so
    // the GlassBackdrop background + glows bleed under them as one
    // full-screen surface; GlassBackdrop insets the content.
    val view = LocalView.current
    SideEffect {
        val window = (view.context as? Activity)?.window ?: return@SideEffect
        runCatching {
            @Suppress("DEPRECATION")
            window.statusBarColor = android.graphics.Color.TRANSPARENT
            @Suppress("DEPRECATION")
            window.navigationBarColor = android.graphics.Color.TRANSPARENT
            val controller = WindowCompat.getInsetsController(window, view)
            controller.isAppearanceLightStatusBars = !dark
            controller.isAppearanceLightNavigationBars = !dark
        }
    }

    // Motion scale is read once here (system animator duration scale) and
    // shared by every v2 animation through LocalMotionScale.
    val motionScale = remember(context) { readAnimatorDurationScale(context) }

    CompositionLocalProvider(
        LocalGlassTokens provides glassTokens(dark, amoled, scheme),
        LocalDesignTokens provides designTokens(dark),
        LocalMotionScale provides motionScale,
    ) {
        MaterialTheme(
            colorScheme = scheme,
            shapes = HaloShapes,
            typography = V2Typography,
            content = content,
        )
    }
}

// ---------------------------------------------------------------------------
// Per-card soft tints (mockup dashboard tiles + matching hero accents)
// ---------------------------------------------------------------------------

/**
 * Soft container + icon colors for one tinted card. [deep] is
 * the stronger ring/gradient end and [text] the AA-safe text
 * hue for labels on [container].
 */
data class TileTint(
    val container: Color,
    val icon: Color,
    val deep: Color = container,
    val text: Color = icon,
)

/** Halo palette → tile tint (container = tint wash). */
private fun ToolPalette.toTileTint(): TileTint =
    TileTint(container = tint, icon = main, deep = deep, text = text)

/**
 * The six dashboard tile tints from the mockups. Containers are
 * deep, desaturated washes on dark (light pastels on light
 * theme); icons carry the saturated hue — tints wash the card
 * surface so each control stays recognizable at a glance.
 */
object CardTints {
    // Halo resolves to the prototype tool palettes (the same
    // hues the dashboard orbs use), so inner screens that tint
    // by feature — DNS picker, Smart Run hero, battery header —
    // harmonize with the dashboard automatically.
    @Composable fun notifications(): TileTint =
        LocalDesignTokens.current.toolNotifications.toTileTint()

    @Composable fun backgroundApps(): TileTint =
        LocalDesignTokens.current.toolBackgroundApps.toTileTint()

    @Composable fun mobileData(): TileTint =
        LocalDesignTokens.current.toolMobileData.toTileTint()

    @Composable fun tracking(): TileTint =
        LocalDesignTokens.current.toolTracking.toTileTint()

    @Composable fun dns(): TileTint =
        LocalDesignTokens.current.toolDns.toTileTint()

    @Composable fun smartRun(): TileTint =
        LocalDesignTokens.current.toolAutoProtection.toTileTint()
}
