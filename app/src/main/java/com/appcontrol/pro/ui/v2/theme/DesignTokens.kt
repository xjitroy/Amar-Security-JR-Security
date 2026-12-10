package com.appcontrol.pro.ui.v2.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Halo design tokens (from Jit's Halo prototype, adapted for
 * the real app: real data states, real emblem, accessibility,
 * long threat lists). Halo is the app's one design (v2.1.7);
 * Orbit and Classic were removed.
 *
 * Contrast: every text token clears WCAG AA (≥ 4.5:1) on its
 * intended surface in both modes. Tool [ToolPalette.main] colors
 * are graphics (icons/dots, ≥ 3:1); tool *text* uses
 * [ToolPalette.text], deepened from the prototype mains where the
 * raw hue missed AA at 9 sp (e.g. Background Apps green).
 */

/** Per-tool palette: icon/dot hue, tint wash, deep ring, AA text. */
data class ToolPalette(
    val main: Color,
    val tint: Color,
    val deep: Color,
    val text: Color,
)

/**
 * Icon-badge drawing language: Halo concentric double-ring
 * medallion echoing the dashboard orbs. (Orbit/Classic styles
 * were removed with their designs in v2.1.7.)
 */
enum class BadgeStyle { RING }

/** Status-tag drawing language: label on a tint-wash pill. */
enum class TagStyle { PILL }

/** Screen/section header accent: small concentric-ring mark. */
enum class HeaderAccent { RING }

/** Primary-button drawing language: soft wide pill. */
enum class ButtonStyle { SOFT_PILL }

/** Divider drawing language: plain hairline in the design line color. */
enum class DividerStyle { HAIRLINE }

/**
 * Halo inner-screen geometry: cards, badges, tags, buttons,
 * headers, spacing, sheets and dialogs share one rhythm on
 * every screen, so inner screens always match the dashboard.
 *
 * Contrast: geometry carries no text colors except [shadowColor]
 * (a graphic shadow tint); text stays on the AA-verified palette
 * tokens. Touch targets stay ≥ 48 dp — spacing tokens only grow
 * or hold row heights, never shrink them below the 48 dp minimum.
 */
data class InnerGeometry(
    /** Standard/hero card corner (GlassCard default). */
    val cardRadius: Dp,
    /** Compact list-card corner (app rows, threat boxes). */
    val compactCardRadius: Dp,
    /** Threat-box corner. */
    val threatBoxRadius: Dp,
    /** Inner panel / banner corner inside cards and sheets. */
    val innerPanelRadius: Dp,
    /** Settings/switch/radio row clip corner. */
    val rowRadius: Dp,
    val badgeStyle: BadgeStyle,
    val tagStyle: TagStyle,
    /** Relative spacing multiplier (informational; explicit dp below govern). */
    val spacingScale: Float,
    /** Vertical gap between screen sections. */
    val sectionSpacing: Dp,
    /** Vertical gap between stacked cards in a screen list. */
    val cardSpacing: Dp,
    /** Horizontal screen gutter. */
    val screenGutter: Dp,
    /** List top breathing room below the fixed header. */
    val listTopPadding: Dp,
    /** List bottom breathing room above the gesture bar. */
    val listBottomPadding: Dp,
    /** Standard card inner padding. */
    val cardPadding: Dp,
    /** Compact card inner padding. */
    val cardPaddingCompact: Dp,
    /** List-row vertical padding. */
    val listItemPaddingV: Dp,
    /** List-row horizontal padding. */
    val listItemPaddingH: Dp,
    val headerAccent: HeaderAccent,
    val buttonStyle: ButtonStyle,
    /** Primary/secondary/destructive button corner. */
    val buttonRadius: Dp,
    /** Primary button height (secondary/destructive stay ≥ 48 dp). */
    val buttonHeightPrimary: Dp,
    val dividerStyle: DividerStyle,
    /** Bottom-sheet top corner. */
    val sheetRadius: Dp,
    /** Dialog corner. */
    val dialogRadius: Dp,
    /** Search-field corner. */
    val searchRadius: Dp,
    /** Checkbox box corner. */
    val checkboxCorner: Dp,
    /** App-icon corner as a fraction of icon size. */
    val appIconCornerRatio: Float,
    /** Static card shadow elevation. */
    val shadowElevation: Dp,
    /** Static card shadow tint (graphic only). */
    val shadowColor: Color,
) {
    fun cardShape(): Shape = RoundedCornerShape(cardRadius)
    fun compactCardShape(): Shape = RoundedCornerShape(compactCardRadius)
    fun innerPanelShape(): Shape = RoundedCornerShape(innerPanelRadius)
    fun rowShape(): Shape = RoundedCornerShape(rowRadius)
    fun buttonShape(): Shape = RoundedCornerShape(buttonRadius)
    fun sheetShape(): Shape = RoundedCornerShape(topStart = sheetRadius, topEnd = sheetRadius)
    fun dialogShape(): Shape = RoundedCornerShape(dialogRadius)
    fun searchShape(): Shape = RoundedCornerShape(searchRadius)
}

/** Halo inner geometry: generous radii, roomy spacing, soft shadows. */
private fun haloInnerGeometry(dark: Boolean): InnerGeometry = InnerGeometry(
    cardRadius = 24.dp,
    compactCardRadius = 24.dp,
    threatBoxRadius = 24.dp,
    innerPanelRadius = 18.dp,
    rowRadius = 16.dp,
    badgeStyle = BadgeStyle.RING,
    tagStyle = TagStyle.PILL,
    spacingScale = 1.15f,
    sectionSpacing = 16.dp,
    cardSpacing = 16.dp,
    screenGutter = 18.dp,
    listTopPadding = 14.dp,
    listBottomPadding = 28.dp,
    cardPadding = 20.dp,
    cardPaddingCompact = 18.dp,
    listItemPaddingV = 16.dp,
    listItemPaddingH = 18.dp,
    headerAccent = HeaderAccent.RING,
    buttonStyle = ButtonStyle.SOFT_PILL,
    buttonRadius = 28.dp,
    buttonHeightPrimary = 52.dp,
    dividerStyle = DividerStyle.HAIRLINE,
    sheetRadius = 28.dp,
    dialogRadius = 28.dp,
    searchRadius = 28.dp,
    checkboxCorner = 9.dp,
    appIconCornerRatio = 0.30f,
    shadowElevation = 6.dp,
    shadowColor = if (dark) Color.Black.copy(alpha = 0.40f) else Color(0xFF183A65).copy(alpha = 0.10f),
)

/** Advanced-tool card palette (Permanent Delete / Global VPN). */
data class AdvancedPalette(
    val main: Color,
    val gradientStart: Color,
    val gradientEnd: Color,
    val border: Color,
    val orbTint: Color,
    val title: Color,
    val subtitle: Color,
)

data class DesignTokens(
    val isDark: Boolean,
    /** Page background gradient (top → mid → bottom), 155° in CSS. */
    val pageGradient: List<Color>,
    val textPrimary: Color,
    val textMuted: Color,
    val line: Color,
    val accent: Color,
    /** "JR Security" companion-brand color. */
    val brandSub: Color,
    /** "SMART SECURITY" eyebrow color. */
    val eyebrow: Color,
    // Header round icon buttons.
    val iconButtonBg: Color,
    val iconButtonBorder: Color,
    val iconButtonIcon: Color,
    // Score ring.
    val ringDiscInner: Color,
    val ringDiscMid: Color,
    val ringDiscOuter: Color,
    val ringHairline: Color,
    val ringTrack: Color,
    val ringShadow: Color,
    val ringCenterIcon: Color,
    val ringCenterNumber: Color,
    /** Arc gradient pairs (start → end) by score band. */
    val arcBlue: Pair<Color, Color>,
    val arcGreen: Pair<Color, Color>,
    val arcAmber: Pair<Color, Color>,
    val arcRed: Pair<Color, Color>,
    // Scan meta pill + findings line.
    val scanPillBg: Color,
    val scanPillText: Color,
    val findingRed: Color,
    val findingAmber: Color,
    val findingGreen: Color,
    // Primary scan button gradient.
    val scanButtonStart: Color,
    val scanButtonEnd: Color,
    /** "Offline scan available" line color. */
    val offlineText: Color,
    // Tabs.
    val tabActive: Color,
    val tabInactive: Color,
    val tabDivider: Color,
    // Threats summary (notice) card.
    val noticeBg: Color,
    val noticeBorder: Color,
    val noticeWarningCircle: Color,
    val noticeWarningIcon: Color,
    val noticeMalwareCircle: Color,
    val noticeMalwareIcon: Color,
    val noticeSafeCircle: Color,
    val noticeSafeIcon: Color,
    val noticeChevron: Color,
    // Device-control tools (notifications, battery, data, tracking, dns, auto).
    val toolNotifications: ToolPalette,
    val toolBackgroundApps: ToolPalette,
    val toolMobileData: ToolPalette,
    val toolTracking: ToolPalette,
    val toolDns: ToolPalette,
    val toolAutoProtection: ToolPalette,
    // Advanced tools.
    val advancedDelete: AdvancedPalette,
    val advancedVpn: AdvancedPalette,
    /** DB status line shield icon. */
    val dbIcon: Color,
    /** Inner-screen geometry (see [InnerGeometry]). */
    val inner: InnerGeometry,
) {
    /**
     * Ring arc gradient for a score band. Red is reserved for
     * malware-driven low scores (ScoreColors semantics): a low
     * score caused only by permission warnings stays in the amber
     * family instead of reading as malware.
     */
    fun arcForScore(score: Int?, malwareDeduction: Int): Pair<Color, Color> = when {
        score == null -> arcBlue
        score >= 75 -> arcGreen
        score >= 50 -> arcAmber
        malwareDeduction > 0 -> arcRed
        else -> arcAmber
    }
}

val LocalDesignTokens = staticCompositionLocalOf<DesignTokens> {
    error("DesignTokens not provided — wrap content in AmarV2Theme")
}

/** Active design's inner-screen geometry (shorthand for components). */
@Composable
fun innerGeometry(): InnerGeometry = LocalDesignTokens.current.inner

private fun haloLightTokens(): DesignTokens = DesignTokens(
    isDark = false,
    pageGradient = listOf(Color(0xFFF8FBFF), Color(0xFFF3F7FA), Color(0xFFEEF4F8)),
    textPrimary = Color(0xFF172C3D),
    textMuted = Color(0xFF566B7C),
    line = Color(0xFFE1E8EF),
    accent = Color(0xFF3268BC),
    brandSub = Color(0xFF28786E),
    eyebrow = Color(0xFF557084),
    iconButtonBg = Color.White.copy(alpha = 0.82f),
    iconButtonBorder = Color(0xFFE4EBF0),
    iconButtonIcon = Color(0xFF2A4859),
    ringDiscInner = Color.White,
    ringDiscMid = Color(0xFFEAF2FA),
    ringDiscOuter = Color(0xFFF9FBFF),
    ringHairline = Color(0xFFCEDBEB),
    ringTrack = Color(0xFFDBE6F3),
    ringShadow = Color(0xFF183A65).copy(alpha = 0.06f),
    ringCenterIcon = Color(0xFF4987C4),
    ringCenterNumber = Color(0xFF294B77),
    arcBlue = Color(0xFF88B3ED) to Color(0xFF355CAD),
    arcGreen = Color(0xFF7ED3A3) to Color(0xFF2E8E5D),
    arcAmber = Color(0xFFFFC46B) to Color(0xFFD98A1F),
    arcRed = Color(0xFFF08A7A) to Color(0xFFC93B2E),
    scanPillBg = Color(0xFFE5EDF6),
    scanPillText = Color(0xFF42628B),
    findingRed = Color(0xFFB84F48),
    findingAmber = Color(0xFF8A5A00),
    findingGreen = Color(0xFF1E7A4C),
    scanButtonStart = Color(0xFF4674B8),
    scanButtonEnd = Color(0xFF2A4F92),
    offlineText = Color(0xFF28735D),
    tabActive = Color(0xFF2A4F92),
    tabInactive = Color(0xFF5A6E81),
    tabDivider = Color(0xFFDAE3ED),
    noticeBg = Color.White,
    noticeBorder = Color(0xFFE1E8EF),
    noticeWarningCircle = Color(0xFFFFF0E4),
    noticeWarningIcon = Color(0xFFBF634B),
    noticeMalwareCircle = Color(0xFFF9E6E8),
    noticeMalwareIcon = Color(0xFFB43E48),
    noticeSafeCircle = Color(0xFFE1F4E8),
    noticeSafeIcon = Color(0xFF1E7A4C),
    noticeChevron = Color(0xFF71839A),
    toolNotifications = ToolPalette(
        main = Color(0xFF3F6BC0), tint = Color(0xFFE7EEFC),
        deep = Color(0xFFD3E0FA), text = Color(0xFF33579E),
    ),
    toolBackgroundApps = ToolPalette(
        main = Color(0xFF2E8E5D), tint = Color(0xFFE1F4E8),
        deep = Color(0xFFCCEAD8), text = Color(0xFF1F7046),
    ),
    toolMobileData = ToolPalette(
        main = Color(0xFF8459BE), tint = Color(0xFFF0E8FC),
        deep = Color(0xFFE3D6F7), text = Color(0xFF6D45A8),
    ),
    toolTracking = ToolPalette(
        main = Color(0xFF07858B), tint = Color(0xFFE0F4F3),
        deep = Color(0xFFC8EAE8), text = Color(0xFF066A6F),
    ),
    toolDns = ToolPalette(
        main = Color(0xFF257EAB), tint = Color(0xFFE2F1FC),
        deep = Color(0xFFCEE7F8), text = Color(0xFF1F6A94),
    ),
    toolAutoProtection = ToolPalette(
        main = Color(0xFF90601E), tint = Color(0xFFFCF0DC),
        deep = Color(0xFFF1E0C1), text = Color(0xFF7A5212),
    ),
    advancedDelete = AdvancedPalette(
        main = Color(0xFFB43E48),
        gradientStart = Color(0xFFFFF9F9), gradientEnd = Color(0xFFF9E6E8),
        border = Color(0xFFF2DCE0), orbTint = Color(0xFFFCE8E9),
        title = Color(0xFF63323A), subtitle = Color(0xFF8A4A52),
    ),
    advancedVpn = AdvancedPalette(
        main = Color(0xFF2A4F92),
        gradientStart = Color.White, gradientEnd = Color(0xFFE6EDFA),
        border = Color(0xFFDCE5F5), orbTint = Color(0xFFE6EDFC),
        title = Color(0xFF294367), subtitle = Color(0xFF42628B),
    ),
    dbIcon = Color(0xFF4779B5),
    inner = haloInnerGeometry(dark = false),
)

private fun haloDarkTokens(): DesignTokens = DesignTokens(
    isDark = true,
    pageGradient = listOf(Color(0xFF0A141F), Color(0xFF0D1B29), Color(0xFF0A1622)),
    textPrimary = Color(0xFFE8F1F8),
    textMuted = Color(0xFF9DB4C8),
    line = Color(0xFF1E3448),
    accent = Color(0xFF9CC8F5),
    brandSub = Color(0xFF4FC4AE),
    eyebrow = Color(0xFF8AA5BC),
    iconButtonBg = Color(0xFF16283C).copy(alpha = 0.85f),
    iconButtonBorder = Color(0xFF2A435F),
    iconButtonIcon = Color(0xFFC7DCEF),
    ringDiscInner = Color(0xFF16283C),
    ringDiscMid = Color(0xFF122334),
    ringDiscOuter = Color(0xFF0E1E30),
    ringHairline = Color(0xFF2A4A68),
    ringTrack = Color(0xFF1C3147),
    ringShadow = Color.Black.copy(alpha = 0.35f),
    ringCenterIcon = Color(0xFF7FB0EC),
    ringCenterNumber = Color(0xFFD6E8FA),
    arcBlue = Color(0xFF7FB0EC) to Color(0xFF4A86D8),
    arcGreen = Color(0xFF7FD8A8) to Color(0xFF2E9E62),
    arcAmber = Color(0xFFFFC46B) to Color(0xFFD98A1F),
    arcRed = Color(0xFFFF9A8A) to Color(0xFFD84A3E),
    scanPillBg = Color(0xFF1C3A5C),
    scanPillText = Color(0xFFB9D6F5),
    findingRed = Color(0xFFFF9A8A),
    findingAmber = Color(0xFFFFC46B),
    findingGreen = Color(0xFF7FD8A8),
    scanButtonStart = Color(0xFF3570BE),
    scanButtonEnd = Color(0xFF2F62B8),
    offlineText = Color(0xFF6FD3B8),
    tabActive = Color(0xFF8FB8EC),
    tabInactive = Color(0xFF8AA5BC),
    tabDivider = Color(0xFF1E3448),
    noticeBg = Color(0xFF16283C),
    noticeBorder = Color(0xFF1E3448),
    noticeWarningCircle = Color(0xFF3D2A1A),
    noticeWarningIcon = Color(0xFFF0A868),
    noticeMalwareCircle = Color(0xFF452022),
    noticeMalwareIcon = Color(0xFFFF9A8A),
    noticeSafeCircle = Color(0xFF173325),
    noticeSafeIcon = Color(0xFF6FD598),
    noticeChevron = Color(0xFF6E8CA8),
    toolNotifications = ToolPalette(
        main = Color(0xFF8FB0E8), tint = Color(0xFF1C2C47),
        deep = Color(0xFF243A5E), text = Color(0xFFA9C4F2),
    ),
    toolBackgroundApps = ToolPalette(
        main = Color(0xFF6FD598), tint = Color(0xFF173325),
        deep = Color(0xFF1E4230), text = Color(0xFF93E3B4),
    ),
    toolMobileData = ToolPalette(
        main = Color(0xFFC0A3F0), tint = Color(0xFF2A2140),
        deep = Color(0xFF362B52), text = Color(0xFFD2BDF7),
    ),
    toolTracking = ToolPalette(
        main = Color(0xFF4FD1D6), tint = Color(0xFF123336),
        deep = Color(0xFF18434A), text = Color(0xFF7FE0E4),
    ),
    toolDns = ToolPalette(
        main = Color(0xFF7CC3EA), tint = Color(0xFF173046),
        deep = Color(0xFF1F405E), text = Color(0xFFA3D4F2),
    ),
    toolAutoProtection = ToolPalette(
        main = Color(0xFFE8B45E), tint = Color(0xFF382A14),
        deep = Color(0xFF47371C), text = Color(0xFFF2CB8A),
    ),
    advancedDelete = AdvancedPalette(
        main = Color(0xFFF08A94),
        gradientStart = Color(0xFF2A1A1E), gradientEnd = Color(0xFF3A1F26),
        border = Color(0xFF5C3038), orbTint = Color(0xFF45262C),
        title = Color(0xFFF3D9DC), subtitle = Color(0xFFD8A7AD),
    ),
    advancedVpn = AdvancedPalette(
        main = Color(0xFF8FB8EC),
        gradientStart = Color(0xFF16283E), gradientEnd = Color(0xFF1C3555),
        border = Color(0xFF2C4A73), orbTint = Color(0xFF22436B),
        title = Color(0xFFD6E8FA), subtitle = Color(0xFFA9C4E4),
    ),
    dbIcon = Color(0xFF7FB0EC),
    inner = haloInnerGeometry(dark = true),
)

/**
 * The Halo token set for the active mode. One design only
 * (v2.1.7): light and dark share the blue system from Jit's
 * Halo prototype.
 */
fun designTokens(dark: Boolean): DesignTokens =
    if (dark) haloDarkTokens() else haloLightTokens()
