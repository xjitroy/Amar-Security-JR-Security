package com.appcontrol.pro.v2.platform

/**
 * Live Monitoring Island — presentation arbiter + custom-island
 * layout (v2.1.4 Worker K). Pure logic, unit-tested; implements
 * live-island-spec.md §3 (adaptive presentation) and §7
 * (cutout adaptation).
 *
 * The arbiter is the single decision point guaranteeing native
 * and custom islands never appear simultaneously. On
 * native-supporting phones the normal live line stays on the
 * native island; the custom island appears only while a
 * blocked/danger decision is pending, so Allow once / Always
 * allow / Keep blocked work right on the island (Jit,
 * 9 Dec 2026 15:19 IST — the native pill has no tappable
 * in-island actions).
 */

// ---------------------------------------------------------------------------
// Presentation arbiter
// ---------------------------------------------------------------------------

/** User's presentation choice (spec §3). Automatic is the default. */
enum class IslandPresentationMode {
    AUTOMATIC, NATIVE, CUSTOM, NOTIFICATION, OFF;

    companion object {
        fun fromStored(value: String?): IslandPresentationMode =
            entries.firstOrNull { it.name == value } ?: AUTOMATIC
    }
}

/** The one surface actually presenting the live island. */
enum class IslandPresentation { NATIVE, CUSTOM, NOTIFICATION, OFF }

/**
 * Arbiter outcome.
 *
 * @property promoted native Live Update promotion (false while a
 *   threat alert owns the chip — the live card stays posted,
 *   unpromoted, and re-promotes when the threat window ends).
 * @property needsOverlayPermission the custom path is wanted but
 *   the "Display over other apps" permission is missing — the
 *   settings UI shows the purpose explanation + request button.
 *   Wanted whenever the custom island can appear: on non-native
 *   phones for the live line, and on native phones for pending
 *   blocked/danger decisions (Jit, 9 Dec 2026).
 * @property nativePreferredOverCustom the user picked Custom on a
 *   native-supporting phone; the normal live line still uses
 *   the native island and settings explains why (the custom
 *   island appears for pending decisions).
 */
data class ArbiterResult(
    val presentation: IslandPresentation,
    val promoted: Boolean,
    val needsOverlayPermission: Boolean,
    val nativePreferredOverCustom: Boolean,
)

object IslandArbiter {

    /**
     * Resolves the single active presentation.
     *
     * Invariants: exactly one surface at a time. On
     * native-supporting phones the normal live line stays
     * native; while a blocked/danger decision is pending
     * ([decisionPending]) the custom island presents instead
     * (AUTOMATIC/CUSTOM modes) so the decision buttons work
     * right on the island — the native pill has no tappable
     * in-island actions (Jit, 9 Dec 2026). Without the overlay
     * permission the native card actions / notification carry
     * the decision and settings prompts for the permission.
     * An explicit NATIVE mode choice is honored (decisions via
     * card actions + tap-through panel).
     *
     * [overlayRestricted] covers keyguard/sensitive-screen/system
     * restrictions: the enhanced notification carries full
     * functionality and the island resumes automatically when the
     * restriction lifts.
     */
    fun resolve(
        mode: IslandPresentationMode,
        nativeSupported: Boolean,
        overlayPermitted: Boolean,
        overlayRestricted: Boolean,
        threatWindowActive: Boolean,
        decisionPending: Boolean = false,
        islandTemporarilyOff: Boolean = false,
    ): ArbiterResult {
        val customWanted = mode == IslandPresentationMode.AUTOMATIC ||
            mode == IslandPresentationMode.CUSTOM
        val needsPermission = !overlayPermitted && customWanted
        val preferred = mode == IslandPresentationMode.CUSTOM && nativeSupported
        val customAvailable = overlayPermitted && !overlayRestricted
        val presentation = when {
            // Island off from the notification (Jit, 9 Dec
            // 2026): display only — the notification carries
            // everything, decisions included.
            islandTemporarilyOff -> IslandPresentation.NOTIFICATION
            mode == IslandPresentationMode.OFF -> IslandPresentation.OFF
            mode == IslandPresentationMode.NOTIFICATION -> IslandPresentation.NOTIFICATION
            mode == IslandPresentationMode.NATIVE ->
                if (nativeSupported) IslandPresentation.NATIVE else IslandPresentation.NOTIFICATION
            mode == IslandPresentationMode.CUSTOM -> when {
                // Pending decision: custom island with real
                // buttons, even on native phones.
                decisionPending && customAvailable -> IslandPresentation.CUSTOM
                nativeSupported -> IslandPresentation.NATIVE
                customAvailable -> IslandPresentation.CUSTOM
                else -> IslandPresentation.NOTIFICATION
            }
            else -> when {
                decisionPending && customAvailable -> IslandPresentation.CUSTOM
                nativeSupported -> IslandPresentation.NATIVE
                customAvailable -> IslandPresentation.CUSTOM
                else -> IslandPresentation.NOTIFICATION
            }
        }
        // Threat alert owns the island during its window: native
        // demotes (stays posted, chip released), custom hides
        // (notification carries the line), notification unaffected.
        val effective = if (threatWindowActive && presentation == IslandPresentation.CUSTOM) {
            IslandPresentation.NOTIFICATION
        } else {
            presentation
        }
        return ArbiterResult(
            presentation = effective,
            promoted = effective == IslandPresentation.NATIVE && !threatWindowActive,
            needsOverlayPermission = needsPermission,
            nativePreferredOverCustom = preferred,
        )
    }
}

/**
 * Presentation resolver (mode + native support + overlay grant
 * + pending-decision state) — the settings-preview and
 * verification seam over [IslandArbiter] with no active
 * restriction or threat window. With a decision pending, the
 * custom island presents on native phones too (decision
 * buttons on the island, Jit 9 Dec 2026).
 */
object IslandPresentationResolver {

    fun resolve(
        mode: IslandPresentationMode,
        nativeSupported: Boolean,
        overlayGranted: Boolean,
        decisionPending: Boolean = false,
    ): IslandPresentation = IslandArbiter.resolve(
        mode = mode,
        nativeSupported = nativeSupported,
        overlayPermitted = overlayGranted,
        overlayRestricted = false,
        threatWindowActive = false,
        decisionPending = decisionPending,
    ).presentation

    /**
     * True when the overlay-permission explanation + request
     * should be offered: whenever the custom island is wanted
     * (Automatic/Custom) without the grant — on native phones
     * the custom island carries blocked/danger decisions, so
     * the permission is genuinely needed there too.
     */
    fun needsOverlayPrompt(
        mode: IslandPresentationMode,
        nativeSupported: Boolean,
        overlayGranted: Boolean,
    ): Boolean = IslandArbiter.resolve(
        mode = mode,
        nativeSupported = nativeSupported,
        overlayPermitted = overlayGranted,
        overlayRestricted = false,
        threatWindowActive = false,
    ).needsOverlayPermission
}

/**
 * Confirmation policy for island allow decisions (spec §6):
 * overriding a confirmed-malicious block and creating a
 * permanent exception always require explicit confirmation;
 * a plain Allow once does not.
 */
object IslandAllowPolicy {

    fun requiresConfirmation(malicious: Boolean, permanent: Boolean): Boolean =
        malicious || permanent
}

// ---------------------------------------------------------------------------
// Custom-island layout (cutout adaptation)
// ---------------------------------------------------------------------------

/** A cutout rect in pixels, as reported by DisplayCutout. */
data class CutoutRect(val left: Int, val top: Int, val right: Int, val bottom: Int) {
    val width: Int get() = right - left
    val height: Int get() = bottom - top
    val centerX: Int get() = (left + right) / 2
}

enum class CutoutKind { NONE, CENTER_PUNCH, LEFT_PUNCH, RIGHT_PUNCH, WATERDROP, NOTCH }

/** Screen geometry inputs (px) for island placement. */
data class IslandScreenMetrics(
    val screenWidthPx: Int,
    val screenHeightPx: Int,
    val statusBarHeightPx: Int,
    val density: Float,
    val cutouts: List<CutoutRect> = emptyList(),
    /** DisplayCutout.getSafeInsetTop (deepest cutout bottom), 0 if none. */
    val cutoutSafeInsetTopPx: Int = 0,
)

/**
 * Computed island placement (px). The window is full-width at
 * [windowTopPx] with WRAP_CONTENT height; the capsule is centered
 * with [capsuleMaxWidthPx]; content pads around a center cutout
 * via [contentPadLeftPx]/[contentPadRightPx]; the danger badge
 * sits on [badgeOnRight] side of the capsule.
 */
data class IslandLayout(
    val kind: CutoutKind,
    val windowTopPx: Int,
    val capsuleMaxWidthPx: Int,
    val capsuleMinHeightPx: Int,
    val contentPadLeftPx: Int,
    val contentPadRightPx: Int,
    val badgeOnRight: Boolean,
)

object IslandLayoutCalculator {

    /**
     * Classifies the top cutout and computes placement. Cutouts
     * are assumed top-anchored (top == 0) — the only kind that
     * interacts with a status-bar island.
     */
    fun compute(metrics: IslandScreenMetrics): IslandLayout {
        val density = metrics.density.coerceAtLeast(0.5f)
        val screenW = metrics.screenWidthPx.coerceAtLeast(1)
        val topCutouts = metrics.cutouts.filter { it.top == 0 && it.width > 0 }
        val primary = topCutouts.maxByOrNull { it.width }
        val kind = classify(primary, screenW, density)

        // The island row sits just below the status bar so it
        // never covers status icons; with a deep notch the row
        // starts below the cutout bottom.
        val windowTop = maxOf(metrics.statusBarHeightPx, metrics.cutoutSafeInsetTopPx) +
            dp(4f, density)

        val sideMargin = dp(12f, density)
        var maxWidth = (screenW - 2 * sideMargin).coerceAtLeast(dp(160f, density))
            .coerceAtMost(dp(420f, density))
        if (primary != null &&
            (kind == CutoutKind.LEFT_PUNCH || kind == CutoutKind.RIGHT_PUNCH)
        ) {
            // Centered capsule must clear a side punch hole:
            // symmetric clearance from the cutout's far edge.
            val clearEdge = if (kind == CutoutKind.LEFT_PUNCH) {
                primary.right + dp(8f, density)
            } else {
                screenW - primary.left + dp(8f, density)
            }
            maxWidth = minOf(maxWidth, screenW - 2 * clearEdge)
                .coerceAtLeast(dp(160f, density))
        }

        var padLeft = dp(14f, density)
        var padRight = dp(14f, density)
        if (kind == CutoutKind.CENTER_PUNCH && primary != null) {
            // Content flows around the punch hole: each side pad
            // clears half the cutout + breathing room.
            val clear = primary.width / 2 + dp(10f, density)
            padLeft = clear
            padRight = clear
        }

        // Badge side: right unless a right-side cutout eats the
        // space or the capsule would overflow.
        val badgeWidth = dp(108f, density)
        val badgeOnRight = when (kind) {
            CutoutKind.RIGHT_PUNCH, CutoutKind.NOTCH -> false
            else -> {
                val capsuleLeft = (screenW - maxWidth) / 2
                capsuleLeft + maxWidth + dp(6f, density) + badgeWidth <= screenW - sideMargin ||
                    kind == CutoutKind.CENTER_PUNCH || kind == CutoutKind.NONE
            }
        }

        return IslandLayout(
            kind = kind,
            windowTopPx = windowTop,
            capsuleMaxWidthPx = maxWidth,
            capsuleMinHeightPx = dp(40f, density),
            contentPadLeftPx = padLeft,
            contentPadRightPx = padRight,
            badgeOnRight = badgeOnRight,
        )
    }

    internal fun classify(cutout: CutoutRect?, screenWidthPx: Int, density: Float): CutoutKind {
        if (cutout == null || cutout.width <= 0) return CutoutKind.NONE
        val widthDp = cutout.width / density
        val heightDp = cutout.height / density
        val centerX = cutout.centerX
        val third = screenWidthPx / 3
        val centered = centerX in third..(screenWidthPx - third)
        return when {
            // Wide + tall + centered: classic notch.
            centered && widthDp >= 110f && heightDp >= 20f -> CutoutKind.NOTCH
            // Narrow centered with a tapered profile: waterdrop
            // (teardrop) — slightly wider than a punch hole.
            centered && widthDp in 34f..110f -> CutoutKind.WATERDROP
            centered -> CutoutKind.CENTER_PUNCH
            centerX < third -> CutoutKind.LEFT_PUNCH
            else -> CutoutKind.RIGHT_PUNCH
        }
    }

    private fun dp(value: Float, density: Float): Int = (value * density).toInt()
}

/** Island window rect in pixels (x/y = top-left). */
class IslandRect(
    val x: Int,
    val y: Int,
    val width: Int,
    val height: Int,
) {
    val left: Int get() = x
    val top: Int get() = y
    val right: Int get() = x + width
    val bottom: Int get() = y + height

    override fun toString(): String = "IslandRect(x=$x, y=$y, w=$width, h=$height)"
}

/**
 * Rect-level cutout adaptation seam over [IslandLayoutCalculator]:
 * the island rect for a screen + top cutout. The rect always sits
 * below the status bar and below the cutout bottom, and a
 * centered capsule clears side punch holes — it never overlaps
 * the cutout or status icons.
 */
object IslandCutoutLayout {

    fun islandRect(
        screenWidthPx: Int,
        statusBarHeightPx: Int,
        cutoutLeft: Int,
        cutoutRight: Int,
        cutoutBottom: Int,
        density: Float,
    ): IslandRect {
        val cutouts = if (cutoutRight > cutoutLeft && cutoutBottom > 0) {
            listOf(CutoutRect(cutoutLeft, 0, cutoutRight, cutoutBottom))
        } else {
            emptyList()
        }
        val layout = IslandLayoutCalculator.compute(
            IslandScreenMetrics(
                screenWidthPx = screenWidthPx,
                screenHeightPx = 0,
                statusBarHeightPx = statusBarHeightPx,
                density = density,
                cutouts = cutouts,
                cutoutSafeInsetTopPx = cutoutBottom,
            ),
        )
        return IslandRect(
            x = (screenWidthPx - layout.capsuleMaxWidthPx) / 2,
            y = layout.windowTopPx,
            width = layout.capsuleMaxWidthPx,
            height = layout.capsuleMinHeightPx,
        )
    }
}
