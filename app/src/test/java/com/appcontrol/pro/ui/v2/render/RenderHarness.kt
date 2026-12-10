package com.appcontrol.pro.ui.v2.render

import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Paint
import android.graphics.Typeface
import android.os.Trace
import androidx.compose.foundation.layout.Box
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.foundation.layout.requiredHeight
import androidx.compose.foundation.layout.requiredWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.filterToOne
import androidx.compose.ui.test.junit4.AndroidComposeTestRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.ui.v2.theme.LocalMotionScale
import java.io.File
import kotlin.math.abs

/**
 * v2.1.4 rendered-verification harness (Worker C).
 *
 * Unit-test counts cannot prove a screen looks right, so this
 * harness renders the real Compose screens under Robolectric
 * native graphics, captures PNG evidence, and asserts on the
 * rendered semantics geometry (bounds, centers, text fit) plus
 * sampled pixels. It exists because v2.1.3 shipped three visual
 * defects no logic test could see (Jit, 8 Dec 2026): the Allow
 * selector squeezed into a thin oval, the table header shifted
 * off its columns with the "Application" label truncated to
 * "A…", and threat cards full of raw risk-model jargon.
 *
 * Renders land in the directory named by the `v214.renders.dir`
 * system property (build.gradle.kts wires it from the
 * V214_RENDERS_DIR environment variable, defaulting to
 * build/v214-renders).
 */

/** One render configuration: viewport width + font scale. */
data class RenderConfig(
    val name: String,
    val widthDp: Int,
    val heightDp: Int = 844,
    val fontScale: Float = 1.0f,
) {
    val density: Float = 2.625f
    fun dpToPx(dp: Float): Float = dp * density
}

object RenderConfigs {
    val PHONE = RenderConfig("390", 390)
    val NARROW = RenderConfig("320", 320)
    val PHONE_FONT130 = RenderConfig("390-font130", 390, fontScale = 1.3f)
    val NARROW_FONT130 = RenderConfig("320-font130", 320, fontScale = 1.3f)
    val ALL = listOf(PHONE, NARROW, PHONE_FONT130, NARROW_FONT130)
    val ASSERTION_SET = listOf(PHONE, NARROW, NARROW_FONT130)
}

fun rendersDir(): File {
    val dir = File(System.getProperty("v214.renders.dir") ?: "build/v214-renders")
    dir.mkdirs()
    return dir
}

/**
 * Loop 9 root cause (harness, not production): Robolectric's
 * ShadowTrace defaults to tags=TRACE_TAG_APP with an UNBOUNDED
 * previousSections queue — every android.os.Trace section
 * (Compose emits several per frame: recomposition, layout,
 * draw) is offered into that queue and never drained within a
 * test method. Frame-pumping helpers (scroll searches, settle,
 * captures) therefore grow the queue until OOM at
 * Arrays.java grow (Batch A: 1118s + OOM; A3: 1h + OOM at
 * 1536m — heap size only delays it). Production animations
 * are state-gated (scanning/connecting/applying) and read in
 * draw/layer lambdas, so the seeded surfaces do reach idle;
 * the unbounded trace queue is the defect. Fix: turn app
 * tracing off (tags=0 makes beginSection a no-op) and drain
 * the queue on every settle.
 */
fun disableRobolectricTracing() {
    // Trace.setAppTracingAllowed is not in the public SDK stub.
    // ShadowTrace.beginSection gates on its `tags` field (not
    // isEnabled), so zero tags reflectively via the shadowed
    // setAppTracingAllowed, and also setEnabled(false) for
    // Trace.isEnabled() checks (androidx.tracing). Test-only.
    runCatching {
        val method = org.robolectric.shadows.ShadowTrace::class.java
            .getDeclaredMethod("setAppTracingAllowed", Boolean::class.javaPrimitiveType)
        method.isAccessible = true
        method.invoke(null, false)
    }
    org.robolectric.shadows.ShadowTrace.setEnabled(false)
    org.robolectric.shadows.ShadowTrace.reset()
}

fun enableRobolectricTracingForControl() {
    runCatching {
        val method = org.robolectric.shadows.ShadowTrace::class.java
            .getDeclaredMethod("setAppTracingAllowed", Boolean::class.javaPrimitiveType)
        method.isAccessible = true
        method.invoke(null, true)
    }
    org.robolectric.shadows.ShadowTrace.setEnabled(true)
    org.robolectric.shadows.ShadowTrace.reset()
}

fun traceQueueSize(): Int =
    org.robolectric.shadows.ShadowTrace.getPreviousSections().size

data class IdleReport(
    val label: String,
    val idleReached: Boolean,
    val framesAdvanced: Int,
    val frameBudget: Int,
    val startClockMs: Long,
    val endClockMs: Long,
    val traceQueueStart: Int,
    val traceQueueEnd: Int,
    val semanticsStableFrames: Int,
) {
    fun describe(): String =
        "idle[$label] reached=$idleReached frames=$framesAdvanced/$frameBudget " +
            "clock=${startClockMs}->${endClockMs}ms traceQueue=$traceQueueStart->$traceQueueEnd " +
            "stableFrames=$semanticsStableFrames"
}

/**
 * Idle diagnostic (Loop 9): advances the compose clock one
 * frame at a time up to [frameBudget], fingerprinting the
 * semantics tree each frame. Idle = fingerprint unchanged for
 * 5 consecutive frames. Writes evidence to
 * rendersDir()/idle-diagnostics-<label>.txt and returns the
 * report so tests can assert idle was reached and the trace
 * queue stayed bounded. Never spins unbounded: the frame
 * budget is the per-call timeout.
 */
fun AndroidComposeTestRule<*, *>.diagnoseIdle(
    label: String,
    frameBudget: Int = 180,
): IdleReport {
    fun fingerprint(): Long {
        var hash = 1125899906842597L
        fun walk(node: androidx.compose.ui.semantics.SemanticsNode) {
            val b = node.boundsInRoot
            hash = hash * 31 + b.left.toInt()
            hash = hash * 31 + b.top.toInt()
            hash = hash * 31 + b.right.toInt()
            hash = hash * 31 + b.bottom.toInt()
            hash = hash * 31 + node.children.size
            node.children.forEach(::walk)
        }
        walk(renderRoot().fetchSemanticsNode())
        return hash
    }
    val startClock = mainClock.currentTime
    val queueStart = traceQueueSize()
    var last = fingerprint()
    var stable = 0
    var frames = 0
    var idle = false
    while (frames < frameBudget) {
        mainClock.advanceTimeByFrame()
        frames++
        val now = fingerprint()
        if (now == last) {
            stable++
            if (stable >= 5) {
                idle = true
                break
            }
        } else {
            stable = 0
            last = now
        }
    }
    val report = IdleReport(
        label = label,
        idleReached = idle,
        framesAdvanced = frames,
        frameBudget = frameBudget,
        startClockMs = startClock,
        endClockMs = mainClock.currentTime,
        traceQueueStart = queueStart,
        traceQueueEnd = traceQueueSize(),
        semanticsStableFrames = stable,
    )
    val file = File(rendersDir(), "idle-diagnostics-$label.txt")
    file.writeText(report.describe() + "\n")
    println("V214-IDLE ${report.describe()}")
    return report
}

fun designName(design: DashboardDesign): String = when (design) {
    // v2.1.7: Halo is the only design (Orbit/Classic removed).
    DashboardDesign.HALO -> "halo"
}

/**
 * Matrix slicing (Batch D1 lesson): a full 3-theme × 2-mode ×
 * 4-config matrix method exceeds per-method budgets on 1.5
 * shared CPU even with fork reuse — D1 hit ComposeTimeouts on
 * four matrix methods and the 25-min task cap. Matrix tests
 * iterate [designsInSlice] × [modesInSlice] instead of the
 * full cross product; runners select a slice with
 * -Dv214.matrix.theme=halo|orbit|classic|all and
 * -Dv214.matrix.mode=light|dark|all (forwarded by the v214
 * runners from V214_MATRIX_THEME / V214_MATRIX_MODE env).
 * Default (no property) = full matrix, so an unsliced run
 * still covers everything; sliced runs cover the same
 * assertions 1/6 at a time. Slice coverage is only complete
 * when all six theme×mode slices have run — the README
 * records the slice checklist per gate.
 */
fun designsInSlice(): List<DashboardDesign> =
    // v2.1.7: single Halo design; the slice property is kept
    // for runner compatibility but every slice is Halo.
    listOf(DashboardDesign.HALO)

fun modesInSlice(): List<Boolean> {
    val slice = (System.getProperty("v214.matrix.mode") ?: "all").lowercase()
    return when (slice) {
        "light" -> listOf(false)
        "dark" -> listOf(true)
        else -> listOf(false, true)
    }
}

fun matrixSliceLabel(): String =
    "theme=${System.getProperty("v214.matrix.theme") ?: "all"}" +
        "/mode=${System.getProperty("v214.matrix.mode") ?: "all"}"

/**
 * Sets [content] inside the real app theme at the requested
 * design / light-dark / viewport / font scale, with motion
 * collapsed to instant (scale 0) so captures are deterministic:
 * every animation's final state is identical, only the travel
 * time differs.
 */
/**
 * Repeatable themed-content holder (D1 stateChip ISE fix):
 * the compose test rule's setContent may be called only once
 * per test — a second call throws IllegalStateException
 * ("...has already set content"). Matrix tests loop
 * setThemedContent per design/config, so repeat calls swap
 * the holder state instead of re-setting content. The
 * generation key gives each swap a fresh composition subtree
 * (remember/scroll/saveable state reset), matching what a
 * fresh setContent would have produced.
 */
private class ThemedContentHolder(
    design: DashboardDesign,
    dark: Boolean,
    config: RenderConfig,
    inspectionMode: Boolean,
    content: @Composable () -> Unit,
) {
    var design by mutableStateOf(design)
    var dark by mutableStateOf(dark)
    var config by mutableStateOf(config)
    var inspectionMode by mutableStateOf(inspectionMode)
    var content by mutableStateOf(content)
    var generation by mutableIntStateOf(0)

    fun update(
        design: DashboardDesign,
        dark: Boolean,
        config: RenderConfig,
        inspectionMode: Boolean,
        content: @Composable () -> Unit,
    ) {
        this.design = design
        this.dark = dark
        this.config = config
        this.inspectionMode = inspectionMode
        this.content = content
        generation++
    }
}

private val themedContentHolders =
    java.util.Collections.synchronizedMap(
        java.util.WeakHashMap<Any, ThemedContentHolder>(),
    )

@Composable
private fun ThemedContentRoot(holder: ThemedContentHolder) {
    val design = holder.design
    val dark = holder.dark
    val config = holder.config
    val inspectionMode = holder.inspectionMode
    // v2.1.7: Halo-only theme (no design/dynamicColor params).
    // The holder's design field is retained for call-site
    // compatibility and ignored.
    AmarV2Theme(
        mode = if (dark) {
            com.appcontrol.pro.ui.v2.state.V2ThemeMode.DARK
        } else {
            com.appcontrol.pro.ui.v2.state.V2ThemeMode.LIGHT
        },
    ) {
        val configuration = Configuration().apply {
            screenWidthDp = config.widthDp
            screenHeightDp = config.heightDp
            densityDpi = (config.density * 160).toInt()
            fontScale = config.fontScale
        }
        CompositionLocalProvider(
            LocalDensity provides Density(config.density, config.fontScale),
            LocalConfiguration provides configuration,
            LocalMotionScale provides 0f,
            androidx.compose.ui.platform.LocalInspectionMode provides inspectionMode,
        ) {
            Box(
                modifier = Modifier
                    .requiredWidth(config.widthDp.dp)
                    .requiredHeight(config.heightDp.dp)
                    .testTag(RENDER_ROOT_TAG),
            ) {
                key(holder.generation) {
                    holder.content()
                }
            }
        }
    }
}

fun AndroidComposeTestRule<*, *>.setThemedContent(
    design: DashboardDesign,
    dark: Boolean,
    config: RenderConfig,
    // Inspection mode freezes infinite animations (ScoreRing
    // shimmer, Shizuku dot pulse): with motion scale 0 an
    // infiniteRepeatable still requests frames forever, and
    // every pumped frame recomposes + redraws the whole screen
    // in software while Robolectric's ShadowTrace accumulates
    // looper traces — measured 1118s + OOM for 5 dashboard
    // tests (Batch A). Production never reads
    // LocalInspectionMode, so rendered output is unchanged
    // except animation travel. Pass false only for a test that
    // genuinely depends on LaunchedEffect execution.
    inspectionMode: Boolean = true,
    content: @Composable () -> Unit,
) {
    mainClock.autoAdvance = false
    disableRobolectricTracing()
    val existing = synchronized(themedContentHolders) {
        themedContentHolders[this]
    }
    if (existing == null) {
        val holder = ThemedContentHolder(
            design, dark, config, inspectionMode, content,
        )
        synchronized(themedContentHolders) {
            themedContentHolders[this] = holder
        }
        setContent {
            ThemedContentRoot(holder)
        }
    } else {
        existing.update(design, dark, config, inspectionMode, content)
    }
    settleStable()
}

/**
 * Advances a bounded number of frames until layout settles.
 * Previously advanceTimeBy(4000): ~250 frames of full-screen
 * software redraw per settle (and captureRender settles again),
 * the main render-test cost driver. Finite animations are
 * already instant via LocalMotionScale 0 and infinite ones
 * are frozen by inspection mode, so a few frames suffice.
 */
fun AndroidComposeTestRule<*, *>.settle(frames: Int = 3) {
    // Bounded settle (matrix-timeout cycle 3): runOnIdle()
    // advances the manual clock frame-by-frame until compose
    // idle; on this VM each frame is a full software redraw,
    // so a finite spring/AnimatedContent tail can burn the
    // whole 60s waitForIdle budget and throw
    // ComposeTimeoutException (D1 + slice1 matrix failures).
    // Instead: advance a fixed small number of frames, flush
    // the paused main looper once (LaunchedEffect posts), and
    // stop. Tests that need layout stability use
    // settleStable(), which is fingerprint-bounded.
    repeat(frames) { mainClock.advanceTimeByFrame() }
    org.robolectric.shadows.ShadowLooper.idleMainLooper()
    // Drain any trace sections accumulated during the frames
    // above so the queue can never grow across a method.
    org.robolectric.shadows.ShadowTrace.reset()
}

/**
 * Advances frames until the semantics fingerprint is stable
 * for 3 consecutive frames, at most [budget] frames. Never
 * calls runOnIdle/waitForIdle, so it cannot ComposeTimeout;
 * if the budget exhausts, layout is as settled as the budget
 * allows and assertions report the real geometry.
 */
fun AndroidComposeTestRule<*, *>.settleStable(budget: Int = 40) {
    fun fingerprint(): Long {
        var hash = 1125899906842597L
        fun walk(node: androidx.compose.ui.semantics.SemanticsNode) {
            val b = node.boundsInRoot
            hash = hash * 31 + b.left.toInt()
            hash = hash * 31 + b.top.toInt()
            hash = hash * 31 + b.right.toInt()
            hash = hash * 31 + b.bottom.toInt()
            hash = hash * 31 + node.children.size
            node.children.forEach(::walk)
        }
        walk(renderRoot().fetchSemanticsNode())
        return hash
    }
    var last = fingerprint()
    var stable = 0
    var frames = 0
    while (frames < budget && stable < 3) {
        mainClock.advanceTimeByFrame()
        frames++
        val now = fingerprint()
        if (now == last) {
            stable++
        } else {
            stable = 0
            last = now
        }
    }
    org.robolectric.shadows.ShadowLooper.idleMainLooper()
    org.robolectric.shadows.ShadowTrace.reset()
}

/**
 * Bounded scroll-to-tag: swipes the full-height scrollable up
 * to [maxSwipes] times, checking for [tag] after each swipe.
 * Replaces performScrollToNode(hasText(...)), whose matcher
 * evaluation over merged semantics spun for 900s+ CPU in
 * SemanticsNode.mergeConfig (DangerMode cycle 2) and pumped
 * unbounded frames into the ShadowTrace queue. Fails fast
 * with a diagnostic instead of holding the build slot.
 */
fun AndroidComposeTestRule<*, *>.scrollToTagBounded(
    tag: String,
    maxSwipes: Int = 14,
) {
    // Fully visible, not merely composed: a partially
    // on-screen node at the viewport edge receives clicks
    // outside the root and silently no-ops (Loop 9 follow-up:
    // mark-button tap missed after composed-only scroll).
    fun present(): Boolean {
        val root = renderRoot().fetchSemanticsNode().boundsInRoot
        return onAllNodes(androidx.compose.ui.test.hasTestTag(tag))
            .fetchSemanticsNodes().any { node ->
                val b = node.boundsInRoot
                b.top >= root.top - 1f && b.bottom <= root.bottom + 1f &&
                    b.height > 0f
            }
    }
    if (present()) return
    val scrollables = onAllNodes(androidx.compose.ui.test.hasScrollAction())
        .fetchSemanticsNodes()
    checkRendered(scrollables.isNotEmpty()) { "no scrollable node to reach tag $tag" }
    val fullHeight = scrollables.maxByOrNull { it.boundsInRoot.height }!!
    val node = onAllNodes(androidx.compose.ui.test.hasScrollAction())
        .filterToOne(
            androidx.compose.ui.test.SemanticsMatcher("fullHeight") {
                it.id == fullHeight.id
            },
        )
    repeat(maxSwipes) { swipe ->
        node.performTouchInput {
            swipeUp(
                startY = center.y + height * 0.22f,
                endY = center.y - height * 0.22f,
                durationMillis = 120,
            )
        }
        mainClock.advanceTimeBy(200)
        org.robolectric.shadows.ShadowTrace.reset()
        if (present()) return
        checkRendered(swipe < maxSwipes - 1) {
            "tag $tag not reached after $maxSwipes bounded swipes"
        }
    }
}

/**
 * Bounded scroll until a node matching [matcher] is fully
 * inside the render root (clickable for real). Use before
 * tapping controls that sit below a card's title text.
 */
fun AndroidComposeTestRule<*, *>.scrollUntilNodeFullyVisible(
    matcher: androidx.compose.ui.test.SemanticsMatcher,
    maxSwipes: Int = 10,
) {
    fun visible(): Boolean {
        val root = renderRoot().fetchSemanticsNode().boundsInRoot
        return onAllNodes(matcher).fetchSemanticsNodes().any { node ->
            val b = node.boundsInRoot
            b.top >= root.top - 1f && b.bottom <= root.bottom + 1f && b.height > 0f
        }
    }
    if (visible()) return
    fun searchDown(): Boolean {
        val scrollables = onAllNodes(androidx.compose.ui.test.hasScrollAction())
            .fetchSemanticsNodes()
        checkRendered(scrollables.isNotEmpty()) { "no scrollable node for visibility scroll" }
        val fullHeight = scrollables.maxByOrNull { it.boundsInRoot.height }!!
        val node = onAllNodes(androidx.compose.ui.test.hasScrollAction())
            .filterToOne(
                androidx.compose.ui.test.SemanticsMatcher("fullHeight") {
                    it.id == fullHeight.id
                },
            )
        repeat(maxSwipes) {
            node.performTouchInput {
                swipeUp(
                    startY = center.y + height * 0.18f,
                    endY = center.y - height * 0.18f,
                    durationMillis = 120,
                )
            }
            mainClock.advanceTimeBy(200)
            org.robolectric.shadows.ShadowTrace.reset()
            if (visible()) return true
        }
        return false
    }
    if (searchDown()) return
    // Target may be above the viewport: reset to top, retry once.
    scrollToTopBounded()
    if (visible()) return
    checkRendered(searchDown()) {
        "node not fully visible after $maxSwipes bounded swipes (incl. top-reset retry)"
    }
}

/** Bounded scroll back to the top of the full-height list. */
fun AndroidComposeTestRule<*, *>.scrollToTopBounded(maxSwipes: Int = 10) {
    val scrollables = onAllNodes(androidx.compose.ui.test.hasScrollAction())
        .fetchSemanticsNodes()
    if (scrollables.isEmpty()) return
    val fullHeight = scrollables.maxByOrNull { it.boundsInRoot.height }!!
    val node = onAllNodes(androidx.compose.ui.test.hasScrollAction())
        .filterToOne(
            androidx.compose.ui.test.SemanticsMatcher("fullHeight") {
                it.id == fullHeight.id
            },
        )
    repeat(maxSwipes) {
        node.performTouchInput {
            swipeDown(
                startY = center.y - height * 0.22f,
                endY = center.y + height * 0.22f,
                durationMillis = 120,
            )
        }
        mainClock.advanceTimeBy(200)
        org.robolectric.shadows.ShadowTrace.reset()
    }
    settle()
}

/** Bounded scroll until any node with [text] is composed. */
fun AndroidComposeTestRule<*, *>.scrollUntilTextBounded(
    text: String,
    maxSwipes: Int = 14,
) {
    fun present(): Boolean {
        val root = renderRoot().fetchSemanticsNode().boundsInRoot
        return onAllNodes(androidx.compose.ui.test.hasText(text))
            .fetchSemanticsNodes().any { node ->
                val b = node.boundsInRoot
                b.top >= root.top - 1f && b.bottom <= root.bottom + 1f &&
                    b.height > 0f
            }
    }
    if (present()) return
    fun searchDown(): Boolean {
        val scrollables = onAllNodes(androidx.compose.ui.test.hasScrollAction())
            .fetchSemanticsNodes()
        checkRendered(scrollables.isNotEmpty()) { "no scrollable node to reach text $text" }
        val fullHeight = scrollables.maxByOrNull { it.boundsInRoot.height }!!
        val node = onAllNodes(androidx.compose.ui.test.hasScrollAction())
            .filterToOne(
                androidx.compose.ui.test.SemanticsMatcher("fullHeight") {
                    it.id == fullHeight.id
                },
            )
        repeat(maxSwipes) {
            node.performTouchInput {
                swipeUp(
                    startY = center.y + height * 0.22f,
                    endY = center.y - height * 0.22f,
                    durationMillis = 120,
                )
            }
            mainClock.advanceTimeBy(200)
            org.robolectric.shadows.ShadowTrace.reset()
            if (present()) return true
        }
        return false
    }
    if (searchDown()) return
    // The target may sit ABOVE the current viewport (e.g. a
    // re-anchor after scrollUntilNodeFullyVisible pushed the
    // card title off the top — IdleDiagnosticTest 2026-12-09:
    // "Flashlight not reached after 14 bounded swipes" while
    // idle was reached in 5 frames). Reset to the top and
    // search downward once more before failing.
    scrollToTopBounded()
    if (present()) return
    checkRendered(searchDown()) {
        "text $text not reached after $maxSwipes bounded swipes (incl. top-reset retry)"
    }
}

const val RENDER_ROOT_TAG = "v214-render-root"

fun AndroidComposeTestRule<*, *>.renderRoot(): SemanticsNodeInteraction =
    onNodeWithTag(RENDER_ROOT_TAG)

/**
 * Captures the render root as a PNG evidence file; returns it.
 *
 * F6 (Checker 3 r2, conclusive): captureToImage's forceRedraw
 * waits ≤2s wall-clock for a full-screen redraw; list-heavy
 * screens exceed that on this VM (1.5 CPU, software rendering),
 * so a capture placed before assertions masked real verdicts
 * across 5+ methods. PNGs are evidence, not verdicts: capture
 * is best-effort (runCatching) and can never fail a test.
 * Assertions decide; a skipped PNG is logged as
 * V214-RENDER-SKIP. Pixel-assertion tests use captureBitmap,
 * which stays strict. Callers should still place captures
 * after assertions where the captured state allows it.
 */
fun AndroidComposeTestRule<*, *>.captureRender(name: String): File {
    val file = File(rendersDir(), "$name.png")
    runCatching {
        settleStable()
        val bitmap = renderRoot().captureToImage().asAndroidBitmap()
        file.outputStream().use { out ->
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        }
        println("V214-RENDER $name -> ${file.absolutePath} (${bitmap.width}x${bitmap.height})")
    }.onFailure { error ->
        println("V214-RENDER-SKIP $name: ${error.javaClass.simpleName}: ${error.message}")
    }
    return file
}

/** Captures the render root bitmap (for pixel assertions). */
fun AndroidComposeTestRule<*, *>.captureBitmap(): Bitmap {
    settleStable()
    return renderRoot().captureToImage().asAndroidBitmap()
}

/** Bounds of a node in root coordinates (pixels). */
fun SemanticsNodeInteraction.bounds(): Rect = fetchSemanticsNode().boundsInRoot

/** Bounds translated into render-root bitmap coordinates. */
fun AndroidComposeTestRule<*, *>.boundsInBitmap(node: SemanticsNodeInteraction): Rect {
    val root = renderRoot().bounds()
    val b = node.bounds()
    return Rect(
        left = b.left - root.left,
        top = b.top - root.top,
        right = b.right - root.left,
        bottom = b.bottom - root.top,
    )
}

/**
 * All text strings currently displayed inside the render root
 * (semantics Text nodes whose bounds intersect the viewport).
 * Off-screen lazy items are not composed, and collapsed
 * expandables are not in the semantics tree, so this is the
 * card-face / screen-face text a user actually sees.
 */
fun AndroidComposeTestRule<*, *>.displayedTexts(): List<String> {
    val root = renderRoot().bounds()
    val texts = mutableListOf<String>()
    fun walk(node: androidx.compose.ui.semantics.SemanticsNode) {
        val config = node.config
        val textList = config.getOrNull(
            androidx.compose.ui.semantics.SemanticsProperties.Text,
        )
        if (textList != null && node.boundsInRoot.overlaps(root)) {
            textList.forEach { texts += it.text }
        }
        node.children.forEach(::walk)
    }
    walk(renderRoot().fetchSemanticsNode())
    return texts
}

/** Intrinsic single-line width of [text] in px at the given style size. */
fun intrinsicTextWidthPx(
    text: String,
    fontSizeSp: Float,
    bold: Boolean,
    config: RenderConfig,
    letterSpacingSp: Float = 0f,
): Float {
    val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = fontSizeSp * config.density * config.fontScale
        typeface = if (bold) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
        letterSpacing = if (textSize > 0f) {
            letterSpacingSp * config.density * config.fontScale / textSize
        } else {
            0f
        }
    }
    return paint.measureText(text)
}

/**
 * Pixel-level selector shape check: finds the bounding box of
 * non-background pixels inside [region] (bitmap coordinates)
 * and returns its width/height aspect ratio. A true circle
 * yields ~1.0; the v2.1.3 squeezed Allow selector yields a
 * thin vertical oval (aspect well below 0.7). Background is
 * sampled from the region's corners (card surface), so the
 * check works for ring (unselected) and filled (selected)
 * selectors in every theme.
 */
fun selectorPixelAspect(bitmap: Bitmap, region: Rect): PixelShape {
    val left = region.left.toInt().coerceIn(0, bitmap.width - 1)
    val top = region.top.toInt().coerceIn(0, bitmap.height - 1)
    val right = region.right.toInt().coerceIn(left + 1, bitmap.width)
    val bottom = region.bottom.toInt().coerceIn(top + 1, bitmap.height)
    val bg = bitmap.getPixel(left, top)
    val bgR = android.graphics.Color.red(bg)
    val bgG = android.graphics.Color.green(bg)
    val bgB = android.graphics.Color.blue(bg)
    var minX = Int.MAX_VALUE
    var maxX = Int.MIN_VALUE
    var minY = Int.MAX_VALUE
    var maxY = Int.MIN_VALUE
    var hits = 0
    for (y in top until bottom) {
        for (x in left until right) {
            val p = bitmap.getPixel(x, y)
            val d = abs(android.graphics.Color.red(p) - bgR) +
                abs(android.graphics.Color.green(p) - bgG) +
                abs(android.graphics.Color.blue(p) - bgB)
            if (d > 60) {
                hits++
                if (x < minX) minX = x
                if (x > maxX) maxX = x
                if (y < minY) minY = y
                if (y > maxY) maxY = y
            }
        }
    }
    if (hits == 0 || maxX < minX || maxY < minY) {
        return PixelShape(widthPx = 0, heightPx = 0, aspect = 0f, hits = 0)
    }
    val w = maxX - minX + 1
    val h = maxY - minY + 1
    return PixelShape(widthPx = w, heightPx = h, aspect = w.toFloat() / h.toFloat(), hits = hits)
}

data class PixelShape(val widthPx: Int, val heightPx: Int, val aspect: Float, val hits: Int)

/** Fails with a readable message when [condition] is false. */
fun checkRendered(condition: Boolean, message: () -> String) {
    if (!condition) throw AssertionError(message())
}
