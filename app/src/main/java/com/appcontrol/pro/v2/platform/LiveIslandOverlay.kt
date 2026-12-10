package com.appcontrol.pro.v2.platform

import android.content.ComponentCallbacks
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.PixelFormat
import android.os.Build
import android.view.Gravity
import android.view.WindowInsets
import android.view.WindowManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import androidx.lifecycle.setViewTreeLifecycleOwner
import androidx.lifecycle.setViewTreeViewModelStoreOwner
import androidx.savedstate.SavedStateRegistry
import androidx.savedstate.SavedStateRegistryController
import androidx.savedstate.SavedStateRegistryOwner
import androidx.savedstate.setViewTreeSavedStateRegistryOwner
import com.appcontrol.pro.v2.engine.ThreatDeepLink
import com.appcontrol.pro.MainActivity
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.screens.IslandPanelContent
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * Custom Dynamic Island overlay (v2.1.4 Worker K, spec §7).
 *
 * A single [WindowManager] window (TYPE_APPLICATION_OVERLAY)
 * recreating the approved capsule design on phones without
 * native island support. Created lazily by [LiveIsland] only on
 * the first CUSTOM arbiter resolution — on native-supporting
 * phones this class is never instantiated (Jit, 10:29).
 *
 * Hardening (spec §7.1): WRAP_CONTENT window so touches outside
 * the island pass through; layout from [IslandLayoutCalculator]
 * (cutouts/insets); relayout only when placement changes; one
 * window instance across lifecycle churn; addView failure
 * reports false so the arbiter falls back to the notification.
 */
class LiveIslandOverlay(private val context: Context) {

    private val windowManager =
        context.getSystemService(WindowManager::class.java)
    private var composeView: ComposeView? = null
    private var owner: OverlayOwner? = null
    private var lastLayout: IslandLayout? = null
    private val layoutFlow = MutableStateFlow<IslandLayout?>(null)

    /** True while the island window is attached. */
    private var showing = false

    /** The island wants to be visible (arbiter said CUSTOM). */
    private var wantsShowing = false
    private var screenLocked = false
    private var sensitiveScreen = false
    private var overlayGranted = true

    private val restricted: Boolean
        get() = screenLocked || sensitiveScreen || !overlayGranted

    private val callbacks = object : ComponentCallbacks {
        override fun onConfigurationChanged(newConfig: Configuration) {
            // Rotation / fold / font scale: recompute placement.
            val layout = computeLayout()
            layoutFlow.value = layout
            val view = composeView ?: return
            if (layout != lastLayout) {
                lastLayout = layout
                runCatching {
                    val params = view.layoutParams as? WindowManager.LayoutParams ?: return
                    params.y = layout.windowTopPx
                    windowManager?.updateViewLayout(view, params)
                }
            }
        }

        override fun onLowMemory() = Unit
    }

    fun isShowing(): Boolean = showing

    /**
     * Window params for the island: WRAP_CONTENT so the window
     * hugs the capsule/panel and touches outside its bounds pass
     * through; NOT_FOCUSABLE + NOT_TOUCH_MODAL so it never
     * blocks gestures or system controls.
     */
    fun windowParams(): WindowManager.LayoutParams {
        val layout = computeLayout()
        return WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
            y = layout.windowTopPx
        }
    }

    /** Island rect for a screen geometry (rotation seam). */
    fun layoutFor(screenWidthPx: Int, screenHeightPx: Int): IslandRect {
        val density = context.resources.displayMetrics.density
        val current = computeLayout()
        return IslandCutoutLayout.islandRect(
            screenWidthPx = screenWidthPx,
            statusBarHeightPx = (current.windowTopPx - (4 * density).toInt())
                .coerceAtLeast(0),
            cutoutLeft = 0,
            cutoutRight = 0,
            cutoutBottom = 0,
            density = density,
        )
    }

    /** Shows the island (arbiter resolved CUSTOM). */
    fun show(): Boolean {
        wantsShowing = true
        return if (restricted) false else showOrUpdate()
    }

    /** Content update: same window, no remove+add flicker. */
    fun update(): Boolean = if (wantsShowing && !restricted) showOrUpdate() else showing

    /**
     * Mode-driven presentation (settings preview / verification):
     * resolves through [IslandPresentationResolver] and applies
     * it — CUSTOM shows the window, anything else hides it.
     * With a decision pending the custom island presents on
     * native phones too (decision buttons on the island).
     */
    fun applyPresentation(
        mode: IslandPresentationMode,
        nativeSupported: Boolean,
        overlayGranted: Boolean,
        decisionPending: Boolean = false,
    ): IslandPresentation {
        this.overlayGranted = overlayGranted
        val presentation = IslandPresentationResolver.resolve(
            mode, nativeSupported, overlayGranted, decisionPending,
        )
        if (presentation == IslandPresentation.CUSTOM) {
            show()
        } else {
            hide()
        }
        return presentation
    }

    /** Lock-screen transition: hide while locked, resume after. */
    fun onScreenLocked(locked: Boolean) {
        screenLocked = locked
        syncWindow()
    }

    /** Sensitive foreground screen: hide, resume when it leaves. */
    fun onSensitiveScreen(sensitive: Boolean) {
        sensitiveScreen = sensitive
        syncWindow()
    }

    /** Overlay permission grant/revoke mid-session. */
    fun onOverlayPermissionChanged(granted: Boolean) {
        overlayGranted = granted
        syncWindow()
    }

    private fun syncWindow() {
        if (wantsShowing && !restricted) {
            showOrUpdate()
        } else if (showing) {
            removeWindow()
        }
    }

    private fun removeWindow() {
        val view = composeView ?: return
        composeView = null
        showing = false
        runCatching { context.unregisterComponentCallbacks(callbacks) }
        // Synchronous removal: plain removeView only posts the
        // detach (MSG_DIE) to the view root's handler, so the
        // window stays attached until the looper drains — a mode
        // switch could then post the native surface while the
        // custom window is still up (both surfaces at once,
        // violating the strict never-both rule), and a rapid
        // re-show would stack a second window. removeViewImmediate
        // detaches now, before any surface switch proceeds.
        val removed = runCatching {
            windowManager?.removeViewImmediate(view)
        }.isSuccess
        if (!removed) {
            runCatching { windowManager?.removeView(view) }
        }
        owner?.destroy()
        owner = null
        lastLayout = null
    }

    /**
     * Shows (or updates) the island window. Returns false when
     * the system refused the window (permission revoked,
     * restricted surface) so the caller falls back.
     */
    fun showOrUpdate(): Boolean {
        val wm = windowManager ?: return false
        val layout = computeLayout()
        layoutFlow.value = layout
        val existing = composeView
        if (existing != null) {
            if (layout != lastLayout) {
                lastLayout = layout
                runCatching {
                    val params = existing.layoutParams as? WindowManager.LayoutParams
                        ?: return true
                    params.y = layout.windowTopPx
                    wm.updateViewLayout(existing, params)
                }
            }
            return true
        }
        val overlayOwner = OverlayOwner()
        val view = ComposeView(context).apply {
            setViewTreeLifecycleOwner(overlayOwner)
            setViewTreeViewModelStoreOwner(overlayOwner)
            setViewTreeSavedStateRegistryOwner(overlayOwner)
            setContent {
                AmarV2Theme {
                    IslandOverlayRoot(layoutFlow)
                }
            }
        }
        val params = windowParams()
        overlayOwner.start()
        val added = runCatching { wm.addView(view, params) }.isSuccess
        if (!added) {
            overlayOwner.destroy()
            return false
        }
        composeView = view
        showing = true
        owner = overlayOwner
        lastLayout = layout
        runCatching { context.registerComponentCallbacks(callbacks) }
        return true
    }

    fun hide() {
        wantsShowing = false
        removeWindow()
    }

    /** Screen metrics → island placement (spec §7). */
    internal fun computeLayout(): IslandLayout {
        val metrics = context.resources.displayMetrics
        var statusBarPx = 0
        var cutouts: List<CutoutRect> = emptyList()
        var safeInsetTop = 0
        var screenW = metrics.widthPixels
        var screenH = metrics.heightPixels
        runCatching {
            val windowMetrics = windowManager?.currentWindowMetrics
            if (windowMetrics != null) {
                screenW = windowMetrics.bounds.width()
                screenH = windowMetrics.bounds.height()
                val insets = windowMetrics.windowInsets
                statusBarPx = insets.getInsets(WindowInsets.Type.statusBars()).top
                insets.displayCutout?.let { cutout ->
                    safeInsetTop = cutout.safeInsetTop
                    cutouts = cutout.boundingRects.map { rect ->
                        CutoutRect(rect.left, rect.top, rect.right, rect.bottom)
                    }
                }
            }
        }
        if (statusBarPx <= 0) {
            val resId = context.resources.getIdentifier(
                "status_bar_height", "dimen", "android",
            )
            if (resId > 0) statusBarPx = context.resources.getDimensionPixelSize(resId)
        }
        return IslandLayoutCalculator.compute(
            IslandScreenMetrics(
                screenWidthPx = screenW,
                screenHeightPx = screenH,
                statusBarHeightPx = statusBarPx,
                density = metrics.density,
                cutouts = cutouts,
                cutoutSafeInsetTopPx = safeInsetTop,
            ),
        )
    }

    /** Minimal lifecycle owner for the overlay composition. */
    private class OverlayOwner :
        LifecycleOwner, ViewModelStoreOwner, SavedStateRegistryOwner {
        private val registry = LifecycleRegistry(this)
        private val savedStateController = SavedStateRegistryController.create(this)
        override val lifecycle: Lifecycle get() = registry
        override val viewModelStore: ViewModelStore = ViewModelStore()
        override val savedStateRegistry: SavedStateRegistry
            get() = savedStateController.savedStateRegistry

        fun start() {
            savedStateController.performRestore(null)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_CREATE)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_START)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_RESUME)
        }

        fun destroy() {
            registry.handleLifecycleEvent(Lifecycle.Event.ON_PAUSE)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_STOP)
            registry.handleLifecycleEvent(Lifecycle.Event.ON_DESTROY)
            viewModelStore.clear()
        }
    }
}

// ---------------------------------------------------------------------------
// Overlay composition
// ---------------------------------------------------------------------------

@Composable
internal fun IslandOverlayRoot(layoutFlow: MutableStateFlow<IslandLayout?>) {
    val context = LocalContext.current
    val render by LiveIsland.render.collectAsState()
    val panel by LiveIsland.panel.collectAsState()
    val panelOpen by LiveIsland.overlayPanelOpen.collectAsState()
    val layout by layoutFlow.collectAsState()
    val state = render.state
    if (state is LiveIslandUiState.Hidden) return
    val strings = AndroidLiveIslandStrings(context)
    val content = LiveIslandContentBuilder.build(state, strings, render.displayOptions)
        ?: return
    val density = LocalDensity.current
    val capsuleMaxWidth = with(density) {
        (layout?.capsuleMaxWidthPx ?: 1080).toDp()
    }
    val padLeft = with(density) { (layout?.contentPadLeftPx ?: 42).toDp() }
    val padRight = with(density) { (layout?.contentPadRightPx ?: 42).toDp() }
    val badgeOnRight = layout?.badgeOnRight ?: true

    // Capsule dismissed by swipe-up while a danger badge is
    // unresolved (spec §5): the live capsule hides, the badge
    // stays visible and tappable until the finding is decided.
    val capsuleDismissed = render.capsuleDismissed &&
        state is LiveIslandUiState.Live && state.badge != null
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.padding(horizontal = 8.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (!badgeOnRight) {
                DangerBadge(content, state)
                ScanShieldBadge(content)
            }
            if (!capsuleDismissed) IslandCapsule(
                state = state,
                content = content,
                maxWidth = capsuleMaxWidth,
                padLeft = padLeft,
                padRight = padRight,
                // Two-stage tap (Jit, 9 Dec 2026): first tap
                // expands in place, second tap opens details.
                onTap = { LiveIsland.onIslandBodyTap(context, content.tapTarget) },
                onSwipeDismiss = { LiveIsland.onOverlayDismissed(context) },
            )
            if (badgeOnRight) {
                DangerBadge(content, state)
                ScanShieldBadge(content)
            }
        }
        AnimatedVisibility(
            visible = panelOpen && panel != null,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut(),
        ) {
            val current = panel
            if (current != null) {
                val bodyInteraction = remember { MutableInteractionSource() }
                Surface(
                    color = MaterialTheme.colorScheme.surface,
                    shape = RoundedCornerShape(20.dp),
                    shadowElevation = 12.dp,
                    modifier = Modifier
                        .padding(top = 6.dp)
                        .widthIn(max = capsuleMaxWidth + 80.dp)
                        .testTag("live_island_panel_surface")
                        // Second stage of the two-stage tap:
                        // tapping the expanded island body (not
                        // a button — buttons consume their own
                        // taps) opens the app details.
                        .clickable(
                            interactionSource = bodyInteraction,
                            indication = null,
                        ) { LiveIsland.onIslandBodyTap(context, content.tapTarget) },
                ) {
                    Column(
                        modifier = Modifier
                            .heightIn(max = 520.dp)
                            .verticalScroll(rememberScrollState()),
                    ) {
                        IslandPanelContent(
                            panel = current,
                            showHeader = true,
                            islandSurface = true,
                            onClose = { LiveIsland.closePanel() },
                            onAction = { LiveIsland.requestAction(context, it) },
                            onConfirm = { LiveIsland.confirmPendingAction(context) },
                            onCancelConfirm = { LiveIsland.cancelPendingAction() },
                            onViewDetails = {
                                LiveIsland.closePanel()
                                openApp(context, current.data.dangerId)
                            },
                            onOpenMonitoring = {
                                LiveIsland.closePanel()
                                openApp(context, null)
                            },
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                }
            }
        }
    }
}

private fun openHistory(context: Context) {
    val intent = Intent(context, MainActivity::class.java).apply {
        putExtra(MainActivity.EXTRA_OPEN_ROUTE, MainActivity.ROUTE_THREAT_HISTORY)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
    }
    runCatching { context.startActivity(intent) }
}

private fun openApp(context: Context, dangerId: String?) {
    val intent = Intent(context, MainActivity::class.java).apply {
        if (dangerId != null) {
            putExtra(ThreatDeepLink.EXTRA_DANGER_ID, dangerId)
        } else {
            putExtra(
                com.appcontrol.pro.v2.vpnmode.VpnNavIntents.EXTRA_OPEN_SCREEN,
                com.appcontrol.pro.v2.vpnmode.VpnNavIntents.SCREEN_NETWORK_TRACKING,
            )
        }
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
    }
    runCatching { context.startActivity(intent) }
}

@Composable
private fun IslandCapsule(
    state: LiveIslandUiState,
    content: LiveIslandContent,
    maxWidth: androidx.compose.ui.unit.Dp,
    padLeft: androidx.compose.ui.unit.Dp,
    padRight: androidx.compose.ui.unit.Dp,
    onTap: () -> Unit,
    onSwipeDismiss: () -> Unit,
) {
    val warning = state is LiveIslandUiState.Warning
    val glow by animateColorAsState(
        targetValue = if (warning) Color(0xFFB71C1C) else Color(0xFF2E7D32),
        animationSpec = tween(350),
        label = "islandGlow",
    )
    val capsuleDescription = stringResource(
        R.string.v214_live_island_capsule_desc_fmt, content.title,
    )
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .testTag("live_island_capsule")
            .widthIn(max = maxWidth)
            .heightIn(min = 40.dp)
            .shadow(
                elevation = 10.dp,
                shape = RoundedCornerShape(50),
                ambientColor = glow.copy(alpha = 0.55f),
                spotColor = glow.copy(alpha = 0.55f),
            )
            .clip(RoundedCornerShape(50))
            .background(
                Brush.verticalGradient(
                    colors = listOf(Color(0xFF1C1F22), Color(0xFF0D0F11)),
                ),
            )
            .border(1.dp, glow.copy(alpha = 0.65f), RoundedCornerShape(50))
            .semantics {
                role = Role.Button
                contentDescription = capsuleDescription
            }
            .clickable { onTap() }
            .pointerInput(Unit) {
                var totalDrag = 0f
                detectVerticalDragGestures(
                    onDragStart = { totalDrag = 0f },
                    onVerticalDrag = { _, dragAmount -> totalDrag += dragAmount },
                    onDragEnd = {
                        if (totalDrag < -60f) onSwipeDismiss()
                    },
                )
            }
            .padding(start = padLeft, end = padRight, top = 8.dp, bottom = 8.dp),
    ) {
        // One icon only (Jit, 9 Dec 2026 design fix): the
        // current app's icon leads the pill; the Amar
        // Security mark appears only when no app icon is
        // available. Two logos crowded the text out.
        //
        // v2.1.9: a live destination whose app cannot be
        // resolved shows the neutral generic icon — Amar
        // Security's logo is never a stand-in for another
        // app. The logo remains only for placeholder/own
        // states with no requesting app.
        val packageName = when (state) {
            is LiveIslandUiState.Live -> state.displayed?.packageName
            is LiveIslandUiState.Warning -> state.entry.packageName
            is LiveIslandUiState.InstallSafe -> state.packageName
            is LiveIslandUiState.AllowedTransient -> state.packageName
            is LiveIslandUiState.DangerModeProgressState ->
                state.progress.currentPackage
            else -> null
        }
        val appLabel = when (state) {
            is LiveIslandUiState.Live -> state.displayed?.appLabel
            is LiveIslandUiState.Warning -> state.entry.appLabel
            is LiveIslandUiState.InstallSafe -> state.appLabel
            is LiveIslandUiState.AllowedTransient -> state.appLabel
            is LiveIslandUiState.DangerModeProgressState ->
                state.progress.currentAppLabel
            else -> null
        }
        val hasLiveDestination = when (state) {
            is LiveIslandUiState.Live -> state.displayed != null
            is LiveIslandUiState.Warning -> true
            is LiveIslandUiState.InstallSafe -> true
            is LiveIslandUiState.AllowedTransient -> true
            else -> false
        }
        if (packageName != null) {
            AppIcon(packageName = packageName, appName = appLabel ?: packageName, size = 20.dp)
        } else if (hasLiveDestination) {
            Image(
                painter = painterResource(R.drawable.ic_island_generic_app),
                contentDescription = null,
                modifier = Modifier
                    .size(20.dp)
                    .clip(CircleShape),
            )
        } else {
            Image(
                painter = painterResource(R.mipmap.ic_launcher),
                contentDescription = null,
                modifier = Modifier
                    .size(20.dp)
                    .clip(CircleShape),
            )
        }
        Spacer(Modifier.width(7.dp))
        // The capsule shows the island line only: app + flag
        // + status (Jit, 9 Dec 2026) — never the address,
        // never long enough to scroll. Font shrinks before
        // anything ellipsizes.
        val capsuleFontSize = when {
            LiveIslandContentBuilder.graphemeCount(content.chipText) > 40 -> 11.sp
            LiveIslandContentBuilder.graphemeCount(content.chipText) > 30 -> 12.sp
            else -> 13.sp
        }
        Text(
            text = content.chipText,
            color = Color.White,
            fontSize = capsuleFontSize,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f, fill = false),
        )
        val showDots = state is LiveIslandUiState.Live && !state.idle &&
            state.displayed != null
        if (showDots) {
            Spacer(Modifier.width(6.dp))
            ActivityDots(pulseKey = (state as? LiveIslandUiState.Live)?.displayed?.destKey)
        }
    }
}

@Composable
private fun ActivityDots(pulseKey: Any?) {
    // Event-driven pulse (v2.1.4 Worker F audit): the dots pulse
    // a few cycles when the displayed destination changes, then
    // rest static. An infinite transition kept the overlay's
    // render thread waking every frame indefinitely for a
    // decorative effect — continuous rendering the island
    // performance standard forbids.
    val alpha = androidx.compose.runtime.remember {
        androidx.compose.animation.core.Animatable(0.85f)
    }
    androidx.compose.runtime.LaunchedEffect(pulseKey) {
        repeat(3) {
            alpha.animateTo(0.3f, tween(280))
            alpha.animateTo(1f, tween(280))
        }
        alpha.animateTo(0.85f, tween(200))
    }
    Row(horizontalArrangement = Arrangement.spacedBy(3.dp)) {
        repeat(3) { index ->
            Box(
                modifier = Modifier
                    .size(5.dp)
                    .clip(CircleShape)
                    .background(
                        Color(0xFF66BB6A).copy(
                            alpha = (alpha.value * (1f - index * 0.18f))
                                .coerceIn(0f, 1f),
                        ),
                    ),
            )
        }
    }
}

@Composable
private fun DangerBadge(content: LiveIslandContent, state: LiveIslandUiState) {
    val badgeText = content.badgeText ?: return
    val entryKey = content.badgeEntryKey ?: return
    val context = LocalContext.current
    val description = stringResource(
        R.string.v214_live_island_badge_desc_fmt, badgeText,
    )
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .testTag("live_island_badge")
            .heightIn(min = 48.dp)
            .shadow(8.dp, RoundedCornerShape(50))
            .clip(RoundedCornerShape(50))
            .background(
                Brush.horizontalGradient(
                    colors = listOf(Color(0xFFC62828), Color(0xFF8E0000)),
                ),
            )
            .semantics {
                role = Role.Button
                contentDescription = description
            }
            .clickable {
                // Two-stage tap: first tap expands the decision
                // panel in place; second opens app details.
                LiveIsland.onIslandBadgeTap(context, entryKey)
            }
            .padding(horizontal = 12.dp, vertical = 8.dp),
    ) {
        Image(
            painter = painterResource(R.mipmap.ic_launcher),
            contentDescription = null,
            modifier = Modifier
                .size(16.dp)
                .clip(CircleShape),
        )
        Spacer(Modifier.width(5.dp))
        Text(
            text = badgeText,
            color = Color.White,
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
        )
    }
}

/**
 * #12: the scan system's shield badge — visually distinct
 * from the red network-review badge (amber shield + count).
 * Tap opens the Threats list; the network badge opens the
 * review decisions. The two counts never mix.
 */
@Composable
private fun ScanShieldBadge(content: LiveIslandContent) {
    if (content.scanThreatCount <= 0) return
    val context = LocalContext.current
    val description = stringResource(
        R.string.v215_scan_badge_desc_fmt, content.scanThreatCount,
    )
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .testTag("live_island_scan_badge")
            .heightIn(min = 48.dp)
            .shadow(8.dp, RoundedCornerShape(50))
            .clip(RoundedCornerShape(50))
            .background(
                Brush.horizontalGradient(
                    colors = listOf(Color(0xFFF9A825), Color(0xFFEF6C00)),
                ),
            )
            .semantics {
                role = Role.Button
                contentDescription = description
            }
            .clickable { LiveIsland.openThreats(context) }
            .padding(horizontal = 12.dp, vertical = 8.dp),
    ) {
        Text(
            text = "🛡${content.scanThreatCount}",
            color = Color.White,
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
        )
    }
}
