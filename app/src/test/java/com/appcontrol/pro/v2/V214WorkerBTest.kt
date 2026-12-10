package com.appcontrol.pro.v2

import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.BulkKind
import com.appcontrol.pro.ui.v2.BulkUnavailableReason
import com.appcontrol.pro.ui.v2.bulkAvailability
import com.appcontrol.pro.ui.v2.bulkRankScore
import com.appcontrol.pro.ui.v2.dataDailyMetric
import com.appcontrol.pro.ui.v2.notificationDailyMetric
import com.appcontrol.pro.ui.v2.observedWindowDays
import com.appcontrol.pro.ui.v2.rankBulkApps
import com.appcontrol.pro.ui.v2.stableDirectControl
import com.appcontrol.pro.ui.v2.state.BulkAppItem
import com.appcontrol.pro.ui.v2.state.filterBulkApps
import java.time.LocalDate
import com.appcontrol.pro.ui.v2.screens.confirmBarStacked
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.v2.data.DeepLinkCandidate
import com.appcontrol.pro.v2.data.DeepLinkTarget
import com.appcontrol.pro.v2.data.OemFamily
import com.appcontrol.pro.v2.data.ResolvedLanding
import com.appcontrol.pro.v2.data.deepLinkCandidates
import com.appcontrol.pro.v2.data.oemFamilyOf
import com.appcontrol.pro.v2.data.pickCandidate
import com.appcontrol.pro.v2.data.verifyLanding
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.1.4 Worker B: bulk action availability (rows only offer
 * actions that can take effect), the shared deep-link resolver's
 * pure candidate/pick/verify logic, and the confirm-bar stacking
 * breakpoint for narrow screens.
 */
class V214WorkerBTest {

    // -----------------------------------------------------------------
    // Availability matrix
    // -----------------------------------------------------------------

    @Test
    fun notificationsAlreadyOffOffersRestoreNotApply() {
        val verdict = bulkAvailability(
            kind = BulkKind.NOTIFICATIONS,
            state = BulkAppState.DISABLED,
            uid = 10234,
            hasInternetPermission = true,
            persistent = false,
        )
        assertFalse(verdict.canApply)
        assertTrue(verdict.alreadyApplied)
        assertTrue(verdict.canRestore)
        assertEquals(BulkUnavailableReason.ALREADY_APPLIED, verdict.reason)
    }

    @Test
    fun bgDataAlreadyRestrictedOffersRestoreNotApply() {
        val verdict = bulkAvailability(
            kind = BulkKind.BG_DATA,
            state = BulkAppState.RESTRICTED,
            uid = 10234,
            hasInternetPermission = true,
            persistent = false,
        )
        assertFalse(verdict.canApply)
        assertTrue(verdict.alreadyApplied)
        assertTrue(verdict.canRestore)
        assertEquals(BulkUnavailableReason.ALREADY_APPLIED, verdict.reason)
    }

    @Test
    fun bgDataWithoutInternetPermissionCannotApply() {
        val verdict = bulkAvailability(
            kind = BulkKind.BG_DATA,
            state = BulkAppState.ALLOWED,
            uid = 10234,
            hasInternetPermission = false,
            persistent = false,
        )
        assertFalse(verdict.canApply)
        assertFalse(verdict.canRestore)
        assertEquals(BulkUnavailableReason.NO_INTERNET_PERMISSION, verdict.reason)
    }

    @Test
    fun notificationsIgnoreInternetPermission() {
        val verdict = bulkAvailability(
            kind = BulkKind.NOTIFICATIONS,
            state = BulkAppState.ENABLED,
            uid = 10234,
            hasInternetPermission = false,
            persistent = false,
        )
        assertTrue(verdict.canApply)
        assertNull(verdict.reason)
    }

    @Test
    fun systemUidBoundaryIsExclusive() {
        val system = bulkAvailability(
            kind = BulkKind.BG_DATA,
            state = BulkAppState.ALLOWED,
            uid = 9_999,
            hasInternetPermission = true,
            persistent = false,
        )
        assertFalse(system.canApply)
        assertEquals(BulkUnavailableReason.SYSTEM_UID, system.reason)

        val firstApp = bulkAvailability(
            kind = BulkKind.BG_DATA,
            state = BulkAppState.ALLOWED,
            uid = 10_000,
            hasInternetPermission = true,
            persistent = false,
        )
        assertTrue(firstApp.canApply)
        assertNull(firstApp.reason)
    }

    @Test
    fun systemUidWinsOverAlreadyAppliedAndBlocksRestore() {
        // A shared system UID cannot be restored per-app either: the
        // uid-level control belongs to every package on that UID.
        val verdict = bulkAvailability(
            kind = BulkKind.NOTIFICATIONS,
            state = BulkAppState.DISABLED,
            uid = 1_000,
            hasInternetPermission = true,
            persistent = false,
        )
        assertFalse(verdict.canApply)
        assertTrue(verdict.alreadyApplied)
        assertFalse(verdict.canRestore)
        assertEquals(BulkUnavailableReason.SYSTEM_UID, verdict.reason)
    }

    @Test
    fun persistentCoreCannotApply() {
        // FLAG_PERSISTENT core processes cannot be restricted:
        // neither the netpolicy blacklist nor the notification
        // app-op takes effect on them as a per-app control.
        for (kind in BulkKind.entries) {
            val verdict = bulkAvailability(
                kind = kind,
                state = if (kind == BulkKind.BG_DATA) {
                    BulkAppState.ALLOWED
                } else {
                    BulkAppState.ENABLED
                },
                uid = 10234,
                hasInternetPermission = true,
                persistent = true,
            )
            assertFalse("$kind persistent core must not apply", verdict.canApply)
            assertFalse(verdict.canRestore)
            assertEquals(BulkUnavailableReason.PERSISTENT_CORE, verdict.reason)
        }
    }

    @Test
    fun alreadyAppliedPersistentAppCanStillRestore() {
        // Lifting an existing restriction on a unique app UID is a
        // real, safe change even for a persistent process; only
        // applying a new restriction is blocked.
        val verdict = bulkAvailability(
            kind = BulkKind.NOTIFICATIONS,
            state = BulkAppState.DISABLED,
            uid = 10234,
            hasInternetPermission = true,
            persistent = true,
        )
        assertFalse(verdict.canApply)
        assertTrue(verdict.canRestore)
        assertEquals(BulkUnavailableReason.ALREADY_APPLIED, verdict.reason)
    }

    @Test
    fun bgDataRuleMatchesWorkerEContract() {
        // Worker E: background data OFF needs app UID + INTERNET +
        // not persistent + not already restricted. Each single
        // violation blocks; a disabled app is NOT a violation
        // (enabled state is not an input — the netpolicy entry
        // persists and applies on re-enable).
        fun verdict(
            uid: Int = 10234,
            internet: Boolean = true,
            persistent: Boolean = false,
            state: BulkAppState = BulkAppState.ALLOWED,
        ) = bulkAvailability(BulkKind.BG_DATA, state, uid, internet, persistent)

        assertTrue(verdict().canApply)
        assertFalse(verdict(uid = 9_999).canApply)
        assertFalse(verdict(internet = false).canApply)
        assertFalse(verdict(persistent = true).canApply)
        val already = verdict(state = BulkAppState.RESTRICTED)
        assertFalse(already.canApply)
        assertTrue(already.canRestore)
    }

    @Test
    fun unknownStateStaysActionable() {
        // Readback (Shizuku) or the guided page (Tier-0) shows the
        // real state, so UNKNOWN must not block the action.
        for (kind in BulkKind.entries) {
            val verdict = bulkAvailability(
                kind = kind,
                state = BulkAppState.UNKNOWN,
                uid = 10234,
                hasInternetPermission = true,
                persistent = false,
            )
            assertTrue("$kind UNKNOWN should stay actionable", verdict.canApply)
            assertNull(verdict.reason)
        }
    }

    @Test
    fun normalAppCanApply() {
        val verdict = bulkAvailability(
            kind = BulkKind.BG_DATA,
            state = BulkAppState.ALLOWED,
            uid = 10234,
            hasInternetPermission = true,
            persistent = false,
        )
        assertTrue(verdict.canApply)
        assertFalse(verdict.alreadyApplied)
        assertFalse(verdict.canRestore)
        assertNull(verdict.reason)
    }

    // -----------------------------------------------------------------
    // Reversible selection: restore-direction matrix + round-trips
    // -----------------------------------------------------------------

    @Test
    fun knownOnStateIsAlreadyRestored() {
        // RESTORE mode on an app that is already allowed / on:
        // selecting it would be a no-op, so it is not selectable
        // and says why.
        val data = bulkAvailability(
            BulkKind.BG_DATA, BulkAppState.ALLOWED, 10234,
            hasInternetPermission = true, persistent = false,
        )
        assertFalse(data.canRestore)
        assertEquals(BulkUnavailableReason.ALREADY_RESTORED, data.restoreReason)

        val notif = bulkAvailability(
            BulkKind.NOTIFICATIONS, BulkAppState.ENABLED, 10234,
            hasInternetPermission = true, persistent = false,
        )
        assertFalse(notif.canRestore)
        assertEquals(BulkUnavailableReason.ALREADY_RESTORED, notif.restoreReason)
    }

    @Test
    fun unknownStateCanRestoreBecauseRestrictionMayBeUnseen() {
        // Tier-0 background-data state is unreadable: a
        // restriction may exist that the read cannot see, so
        // restore stays selectable (readback-verified on the
        // Shizuku path, guided page otherwise).
        for (kind in BulkKind.entries) {
            val verdict = bulkAvailability(
                kind, BulkAppState.UNKNOWN, 10234,
                hasInternetPermission = true, persistent = false,
            )
            assertTrue("$kind UNKNOWN can restore", verdict.canRestore)
            assertNull(verdict.restoreReason)
        }
    }

    @Test
    fun unknownPersistentCoreCannotRestore() {
        val verdict = bulkAvailability(
            BulkKind.BG_DATA, BulkAppState.UNKNOWN, 10234,
            hasInternetPermission = true, persistent = true,
        )
        assertFalse(verdict.canRestore)
        assertEquals(BulkUnavailableReason.PERSISTENT_CORE, verdict.restoreReason)
    }

    @Test
    fun unknownWithoutInternetCanStillRestoreBgData() {
        // Removing a netpolicy blacklist entry needs no INTERNET
        // permission; for an unread state it is a real change.
        val verdict = bulkAvailability(
            BulkKind.BG_DATA, BulkAppState.UNKNOWN, 10234,
            hasInternetPermission = false, persistent = false,
        )
        assertFalse(verdict.canApply)
        assertTrue(verdict.canRestore)
        assertNull(verdict.restoreReason)
    }

    @Test
    fun restrictThenAllowRoundTripFlipsVerdicts() {
        // Simulate the state machine the screen drives: apply
        // moves ALLOWED → RESTRICTED (restore becomes the only
        // selectable direction), restore moves it back.
        var state = BulkAppState.ALLOWED
        fun verdict() = bulkAvailability(
            BulkKind.BG_DATA, state, 10234,
            hasInternetPermission = true, persistent = false,
        )
        assertTrue(verdict().canApply)
        assertFalse(verdict().canRestore)
        state = BulkAppState.RESTRICTED // restrict applied + read back
        assertFalse(verdict().canApply)
        assertTrue(verdict().canRestore)
        state = BulkAppState.ALLOWED // allow applied + read back
        assertTrue(verdict().canApply)
        assertFalse(verdict().canRestore)
    }

    @Test
    fun notificationOffThenOnRoundTripFlipsVerdicts() {
        var state = BulkAppState.ENABLED
        fun verdict() = bulkAvailability(
            BulkKind.NOTIFICATIONS, state, 10234,
            hasInternetPermission = true, persistent = false,
        )
        assertTrue(verdict().canApply)
        assertFalse(verdict().canRestore)
        state = BulkAppState.DISABLED // turned off + read back
        assertFalse(verdict().canApply)
        assertTrue(verdict().canRestore)
        state = BulkAppState.ENABLED // turned back on + read back
        assertTrue(verdict().canApply)
        assertFalse(verdict().canRestore)
    }

    // -----------------------------------------------------------------
    // Daily metrics: windows, partial data, honest estimates
    // -----------------------------------------------------------------

    @Test
    fun observedWindowCountsRealDaysAndCapsAtRequested() {
        val today = LocalDate.of(2026, 12, 8)
        assertEquals(0, observedWindowDays(null, today, 7))
        assertEquals(1, observedWindowDays(today, today, 7))
        assertEquals(4, observedWindowDays(today.minusDays(3), today, 7))
        assertEquals(7, observedWindowDays(today.minusDays(20), today, 7))
        assertEquals(0, observedWindowDays(today, today, 0))
    }

    @Test
    fun notificationDailyMetricAveragesOverObservedWindow() {
        // Full 7-day observation: exact average, not an estimate.
        val full = notificationDailyMetric(newInPeriod = 294, requestedDays = 7, observedDays = 7)
        assertNotNull(full)
        assertEquals(42.0, full!!.perDay, 0.001)
        assertEquals(7, full.windowDays)
        assertFalse(full.estimated)

        // Listener bound 2 days ago: average over the real
        // 2-day window, marked estimated.
        val partial = notificationDailyMetric(newInPeriod = 84, requestedDays = 7, observedDays = 2)
        assertNotNull(partial)
        assertEquals(42.0, partial!!.perDay, 0.001)
        assertEquals(2, partial.windowDays)
        assertTrue(partial.estimated)

        // Nothing observed: no fabricated rate.
        assertNull(notificationDailyMetric(newInPeriod = 10, requestedDays = 7, observedDays = 0))
    }

    @Test
    fun dataDailyMetricPrefersMeasured7dAverage() {
        val mb = 1024L * 1024
        val measured = dataDailyMetric(bytes7d = 126 * mb, bytesToday = 5 * mb, netKnown = true)
        assertNotNull(measured)
        assertEquals(18.0 * mb, measured!!.perDay, 0.5)
        assertEquals(7, measured.windowDays)
        assertFalse(measured.estimated)

        // 7-day query unavailable: today's partial figure is an
        // estimate, never presented as exact.
        val fallback = dataDailyMetric(bytes7d = null, bytesToday = 5 * mb, netKnown = true)
        assertNotNull(fallback)
        assertEquals(5.0 * mb, fallback!!.perDay, 0.5)
        assertEquals(1, fallback.windowDays)
        assertTrue(fallback.estimated)

        // No measurement at all: no badge figure.
        assertNull(dataDailyMetric(bytes7d = null, bytesToday = 0L, netKnown = false))
    }

    // -----------------------------------------------------------------
    // Usage ranking: daily metric first, system apps included
    // -----------------------------------------------------------------

    private fun rankedItem(
        name: String,
        pkg: String,
        perDay: Double,
        secondary: Double = 0.0,
        system: Boolean = false,
    ) = BulkAppItem(
        packageName = pkg,
        appName = name,
        isSystemApp = system,
        rankPrimary = perDay,
        rankSecondary = secondary,
    )

    @Test
    fun rankingPutsHighestDailyMetricFirstIncludingSystemApps() {
        val items = listOf(
            rankedItem("Quiet User App", "com.example.quiet", perDay = 3.0),
            rankedItem("Busy System App", "com.example.system", perDay = 42.0, system = true),
            rankedItem("Mid User App", "com.example.mid", perDay = 17.0),
        )
        val ranked = rankBulkApps(items)
        assertEquals(
            listOf("com.example.system", "com.example.mid", "com.example.quiet"),
            ranked.map { it.packageName },
        )
        // Stable: re-ranking the ranked list changes nothing.
        assertEquals(ranked, rankBulkApps(ranked))
    }

    @Test
    fun rankScoreFallsBackWhenMetricUnmeasured() {
        // Unmeasured metric ranks as 0; foreground minutes break
        // ties when present, else the screen's secondary metric.
        val unmeasured = bulkRankScore(metricPerDay = null, foregroundMinutes = null, metricSecondary = 9.0)
        assertEquals(0.0, unmeasured.primary, 0.001)
        assertEquals(9.0, unmeasured.secondary, 0.001)

        val withForeground = bulkRankScore(metricPerDay = 5.0, foregroundMinutes = 120.0, metricSecondary = 9.0)
        assertEquals(5.0, withForeground.primary, 0.001)
        assertEquals(120.0, withForeground.secondary, 0.001)
    }

    @Test
    fun searchOverRankedListPreservesOrderAndSystemVisibility() {
        val ranked = rankBulkApps(
            listOf(
                rankedItem("Chat One", "com.example.chat1", perDay = 10.0),
                rankedItem("Chat System", "com.example.chatsys", perDay = 50.0, system = true),
                rankedItem("Chat Two", "com.example.chat2", perDay = 30.0),
                rankedItem("Other", "com.example.other", perDay = 99.0),
            ),
        )
        val shown = filterBulkApps(ranked, query = "chat", showSystemApps = true)
        assertEquals(
            listOf("com.example.chatsys", "com.example.chat2", "com.example.chat1"),
            shown.map { it.packageName },
        )
        val hidden = filterBulkApps(ranked, query = "chat", showSystemApps = false)
        assertEquals(
            listOf("com.example.chat2", "com.example.chat1"),
            hidden.map { it.packageName },
        )
    }

    // -----------------------------------------------------------------
    // OEM classification
    // -----------------------------------------------------------------

    @Test
    fun oemFamiliesClassify() {
        assertEquals(OemFamily.VIVO, oemFamilyOf("vivo", "vivo"))
        assertEquals(OemFamily.VIVO, oemFamilyOf("vivo", "iQOO"))
        assertEquals(OemFamily.OPPO, oemFamilyOf("OPPO", "OPPO"))
        assertEquals(OemFamily.OPPO, oemFamilyOf("realme", "realme"))
        assertEquals(OemFamily.OPPO, oemFamilyOf("OnePlus", "OnePlus"))
        assertEquals(OemFamily.XIAOMI, oemFamilyOf("Xiaomi", "Redmi"))
        assertEquals(OemFamily.XIAOMI, oemFamilyOf("Xiaomi", "POCO"))
        assertEquals(OemFamily.SAMSUNG, oemFamilyOf("samsung", "samsung"))
        assertEquals(OemFamily.PIXEL, oemFamilyOf("Google", "google"))
        assertEquals(OemFamily.GENERIC, oemFamilyOf("HMD Global", "Nokia"))
        assertEquals(OemFamily.GENERIC, oemFamilyOf("", ""))
    }

    // -----------------------------------------------------------------
    // Candidate chains
    // -----------------------------------------------------------------

    @Test
    fun noChainEverOpensSettingsHome() {
        for (target in DeepLinkTarget.entries) {
            for (family in OemFamily.entries) {
                val candidates = deepLinkCandidates(target, "com.example.app", family)
                for (candidate in candidates) {
                    assertFalse(
                        "$target/$family must never open Settings home",
                        candidate.action == "android.settings.SETTINGS",
                    )
                }
            }
        }
    }

    @Test
    fun bgDataChainPutsExactPageFirstAndAppInfoLast() {
        val vivo = deepLinkCandidates(
            DeepLinkTarget.APP_BG_DATA,
            "com.example.app",
            OemFamily.VIVO,
        )
        assertEquals("oem-app-data-usage", vivo.first().label)
        assertTrue(vivo.first().exactPerApp)
        assertEquals("app-info", vivo.last().label)
        assertTrue(vivo.any { it.label == "vivo-app-data-usage" })

        val oppo = deepLinkCandidates(
            DeepLinkTarget.APP_BG_DATA,
            "com.example.app",
            OemFamily.OPPO,
        )
        assertEquals("com.coloros.settings", oppo.first().componentPackage)
        assertEquals("app-info", oppo.last().label)
    }

    @Test
    fun notificationsChainUsesStandardActionFirst() {
        val candidates = deepLinkCandidates(
            DeepLinkTarget.APP_NOTIFICATIONS,
            "com.example.app",
            OemFamily.SAMSUNG,
        )
        assertEquals("standard-app-notifications", candidates.first().label)
        assertEquals(
            "android.settings.APP_NOTIFICATION_SETTINGS",
            candidates.first().action,
        )
        assertEquals("app-info", candidates.last().label)
    }

    @Test
    fun batteryChainLeadsWithPowerKeeperOnXiaomiOnly() {
        val xiaomi = deepLinkCandidates(
            DeepLinkTarget.APP_BATTERY,
            "com.example.app",
            OemFamily.XIAOMI,
        )
        assertEquals("xiaomi-hold-detail", xiaomi.first().label)
        assertEquals("app-info", xiaomi.last().label)

        val pixel = deepLinkCandidates(
            DeepLinkTarget.APP_BATTERY,
            "com.example.app",
            OemFamily.PIXEL,
        )
        assertEquals("aosp-advanced-power-usage-detail", pixel.first().label)
        assertEquals("app-info", pixel.last().label)
    }

    @Test
    fun privateDnsFallsBackToNetworkNotHome() {
        val candidates = deepLinkCandidates(
            DeepLinkTarget.PRIVATE_DNS,
            "",
            OemFamily.GENERIC,
        )
        assertEquals("private-dns-aosp-alias", candidates.first().label)
        assertEquals("android.settings.WIRELESS_SETTINGS", candidates.last().action)
    }

    @Test
    fun perAppChainsOmitAppInfoWithoutPackage() {
        val candidates = deepLinkCandidates(
            DeepLinkTarget.APP_NOTIFICATIONS,
            "",
            OemFamily.PIXEL,
        )
        assertTrue(candidates.none { it.label == "app-info" })
    }

    // -----------------------------------------------------------------
    // Pick + verify
    // -----------------------------------------------------------------

    @Test
    fun pickSkipsUnresolvedAndComponentMismatches() {
        val componentCandidate = DeepLinkCandidate(
            label = "component",
            componentPackage = "com.android.settings",
            componentClass = "com.android.settings.datausage.AppDataUsageActivity",
        )
        val actionCandidate = DeepLinkCandidate(
            label = "action",
            action = "android.settings.DATA_USAGE_SETTINGS",
        )
        val picked = pickCandidate(listOf(componentCandidate, actionCandidate)) { candidate ->
            when (candidate.label) {
                // Resolves, but to a different activity than asked for.
                "component" -> ResolvedLanding(
                    "com.android.settings",
                    "com.android.settings.Settings",
                )
                else -> ResolvedLanding(
                    "com.android.settings",
                    "com.android.settings.datausage.DataUsageSummary",
                )
            }
        }
        assertNotNull(picked)
        assertEquals("action", picked!!.first.label)
        assertTrue(picked.second)
    }

    @Test
    fun pickReturnsNullWhenNothingResolves() {
        val candidates = deepLinkCandidates(
            DeepLinkTarget.APP_BG_DATA,
            "com.example.app",
            OemFamily.GENERIC,
        )
        assertNull(pickCandidate(candidates) { null })
    }

    @Test
    fun actionCandidateLandingVerifiesOnlyInSettingsPackages() {
        val candidate = DeepLinkCandidate(
            label = "action",
            action = "android.settings.WIFI_SETTINGS",
        )
        assertTrue(
            verifyLanding(
                candidate,
                ResolvedLanding("com.samsung.android.settings", "x.Y"),
            ),
        )
        assertFalse(
            verifyLanding(candidate, ResolvedLanding("com.example.other", "x.Y")),
        )
        assertFalse(verifyLanding(candidate, null))
    }

    @Test
    fun componentCandidateVerifiesOnlyOnExactMatch() {
        val candidate = DeepLinkCandidate(
            label = "component",
            componentPackage = "com.miui.powerkeeper",
            componentClass = "com.miui.powerkeeper.ui.HoldApplicationsDetailActivity",
        )
        assertTrue(
            verifyLanding(
                candidate,
                ResolvedLanding(
                    "com.miui.powerkeeper",
                    "com.miui.powerkeeper.ui.HoldApplicationsDetailActivity",
                ),
            ),
        )
        assertFalse(
            verifyLanding(
                candidate,
                ResolvedLanding(
                    "com.miui.powerkeeper",
                    "com.miui.powerkeeper.ui.HiddenAppsConfigActivity",
                ),
            ),
        )
    }

    // -----------------------------------------------------------------
    // Confirm-bar breakpoint
    // -----------------------------------------------------------------

    @Test
    fun confirmBarStacksBelow360dp() {
        assertTrue(confirmBarStacked(320))
        assertTrue(confirmBarStacked(359))
        assertFalse(confirmBarStacked(360))
        assertFalse(confirmBarStacked(412))
    }

    // -----------------------------------------------------------------
    // Shizuku connection stability (Worker L contract)
    // -----------------------------------------------------------------

    @Test
    fun connectingKeepsPreviousTierSoRowsDoNotFlap() {
        // Rebind while direct: rows stay direct until a terminal
        // status says otherwise.
        assertTrue(stableDirectControl(ShizukuStatus.Connecting(13), previousDirect = true))
        // First bind from the guided path: rows stay guided until
        // the bind actually connects.
        assertFalse(stableDirectControl(ShizukuStatus.Connecting(13), previousDirect = false))
        // Terminal states decide the tier.
        assertTrue(
            stableDirectControl(
                ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
                previousDirect = false,
            ),
        )
        assertFalse(stableDirectControl(ShizukuStatus.NotRunning, previousDirect = true))
        assertFalse(stableDirectControl(ShizukuStatus.NotInstalled, previousDirect = true))
        assertFalse(
            stableDirectControl(ShizukuStatus.PermissionRequired(13), previousDirect = true),
        )
        assertFalse(stableDirectControl(ShizukuStatus.Error("x"), previousDirect = true))
    }
}
