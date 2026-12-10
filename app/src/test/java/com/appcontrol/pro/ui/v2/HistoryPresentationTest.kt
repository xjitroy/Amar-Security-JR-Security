package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.DangerHistoryEntry
import com.appcontrol.pro.v2.engine.DangerOutcome
import java.util.Calendar
import java.util.TimeZone
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * History redesign (v2.1.4 Worker I): the pure presentation
 * model behind the History screen — date grouping (Today /
 * Yesterday / specific dates, newest first, correct across
 * day boundaries in the device timezone), the All / Malware /
 * Warnings / Resolved filters, status chips per record type
 * (Danger Mode Deleted/Contained included), the simple score
 * effect, and row content that can never carry technical
 * breakdowns or dashboard score-path copy.
 */
class HistoryPresentationTest {

    private val kolkata: TimeZone = TimeZone.getTimeZone("Asia/Kolkata")

    /** Epoch ms of a Kolkata wall-clock time. */
    private fun ist(
        year: Int,
        month: Int,
        day: Int,
        hour: Int,
        minute: Int = 0,
    ): Long {
        val cal = Calendar.getInstance(kolkata)
        cal.set(year, month - 1, day, hour, minute, 0)
        cal.set(Calendar.MILLISECOND, 0)
        return cal.timeInMillis
    }

    private fun entry(
        id: String,
        kind: DangerKind = DangerKind.SENSITIVE_COMBO,
        severity: DangerSeverity = DangerSeverity.HIGH,
        outcome: DangerOutcome = DangerOutcome.ACTIVE,
        firstSeenMs: Long,
        resolvedMs: Long? = null,
        appName: String = "App $id",
        targetPermissions: List<String> = emptyList(),
    ): DangerHistoryEntry = DangerHistoryEntry(
        id = id,
        kind = kind,
        severity = severity,
        packageName = "com.example.$id",
        appName = appName,
        isSystemApp = false,
        title = "Producer title $id",
        reason = "Producer reason",
        evidence = "Risk score 36; SYSTEM_ALERT_WINDOW anomalous; accessibility=false",
        destinationHost = null,
        destinationIp = null,
        firstSeenMs = firstSeenMs,
        lastSeenMs = resolvedMs ?: firstSeenMs,
        outcome = outcome,
        resolvedMs = resolvedMs,
        targetPermissions = targetPermissions,
    )

    // ------------------------------------------------------------------
    // Grouping
    // ------------------------------------------------------------------

    @Test
    fun groupsByDayNewestFirstRegardlessOfInputOrder() {
        val now = ist(2026, 12, 8, 10, 4)
        val todayOld = entry("today-old", firstSeenMs = ist(2026, 12, 8, 7, 0))
        val todayNew = entry("today-new", firstSeenMs = ist(2026, 12, 8, 9, 30))
        val yesterday = entry("yesterday", firstSeenMs = ist(2026, 12, 7, 22, 0))
        val older = entry("older", firstSeenMs = ist(2026, 12, 3, 12, 0))

        val groups = HistoryPresentation.groupByDay(
            listOf(older, todayOld, yesterday, todayNew),
            now,
            kolkata,
        )

        assertEquals(3, groups.size)
        assertEquals(0, groups[0].daysAgo)
        assertEquals(listOf("today-new", "today-old"), groups[0].entries.map { it.id })
        assertEquals(1, groups[1].daysAgo)
        assertEquals(listOf("yesterday"), groups[1].entries.map { it.id })
        assertEquals(5, groups[2].daysAgo)
        assertEquals(listOf("older"), groups[2].entries.map { it.id })
        assertEquals(ist(2026, 12, 3, 0, 0), groups[2].dayStartMs)
    }

    @Test
    fun dayBoundaryRespectsDeviceTimezone() {
        // 00:30 IST on 8 Dec: a record at 23:45 IST on 7 Dec is
        // Yesterday even though it is only 45 minutes old, and
        // 00:05 IST on 8 Dec is Today.
        val now = ist(2026, 12, 8, 0, 30)
        val lateYesterday = entry("late", firstSeenMs = ist(2026, 12, 7, 23, 45))
        val earlyToday = entry("early", firstSeenMs = ist(2026, 12, 8, 0, 5))

        val groups = HistoryPresentation.groupByDay(
            listOf(lateYesterday, earlyToday),
            now,
            kolkata,
        )

        assertEquals(2, groups.size)
        assertEquals(0, groups[0].daysAgo)
        assertEquals("early", groups[0].entries.single().id)
        assertEquals(1, groups[1].daysAgo)
        assertEquals("late", groups[1].entries.single().id)
    }

    @Test
    fun resolvedRecordIsFiledUnderItsResolutionDay() {
        val now = ist(2026, 12, 8, 10, 0)
        val solvedToday = entry(
            "solved-today",
            outcome = DangerOutcome.SOLVED,
            firstSeenMs = ist(2026, 12, 1, 9, 0),
            resolvedMs = ist(2026, 12, 8, 8, 0),
        )
        val groups = HistoryPresentation.groupByDay(listOf(solvedToday), now, kolkata)
        assertEquals(0, groups.single().daysAgo)
        assertEquals(ist(2026, 12, 8, 8, 0), HistoryPresentation.eventMsOf(solvedToday))
    }

    @Test
    fun previewAndHistoryShareOneEventTimestamp() {
        // I-15: dashboard preview and History both render
        // eventMsOf — detection time while active, resolution
        // time once closed. One record, one time.
        val active = entry(
            "active",
            outcome = DangerOutcome.ACTIVE,
            firstSeenMs = ist(2026, 12, 1, 9, 0),
            resolvedMs = null,
        )
        val closed = entry(
            "closed",
            outcome = DangerOutcome.DELETED,
            firstSeenMs = ist(2026, 12, 1, 9, 0),
            resolvedMs = ist(2026, 12, 8, 8, 0),
        )
        assertEquals(ist(2026, 12, 1, 9, 0), HistoryPresentation.eventMsOf(active))
        assertEquals(ist(2026, 12, 8, 8, 0), HistoryPresentation.eventMsOf(closed))
        assertEquals(
            ist(2026, 12, 8, 8, 0),
            HistoryPresentation.rowDataOf(closed, HistoryPoints.None).eventMs,
        )
    }

    @Test
    fun closedFilterCoversClosedDangersButNeverInfoRecords() {
        // I-4: the "Closed" filter (enum RESOLVED) holds every
        // danger that is no longer active — solved, deleted,
        // contained, marked non-threat, ignored, allowed — and
        // never active records or info-only records that were
        // never dangers (kept-safe, checked-safe).
        fun m(outcome: DangerOutcome) = HistoryFilter.RESOLVED.matches(
            entry("x-$outcome", outcome = outcome, firstSeenMs = ist(2026, 12, 1, 9, 0)),
        )
        assertTrue(m(DangerOutcome.SOLVED))
        assertTrue(m(DangerOutcome.DELETED))
        assertTrue(m(DangerOutcome.CONTAINED))
        assertTrue(m(DangerOutcome.NON_THREAT))
        assertTrue(m(DangerOutcome.IGNORED))
        assertTrue(m(DangerOutcome.ALLOWED))
        assertTrue(!m(DangerOutcome.ACTIVE))
        assertTrue(!m(DangerOutcome.KEPT_SAFE))
        assertTrue(!m(DangerOutcome.CHECKED_SAFE))
    }

    @Test
    fun emptyHistoryGroupsToNothing() {
        assertTrue(
            HistoryPresentation.groupByDay(emptyList(), ist(2026, 12, 8, 10, 0), kolkata)
                .isEmpty(),
        )
    }

    // ------------------------------------------------------------------
    // Filters
    // ------------------------------------------------------------------

    @Test
    fun filtersSplitMalwareWarningsAndResolved() {
        val now = ist(2026, 12, 8, 10, 0)
        val activeMalware = entry(
            "malware",
            kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            firstSeenMs = now - 3_600_000,
        )
        val deletedSpyware = entry(
            "spyware",
            kind = DangerKind.KNOWN_SPYWARE,
            severity = DangerSeverity.CRITICAL,
            outcome = DangerOutcome.DELETED,
            firstSeenMs = now - 7_200_000,
            resolvedMs = now - 3_600_000,
        )
        val activeWarning = entry("warning", firstSeenMs = now - 1_800_000)
        val solvedWarning = entry(
            "solved-warning",
            outcome = DangerOutcome.SOLVED,
            firstSeenMs = now - 86_400_000,
            resolvedMs = now - 82_800_000,
        )
        val all = listOf(activeMalware, deletedSpyware, activeWarning, solvedWarning)

        assertEquals(4, HistoryPresentation.filter(all, HistoryFilter.ALL).size)
        assertEquals(
            setOf("malware", "spyware"),
            HistoryPresentation.filter(all, HistoryFilter.MALWARE).map { it.id }.toSet(),
        )
        assertEquals(
            setOf("warning", "solved-warning"),
            HistoryPresentation.filter(all, HistoryFilter.WARNINGS).map { it.id }.toSet(),
        )
        assertEquals(
            setOf("spyware", "solved-warning"),
            HistoryPresentation.filter(all, HistoryFilter.RESOLVED).map { it.id }.toSet(),
        )

        val counts = HistoryPresentation.counts(all)
        assertEquals(4, counts[HistoryFilter.ALL])
        assertEquals(2, counts[HistoryFilter.MALWARE])
        assertEquals(2, counts[HistoryFilter.WARNINGS])
        assertEquals(2, counts[HistoryFilter.RESOLVED])
    }

    // ------------------------------------------------------------------
    // Status
    // ------------------------------------------------------------------

    @Test
    fun statusMapsEveryOutcome() {
        assertEquals(HistoryStatus.ACTIVE, HistoryStatus.of(DangerOutcome.ACTIVE))
        assertEquals(HistoryStatus.RESOLVED, HistoryStatus.of(DangerOutcome.SOLVED))
        assertEquals(HistoryStatus.DELETED, HistoryStatus.of(DangerOutcome.DELETED))
        assertEquals(HistoryStatus.CONTAINED, HistoryStatus.of(DangerOutcome.CONTAINED))
        assertEquals(HistoryStatus.NON_THREAT, HistoryStatus.of(DangerOutcome.NON_THREAT))
        assertEquals(HistoryStatus.IGNORED, HistoryStatus.of(DangerOutcome.IGNORED))
        assertEquals(HistoryStatus.KEPT_SAFE, HistoryStatus.of(DangerOutcome.KEPT_SAFE))
        assertEquals(HistoryStatus.ALLOWED, HistoryStatus.of(DangerOutcome.ALLOWED))
        assertEquals(
            HistoryStatus.CHECKED_SAFE,
            HistoryStatus.of(DangerOutcome.CHECKED_SAFE),
        )
    }

    @Test
    fun checkedSafeRowReadsAsCheckOutcome() {
        val now = ist(2026, 12, 8, 10, 0)
        val newApp = entry(
            "installcheck-com.new.app",
            kind = DangerKind.DEVICE_POSTURE,
            severity = DangerSeverity.LOW,
            outcome = DangerOutcome.CHECKED_SAFE,
            firstSeenMs = now - 3_600_000,
            resolvedMs = now - 3_600_000,
            appName = "New App",
        ).copy(installCheckVersion = 1L, installCheckUpdate = false)
        val updatedApp = entry(
            "installcheck-com.old.app",
            kind = DangerKind.DEVICE_POSTURE,
            severity = DangerSeverity.LOW,
            outcome = DangerOutcome.CHECKED_SAFE,
            firstSeenMs = now - 86_400_000,
            resolvedMs = now - 1_800_000,
            appName = "Old App",
        ).copy(installCheckVersion = 7L, installCheckUpdate = true)
        val activeWarning = entry("warning", firstSeenMs = now - 900_000)
        val all = listOf(newApp, updatedApp, activeWarning)

        val newRow = HistoryPresentation.rowDataOf(newApp, HistoryPoints.None)
        assertEquals(HistoryStatus.CHECKED_SAFE, newRow.status)
        assertEquals(false, newRow.checkedSafeUpdate)
        assertFalse(newRow.isMalware)
        val updateRow = HistoryPresentation.rowDataOf(updatedApp, HistoryPoints.None)
        assertEquals(true, updateRow.checkedSafeUpdate)
        assertEquals(now - 1_800_000, updateRow.eventMs)

        // Checked-safe rows live under All only: never
        // Warnings, never Resolved, never Malware.
        assertEquals(3, HistoryPresentation.filter(all, HistoryFilter.ALL).size)
        assertEquals(
            listOf("warning"),
            HistoryPresentation.filter(all, HistoryFilter.WARNINGS).map { it.id },
        )
        assertTrue(HistoryPresentation.filter(all, HistoryFilter.RESOLVED).isEmpty())
        assertTrue(HistoryPresentation.filter(all, HistoryFilter.MALWARE).isEmpty())
        assertEquals(
            HistoryPoints.None,
            HistoryPresentation.pointsById(all)["installcheck-com.new.app"],
        )
    }

    @Test
    fun allowedRowReadsAsDecisionWithRevoke() {
        val now = ist(2026, 12, 8, 10, 0)
        val allowed = entry(
            "feedmatch-spy-com.evil.app",
            kind = DangerKind.NETWORK_THREAT_FEED,
            severity = DangerSeverity.HIGH,
            outcome = DangerOutcome.ALLOWED,
            firstSeenMs = now - 7_200_000,
            resolvedMs = now - 3_600_000,
            appName = "Chat App",
        ).copy(
            destinationHost = "tracker.example.net",
            destinationIp = "203.0.113.7",
        )
        val row = HistoryPresentation.rowDataOf(allowed, HistoryPoints.Restored)
        assertEquals(HistoryStatus.ALLOWED, row.status)
        assertEquals("tracker.example.net", row.allowedDestination)
        assertTrue(row.canRevokeAllow)
        assertEquals(now - 3_600_000, row.eventMs)

        // Allowed was a danger the user permitted: it belongs
        // under Resolved (and its category filter), and its
        // deduction is gone.
        val all = listOf(allowed)
        assertEquals(1, HistoryPresentation.filter(all, HistoryFilter.RESOLVED).size)
        assertEquals(1, HistoryPresentation.filter(all, HistoryFilter.MALWARE).size)
        assertEquals(
            HistoryPoints.Restored,
            HistoryPresentation.pointsById(all)["feedmatch-spy-com.evil.app"],
        )
    }

    @Test
    fun allowedWithoutDestinationHasNoRevoke() {
        val allowed = entry(
            "feedmatch-x",
            kind = DangerKind.NETWORK_THREAT_FEED,
            severity = DangerSeverity.HIGH,
            outcome = DangerOutcome.ALLOWED,
            firstSeenMs = ist(2026, 12, 8, 9, 0),
            resolvedMs = ist(2026, 12, 8, 9, 30),
        )
        val row = HistoryPresentation.rowDataOf(allowed, HistoryPoints.Restored)
        assertNull(row.allowedDestination)
        assertFalse(row.canRevokeAllow)
    }

    @Test
    fun keptSafeInfoRecordIsHonestAndUncluttered() {
        val now = ist(2026, 12, 8, 10, 0)
        val keptSafe = entry(
            "info-safelist-combo-bank",
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.LOW,
            outcome = DangerOutcome.KEPT_SAFE,
            firstSeenMs = now - 3_600_000,
            appName = "My Bank",
        )
        val activeWarning = entry("warning", firstSeenMs = now - 1_800_000)
        val all = listOf(keptSafe, activeWarning)

        // Visible under All and Warnings (it is a permission
        // finding), never under Resolved (it was never a
        // danger) and never under Malware.
        assertEquals(2, HistoryPresentation.filter(all, HistoryFilter.ALL).size)
        assertEquals(
            setOf("info-safelist-combo-bank", "warning"),
            HistoryPresentation.filter(all, HistoryFilter.WARNINGS).map { it.id }.toSet(),
        )
        assertTrue(HistoryPresentation.filter(all, HistoryFilter.RESOLVED).isEmpty())
        assertTrue(HistoryPresentation.filter(all, HistoryFilter.MALWARE).isEmpty())

        // No deduction, nothing restored: no points claim.
        val points = HistoryPresentation.pointsById(all)
        assertEquals(HistoryPoints.None, points["info-safelist-combo-bank"])

        val row = HistoryPresentation.rowDataOf(keptSafe, HistoryPoints.None)
        assertEquals(HistoryStatus.KEPT_SAFE, row.status)
        assertFalse(row.isMalware)
        assertEquals("v214_label_risky_permissions", row.labelKey)
        assertEquals(now - 3_600_000, row.eventMs)
    }

    @Test
    fun dangerModeDeletedRowCarriesDeletedStatusAndDeletionTime() {
        val deletedAt = ist(2026, 12, 8, 9, 15)
        val deleted = entry(
            "dm-deleted",
            kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            outcome = DangerOutcome.DELETED,
            firstSeenMs = ist(2026, 12, 8, 9, 0),
            resolvedMs = deletedAt,
        )
        val row = HistoryPresentation.rowDataOf(deleted, HistoryPoints.Restored)
        assertEquals(HistoryStatus.DELETED, row.status)
        assertEquals(deletedAt, row.eventMs)
        assertTrue(row.isMalware)
        assertEquals("v214_label_malware", row.labelKey)
    }

    // ------------------------------------------------------------------
    // Score effect
    // ------------------------------------------------------------------

    @Test
    fun activeRecordsShowTheirHonestDeduction() {
        val now = ist(2026, 12, 8, 10, 0)
        val malware = entry(
            "malware",
            kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            firstSeenMs = now - 3_600_000,
        )
        val warning = entry(
            "warning",
            severity = DangerSeverity.HIGH,
            firstSeenMs = now - 1_800_000,
        )
        val points = HistoryPresentation.pointsById(listOf(malware, warning))
        assertEquals(HistoryPoints.Deducted(60), points["malware"])
        assertEquals(HistoryPoints.Deducted(8), points["warning"])
    }

    @Test
    fun resolvedRecordsShowPointsRestored() {
        val now = ist(2026, 12, 8, 10, 0)
        val solved = entry(
            "solved",
            outcome = DangerOutcome.SOLVED,
            firstSeenMs = now - 7_200_000,
            resolvedMs = now - 3_600_000,
        )
        val deleted = entry(
            "deleted",
            kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            outcome = DangerOutcome.DELETED,
            firstSeenMs = now - 7_200_000,
            resolvedMs = now - 3_600_000,
        )
        val nonThreat = entry(
            "non-threat",
            outcome = DangerOutcome.NON_THREAT,
            firstSeenMs = now - 7_200_000,
            resolvedMs = now - 3_600_000,
        )
        val points = HistoryPresentation.pointsById(listOf(solved, deleted, nonThreat))
        assertEquals(HistoryPoints.Restored, points["solved"])
        assertEquals(HistoryPoints.Restored, points["deleted"])
        assertEquals(HistoryPoints.Restored, points["non-threat"])
    }

    @Test
    fun capSaturatedClosedWarningRestoresNothing() {
        // Role 5 I-2: warnings beyond the deduction cap have a
        // marginal of 0 — closing one must not claim points
        // were restored.
        val now = ist(2026, 12, 8, 10, 0)
        val actives = (1..8).map { i ->
            entry(
                "active-$i",
                severity = DangerSeverity.CRITICAL,
                outcome = DangerOutcome.ACTIVE,
                firstSeenMs = now - 3_600_000,
            )
        }
        val closed = entry(
            "closed-low",
            severity = DangerSeverity.LOW,
            outcome = DangerOutcome.SOLVED,
            firstSeenMs = now - 7_200_000,
            resolvedMs = now - 1_800_000,
        )
        val points = HistoryPresentation.pointsById(actives + closed)
        assertEquals(HistoryPoints.None, points["closed-low"])
    }

    @Test
    fun containedAndIgnoredMakeNoSimplePointsClaim() {
        val now = ist(2026, 12, 8, 10, 0)
        val contained = entry(
            "contained",
            kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            outcome = DangerOutcome.CONTAINED,
            firstSeenMs = now - 7_200_000,
            resolvedMs = now - 3_600_000,
        )
        val ignored = entry(
            "ignored",
            outcome = DangerOutcome.IGNORED,
            firstSeenMs = now - 7_200_000,
            resolvedMs = now - 3_600_000,
        )
        val points = HistoryPresentation.pointsById(listOf(contained, ignored))
        assertEquals(HistoryPoints.None, points["contained"])
        assertEquals(HistoryPoints.None, points["ignored"])
    }

    @Test
    fun cappedWarningMarginalOfZeroShowsNoPoints() {
        // Six HIGH warnings: raw 48, capped at 40 — removing
        // any one still leaves the cap saturated, so the honest
        // marginal is 0 and the row shows no points claim.
        val now = ist(2026, 12, 8, 10, 0)
        val warnings = (1..6).map { i ->
            entry("w$i", severity = DangerSeverity.HIGH, firstSeenMs = now - i * 60_000L)
        }
        val points = HistoryPresentation.pointsById(warnings)
        assertTrue(points.values.all { it == HistoryPoints.None })
    }

    // ------------------------------------------------------------------
    // Row content
    // ------------------------------------------------------------------

    @Test
    fun rowDataCarriesPlainWordsNeverTechnicalEvidence() {
        val combo = entry(
            "combo-albums",
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH,
            firstSeenMs = ist(2026, 12, 8, 9, 0),
            appName = "Albums",
            targetPermissions = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
        )
        val row = HistoryPresentation.rowDataOf(combo, HistoryPoints.Deducted(8))

        assertEquals("Albums", row.appName)
        assertEquals("v214_label_risky_permissions", row.labelKey)
        assertEquals("v214_cap_overlay", row.capabilityKey)
        assertEquals(HistoryStatus.ACTIVE, row.status)
        assertFalse(row.isMalware)
        // The recorded technical evidence and producer text can
        // never reach the row: no row field carries them.
        val rowText = listOf(
            row.appName, row.labelKey, row.capabilityKey ?: "",
            row.packageName ?: "", row.entryId,
        ).joinToString("\n")
        assertFalse(rowText.contains("Risk score"))
        assertFalse(rowText.contains("SYSTEM_ALERT_WINDOW"))
        assertFalse(rowText.contains("accessibility="))
        assertFalse(rowText.contains("to reach 100"))
        assertFalse(rowText.contains(combo.evidence))
        assertFalse(rowText.contains(combo.reason))
    }

    @Test
    fun rowDataForMalwareHasNoCapabilityPhrase() {
        val malware = entry(
            "malware",
            kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            firstSeenMs = ist(2026, 12, 8, 9, 0),
        )
        val row = HistoryPresentation.rowDataOf(malware, HistoryPoints.Deducted(60))
        assertEquals("v214_label_malware", row.labelKey)
        assertNull(row.capabilityKey)
        assertTrue(row.isMalware)
    }

    @Test
    fun activeProblemsPinFirstMalwareBeforeWarnings() {
        // Jit, 9 Dec 2026: active problems pin above the
        // chronological list, malware first.
        val safe = entry(
            id = "safe-1", outcome = DangerOutcome.CHECKED_SAFE,
            firstSeenMs = ist(2026, 12, 9, 11, 0),
        )
        val warning = entry(
            id = "warn-1", outcome = DangerOutcome.ACTIVE,
            severity = DangerSeverity.HIGH,
            firstSeenMs = ist(2026, 12, 9, 10, 0),
        )
        val malware = entry(
            id = "mal-1", outcome = DangerOutcome.ACTIVE,
            kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            firstSeenMs = ist(2026, 12, 9, 9, 0),
        )
        val resolved = entry(
            id = "res-1", outcome = DangerOutcome.SOLVED,
            firstSeenMs = ist(2026, 12, 9, 8, 0),
        )
        val pinned = HistoryPresentation.activeEntries(
            listOf(safe, warning, malware, resolved),
        )
        assertEquals(listOf("mal-1", "warn-1"), pinned.map { it.id })
    }

    @Test
    fun daySectionsGroupSafeChecksAtDayEnd() {
        val day = HistoryDayGroup(
            dayStartMs = ist(2026, 12, 9, 0, 0),
            daysAgo = 0,
            entries = listOf(
                entry(
                    id = "safe-1", outcome = DangerOutcome.CHECKED_SAFE,
                    firstSeenMs = ist(2026, 12, 9, 11, 0),
                ),
                entry(
                    id = "warn-1", outcome = DangerOutcome.ACTIVE,
                    firstSeenMs = ist(2026, 12, 9, 10, 0),
                ),
                entry(
                    id = "safe-2", outcome = DangerOutcome.KEPT_SAFE,
                    firstSeenMs = ist(2026, 12, 9, 9, 0),
                ),
                entry(
                    id = "res-1", outcome = DangerOutcome.SOLVED,
                    firstSeenMs = ist(2026, 12, 9, 8, 0),
                ),
            ),
        )
        val (rows, safe) = HistoryPresentation.daySections(day)
        assertEquals(listOf("warn-1", "res-1"), rows.map { it.id })
        assertEquals(listOf("safe-1", "safe-2"), safe.map { it.id })
    }

    @Test
    fun packageNameRowsFlaggedForOneLineEllipsis() {
        val pkgOnly = entry(
            id = "pkg-1", outcome = DangerOutcome.CHECKED_SAFE,
            firstSeenMs = ist(2026, 12, 9, 11, 0),
            appName = "com.android.providers.media",
        )
        val row = HistoryPresentation.rowDataOf(pkgOnly, HistoryPoints.None)
        assertTrue(row.appNameIsPackage)
        val labeled = entry(
            id = "lbl-1", outcome = DangerOutcome.CHECKED_SAFE,
            firstSeenMs = ist(2026, 12, 9, 11, 0),
            appName = "Media Storage",
        )
        assertFalse(
            HistoryPresentation.rowDataOf(labeled, HistoryPoints.None)
                .appNameIsPackage,
        )
    }
}
