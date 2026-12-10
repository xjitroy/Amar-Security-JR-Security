package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Threat history (v2.1.1, Jit 23:52): detections persist with
 * outcomes so a tapped notification can always be found again;
 * solved threats leave the active list but stay in history.
 */
class DangerHistoryTest {

    private fun danger(
        id: String,
        pkg: String = "com.evil.app",
        severity: DangerSeverity = DangerSeverity.HIGH,
    ): Danger = Danger(
        id = id,
        app = AppRef(
            packageName = pkg,
            label = "Evil",
            uid = 10555,
            isSystem = false,
            versionCode = 1L,
            installer = null,
            firstInstallMs = 0L,
            lastUpdateMs = 0L,
            hasLauncher = true,
        ),
        kind = DangerKind.OFFLINE_MALWARE,
        severity = severity,
        title = "Malicious app",
        reason = "r",
        evidence = "e",
        action = null,
    )

    @Test
    fun recordCreatesActiveEntriesNewestFirst() {
        val entries = DangerHistoryLogic.record(
            existing = emptyList(),
            dangers = listOf(danger("a"), danger("b")),
            nowMs = 1_000L,
        )
        assertEquals(2, entries.size)
        assertTrue(entries.all { it.outcome == DangerOutcome.ACTIVE })
        assertEquals(2, DangerHistoryLogic.active(entries).size)
    }

    @Test
    fun recordRefreshesKnownEntryWithoutDuplicating() {
        val first = DangerHistoryLogic.record(emptyList(), listOf(danger("a")), 1_000L)
        val second = DangerHistoryLogic.record(first, listOf(danger("a")), 2_000L)
        assertEquals(1, second.size)
        assertEquals(1_000L, second.first().firstSeenMs)
        assertEquals(2_000L, second.first().lastSeenMs)
    }

    @Test
    fun solvedThreatLeavesActiveListButStaysInHistory() {
        val recorded = DangerHistoryLogic.record(emptyList(), listOf(danger("a")), 1_000L)
        val solved = DangerHistoryLogic.solve(recorded, listOf("a"), 2_000L)
        assertEquals(1, solved.size)
        assertEquals(DangerOutcome.SOLVED, solved.first().outcome)
        assertEquals(2_000L, solved.first().resolvedMs)
        assertTrue(DangerHistoryLogic.active(solved).isEmpty())
    }

    @Test
    fun recurrenceReactivatesSolvedEntry() {
        val recorded = DangerHistoryLogic.record(emptyList(), listOf(danger("a")), 1_000L)
        val solved = DangerHistoryLogic.solve(recorded, listOf("a"), 2_000L)
        val again = DangerHistoryLogic.record(solved, listOf(danger("a")), 3_000L)
        assertEquals(DangerOutcome.ACTIVE, again.first().outcome)
        assertEquals(null, again.first().resolvedMs)
    }

    @Test
    fun ignoredStaysIgnoredOnRecurrence() {
        val recorded = DangerHistoryLogic.record(emptyList(), listOf(danger("a")), 1_000L)
        val ignored = DangerHistoryLogic.ignore(recorded, "com.evil.app", 2_000L)
        assertEquals(DangerOutcome.IGNORED, ignored.first().outcome)
        val again = DangerHistoryLogic.record(ignored, listOf(danger("a")), 3_000L)
        assertEquals(DangerOutcome.IGNORED, again.first().outcome)
    }

    @Test
    fun activeSortsBySeverityThenRecency() {
        val entries = DangerHistoryLogic.record(
            emptyList(),
            listOf(
                danger("low", severity = DangerSeverity.LOW),
                danger("crit", severity = DangerSeverity.CRITICAL),
                danger("high", severity = DangerSeverity.HIGH),
            ),
            1_000L,
        )
        assertEquals(
            listOf("crit", "high", "low"),
            DangerHistoryLogic.active(entries).map { it.id },
        )
    }

    @Test
    fun entryRebuildsDangerForThreatDetails() {
        val entry = DangerHistoryEntry.from(danger("a"), 1_000L)
        val rebuilt = entry.toDanger()
        assertEquals("a", rebuilt.id)
        assertEquals(DangerKind.OFFLINE_MALWARE, rebuilt.kind)
        assertEquals("com.evil.app", rebuilt.app?.packageName)
        assertEquals("Malicious app", rebuilt.title)
    }

    @Test
    fun codecRoundTrips() {
        val entries = DangerHistoryLogic.record(
            emptyList(), listOf(danger("a"), danger("b")), 1_000L,
        )
        val decoded = DangerHistoryCodec.decode(DangerHistoryCodec.encode(entries))
        assertEquals(entries.size, decoded.size)
        assertEquals(
            entries.map { it.id }.toSet(),
            decoded.map { it.id }.toSet(),
        )
        val a = decoded.first { it.id == "a" }
        assertEquals(DangerKind.OFFLINE_MALWARE, a.kind)
        assertEquals(DangerSeverity.HIGH, a.severity)
        assertEquals("com.evil.app", a.packageName)
        assertEquals(DangerOutcome.ACTIVE, a.outcome)
    }

    private fun safeNote(
        dangerId: String,
        pkg: String = "com.bank.app",
        label: String = "My Bank",
    ): com.appcontrol.pro.v2.domain.InfoNote =
        com.appcontrol.pro.v2.domain.InfoNote(
            id = SafeListPolicy.INFO_ID_PREFIX + dangerId,
            packageName = pkg,
            appLabel = label,
            title = "Sensitive permission combination",
            reason = "r",
            evidence = "e",
            sourceKind = DangerKind.SENSITIVE_COMBO,
        )

    @Test
    fun safeListNoteRecordsKeptSafeInfoEntry() {
        val entries = DangerHistoryLogic.recordInfoNotes(
            emptyList(), listOf(safeNote("combo-bank")), 1_000L,
        )
        assertEquals(1, entries.size)
        val kept = entries.single()
        assertEquals(DangerOutcome.KEPT_SAFE, kept.outcome)
        assertEquals("com.bank.app", kept.packageName)
        assertEquals("My Bank", kept.appName)
        // Info records are never active dangers.
        assertTrue(DangerHistoryLogic.active(entries).isEmpty())
    }

    @Test
    fun safeListNoteRefreshDedupesToOneRecord() {
        val first = DangerHistoryLogic.recordInfoNotes(
            emptyList(), listOf(safeNote("combo-bank")), 1_000L,
        )
        val second = DangerHistoryLogic.recordInfoNotes(
            first, listOf(safeNote("combo-bank")), 5_000L,
        )
        assertEquals(1, second.size)
        assertEquals(1_000L, second.single().firstSeenMs)
        assertEquals(5_000L, second.single().lastSeenMs)
        assertEquals(DangerOutcome.KEPT_SAFE, second.single().outcome)
    }

    @Test
    fun safeListingConvertsActiveWarningToKeptSafe() {
        val comboDanger = danger("combo-bank").copy(
            kind = DangerKind.SENSITIVE_COMBO,
            app = danger("combo-bank").app!!.copy(
                packageName = "com.bank.app", label = "My Bank",
            ),
        )
        val active = DangerHistoryLogic.record(emptyList(), listOf(comboDanger), 1_000L)
        assertEquals(DangerOutcome.ACTIVE, active.single().outcome)
        val kept = DangerHistoryLogic.recordInfoNotes(
            active, listOf(safeNote("combo-bank")), 2_000L,
        )
        assertEquals(1, kept.size)
        assertEquals(DangerOutcome.KEPT_SAFE, kept.single().outcome)
        assertEquals(2_000L, kept.single().resolvedMs)
        assertEquals(1_000L, kept.single().firstSeenMs)
        assertTrue(DangerHistoryLogic.active(kept).isEmpty())
    }

    @Test
    fun leavingSafeListReactivatesAndSupersedesInfoRecord() {
        val info = DangerHistoryLogic.recordInfoNotes(
            emptyList(), listOf(safeNote("combo-bank")), 1_000L,
        )
        val comboDanger = danger("combo-bank").copy(
            kind = DangerKind.SENSITIVE_COMBO,
            app = danger("combo-bank").app!!.copy(
                packageName = "com.bank.app", label = "My Bank",
            ),
        )
        val back = DangerHistoryLogic.record(info, listOf(comboDanger), 3_000L)
        assertEquals(1, back.size)
        assertEquals("combo-bank", back.single().id)
        assertEquals(DangerOutcome.ACTIVE, back.single().outcome)
        assertEquals(null, back.single().resolvedMs)
    }

    @Test
    fun nonSafeListNotesAreNotHistoryRecords() {
        val trustedNote = com.appcontrol.pro.v2.domain.InfoNote(
            id = "info-behavior-x",
            packageName = "com.trusted.app",
            appLabel = "Trusted",
            title = "t",
            reason = "r",
            evidence = "e",
            sourceKind = DangerKind.BEHAVIOR_ANOMALY,
        )
        val entries = DangerHistoryLogic.recordInfoNotes(
            emptyList(), listOf(trustedNote), 1_000L,
        )
        assertTrue(entries.isEmpty())
    }

    @Test
    fun keptSafeMarkRecordsDangerModeExemption() {
        val recorded = DangerHistoryLogic.record(
            emptyList(), listOf(danger("combo-bank")), 1_000L,
        )
        val kept = DangerHistoryLogic.keptSafe(recorded, listOf("combo-bank"), 2_000L)
        assertEquals(DangerOutcome.KEPT_SAFE, kept.single().outcome)
        assertEquals(2_000L, kept.single().resolvedMs)
        // Codec round-trips the new outcome.
        val decoded = DangerHistoryCodec.decode(DangerHistoryCodec.encode(kept))
        assertEquals(DangerOutcome.KEPT_SAFE, decoded.single().outcome)
    }

    private fun feedDanger(id: String, host: String, ip: String): Danger =
        danger(id).copy(
            kind = DangerKind.NETWORK_THREAT_FEED,
            destinationHost = host,
            destinationIp = ip,
        )

    @Test
    fun allowDecisionRecordsAllowedAndRevokeReactivates() {
        val recorded = DangerHistoryLogic.record(
            emptyList(),
            listOf(feedDanger("feedmatch-a", "tracker.example.net", "203.0.113.7")),
            1_000L,
        )
        val allowed = DangerHistoryLogic.allow(recorded, listOf("feedmatch-a"), 2_000L)
        assertEquals(DangerOutcome.ALLOWED, allowed.single().outcome)
        assertEquals(2_000L, allowed.single().resolvedMs)
        assertTrue(DangerHistoryLogic.active(allowed).isEmpty())

        // Revoke: back to ACTIVE, resolution time cleared.
        val revoked = DangerHistoryLogic.reactivate(allowed, listOf("feedmatch-a"), 3_000L)
        assertEquals(DangerOutcome.ACTIVE, revoked.single().outcome)
        assertEquals(null, revoked.single().resolvedMs)
        assertEquals(1, DangerHistoryLogic.active(revoked).size)
    }

    @Test
    fun allowByDestinationMatchesHostAndIp() {
        val recorded = DangerHistoryLogic.record(
            emptyList(),
            listOf(
                feedDanger("feedmatch-a", "Tracker.Example.NET.", "203.0.113.7"),
                feedDanger("feedmatch-b", "other.example.org", "198.51.100.9"),
            ),
            1_000L,
        )
        // Host match is normalized (case + trailing dot).
        val byHost = DangerHistoryLogic.allowByDestination(
            recorded, "tracker.example.net", "192.0.2.1", 2_000L,
        )
        assertEquals(
            DangerOutcome.ALLOWED,
            byHost.first { it.id == "feedmatch-a" }.outcome,
        )
        assertEquals(
            DangerOutcome.ACTIVE,
            byHost.first { it.id == "feedmatch-b" }.outcome,
        )
        // IP match revokes/activates symmetrically.
        val revoked = DangerHistoryLogic.reactivateByDestination(
            byHost, null, "203.0.113.7", 3_000L,
        )
        assertEquals(
            DangerOutcome.ACTIVE,
            revoked.first { it.id == "feedmatch-a" }.outcome,
        )
        // Codec round-trips ALLOWED.
        val decoded = DangerHistoryCodec.decode(DangerHistoryCodec.encode(byHost))
        assertEquals(
            DangerOutcome.ALLOWED,
            decoded.first { it.id == "feedmatch-a" }.outcome,
        )
    }

    @Test
    fun allowedDangerRedetectedReactivates() {
        val recorded = DangerHistoryLogic.record(
            emptyList(),
            listOf(feedDanger("feedmatch-a", "tracker.example.net", "203.0.113.7")),
            1_000L,
        )
        val allowed = DangerHistoryLogic.allow(recorded, listOf("feedmatch-a"), 2_000L)
        val again = DangerHistoryLogic.record(
            allowed,
            listOf(feedDanger("feedmatch-a", "tracker.example.net", "203.0.113.7")),
            4_000L,
        )
        assertEquals(DangerOutcome.ACTIVE, again.single().outcome)
        assertEquals(null, again.single().resolvedMs)
    }

    @Test
    fun installCheckRecordsOneSafeRowPerPackage() {
        val first = DangerHistoryLogic.recordInstallCheck(
            emptyList(), "com.new.app", "New App", 1L, isUpdate = false, 1_000L,
        )
        assertEquals(1, first.size)
        val entry = first.single()
        assertEquals(DangerOutcome.CHECKED_SAFE, entry.outcome)
        assertEquals("installcheck-com.new.app", entry.id)
        assertEquals(false, entry.installCheckUpdate)
        assertTrue(DangerHistoryLogic.active(first).isEmpty())

        // A later clean update refreshes the same row.
        val refreshed = DangerHistoryLogic.recordInstallCheck(
            first, "com.new.app", "New App", 2L, isUpdate = true, 5_000L,
        )
        assertEquals(1, refreshed.size)
        assertEquals(1_000L, refreshed.single().firstSeenMs)
        assertEquals(5_000L, refreshed.single().lastSeenMs)
        assertEquals(5_000L, refreshed.single().resolvedMs)
        assertEquals(2L, refreshed.single().installCheckVersion)
        assertEquals(true, refreshed.single().installCheckUpdate)

        // Codec round-trips the check fields.
        val decoded = DangerHistoryCodec.decode(DangerHistoryCodec.encode(refreshed))
        assertEquals(DangerOutcome.CHECKED_SAFE, decoded.single().outcome)
        assertEquals(2L, decoded.single().installCheckVersion)
        assertEquals(true, decoded.single().installCheckUpdate)
    }

    @Test
    fun dangerSupersedesInstallCheckRecord() {
        val checked = DangerHistoryLogic.recordInstallCheck(
            emptyList(), "com.evil.app", "Evil", 1L, isUpdate = false, 1_000L,
        )
        val withDanger = DangerHistoryLogic.record(
            checked, listOf(danger("malware-evil")), 2_000L,
        )
        assertEquals(1, withDanger.size)
        assertEquals(DangerOutcome.ACTIVE, withDanger.single().outcome)
        assertEquals("malware-evil", withDanger.single().id)
    }

    @Test
    fun keptSafeAndInstallCheckSupersedeEachOther() {
        // Clean check first, then the safe-list note: the
        // kept-safe row is the more specific truth.
        val checked = DangerHistoryLogic.recordInstallCheck(
            emptyList(), "com.bank.app", "My Bank", 1L, isUpdate = false, 1_000L,
        )
        val kept = DangerHistoryLogic.recordInfoNotes(
            checked, listOf(safeNote("combo-bank")), 2_000L,
        )
        assertEquals(1, kept.size)
        assertEquals(DangerOutcome.KEPT_SAFE, kept.single().outcome)

        // A later clean check (finding gone) supersedes the
        // kept-safe row again.
        val rechecked = DangerHistoryLogic.recordInstallCheck(
            kept, "com.bank.app", "My Bank", 2L, isUpdate = true, 3_000L,
        )
        assertEquals(1, rechecked.size)
        assertEquals(DangerOutcome.CHECKED_SAFE, rechecked.single().outcome)
    }

    @Test
    fun codecHandlesGarbage() {
        assertTrue(DangerHistoryCodec.decode(null).isEmpty())
        assertTrue(DangerHistoryCodec.decode("").isEmpty())
        assertTrue(DangerHistoryCodec.decode("not json").isEmpty())
    }
}
