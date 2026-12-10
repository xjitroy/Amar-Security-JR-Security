package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Non-threat marking (Jit, 7 Dec 23:58): suppression holds only
 * while package + detection + APK hash all match; an app update
 * (hash change) or a different detection re-flags and notifies.
 */
class NonThreatTest {

    private fun danger(
        id: String = "offline-com.example.app",
        pkg: String = "com.example.app",
        kind: DangerKind = DangerKind.SENSITIVE_COMBO,
    ): Danger = Danger(
        id = id,
        app = AppRef(
            packageName = pkg,
            label = "Example",
            uid = 10123,
            isSystem = false,
            versionCode = 1L,
            installer = "com.android.vending",
            firstInstallMs = 0L,
            lastUpdateMs = 0L,
            hasLauncher = true,
        ),
        kind = kind,
        severity = DangerSeverity.HIGH,
        title = "Malicious app",
        reason = "r",
        evidence = "e",
        action = null,
    )

    @Test
    fun sameHashSameDetectionSuppressed() {
        val mark = NonThreatLogic.markFrom(danger(), "hash-v1", 1_000L)!!
        assertTrue(
            NonThreatLogic.isSuppressed(danger(), listOf(mark), "hash-v1"),
        )
    }

    @Test
    fun updatedAppHashChangeReflags() {
        val mark = NonThreatLogic.markFrom(danger(), "hash-v1", 1_000L)!!
        assertFalse(
            NonThreatLogic.isSuppressed(danger(), listOf(mark), "hash-v2"),
        )
    }

    @Test
    fun unknownHashSameVersionStillSuppressed() {
        // #10 (Jit, 9 Dec 2026): when the APK hash cannot be
        // read at scan time, an unchanged versionCode +
        // lastUpdateTime proves the same build — the mark
        // must stick instead of re-flagging every scan.
        val mark = NonThreatLogic.markFrom(danger(), "hash-v1", 1_000L)!!
        assertTrue(
            NonThreatLogic.isSuppressed(danger(), listOf(mark), null),
        )
    }

    @Test
    fun unknownHashVersionChangeReflags() {
        val mark = NonThreatLogic.markFrom(danger(), "hash-v1", 1_000L)!!
        val updated = danger().copy(
            app = danger().app!!.copy(versionCode = 2L, lastUpdateMs = 5_000L),
        )
        assertFalse(
            NonThreatLogic.isSuppressed(updated, listOf(mark), null),
        )
    }

    @Test
    fun readableDifferentHashReflagsEvenWhenVersionMatches() {
        val mark = NonThreatLogic.markFrom(danger(), "hash-v1", 1_000L)!!
        assertFalse(
            NonThreatLogic.isSuppressed(danger(), listOf(mark), "hash-v2"),
        )
    }

    @Test
    fun safeListMarkSuppressesPermissionAndBehaviorOnly() {
        // #11: Safe List = automatic non-threat for
        // permission/behavior findings; malware DB hits and
        // network warnings still apply.
        val app = danger().app!!
        val mark = NonThreatLogic.safeListMark(app, "hash-v1", 1_000L)
        assertTrue(mark.fromSafeList)
        val combo = danger(
            id = "combo-com.example.app",
            kind = DangerKind.SENSITIVE_COMBO,
        )
        val behavior = danger(
            id = "behavior-com.example.app",
            kind = DangerKind.BEHAVIOR_ANOMALY,
        )
        val malware = danger(kind = DangerKind.OFFLINE_MALWARE)
        val flagged = danger(
            id = "flagged-com.example.app",
            kind = DangerKind.FLAGGED_COUNTRY,
        )
        val feed = danger(
            id = "feedmatch-com.example.app",
            kind = DangerKind.NETWORK_THREAT_FEED,
        )
        assertTrue(NonThreatLogic.isSuppressed(combo, listOf(mark), "hash-v1"))
        assertTrue(NonThreatLogic.isSuppressed(behavior, listOf(mark), "hash-v1"))
        assertFalse(NonThreatLogic.isSuppressed(malware, listOf(mark), "hash-v1"))
        assertFalse(NonThreatLogic.isSuppressed(flagged, listOf(mark), "hash-v1"))
        assertFalse(NonThreatLogic.isSuppressed(feed, listOf(mark), "hash-v1"))
        // Version-bound like a manual mark: update re-flags.
        assertFalse(NonThreatLogic.isSuppressed(combo, listOf(mark), "hash-v2"))
    }

    @Test
    fun codecRoundTripsVersionIdentity() {
        val mark = NonThreatLogic.markFrom(danger(), "hash-v1", 1_000L)!!
        val decoded = NonThreatCodec.decode(NonThreatCodec.encode(listOf(mark)))
        assertEquals(1, decoded.size)
        assertEquals(1L, decoded[0].appVersionCode)
        assertEquals(0L, decoded[0].appLastUpdateMs)
    }

    @Test
    fun differentDetectionStillFlagged() {
        val mark = NonThreatLogic.markFrom(danger(), "hash-v1", 1_000L)!!
        val other = danger(
            id = "combo-com.example.app",
            kind = DangerKind.SENSITIVE_COMBO,
        )
        assertFalse(NonThreatLogic.isSuppressed(other, listOf(mark), "hash-v1"))
    }

    @Test
    fun destinationMarkSuppressesWithoutHash() {
        // Warning-level feed match (MEDIUM): trustable, and the
        // destination mark suppresses without an APK hash.
        // Strong (HIGH/CRITICAL) feed matches are MALWARE
        // category and can never be trusted (v2.1.7 guard).
        val destDanger = danger(
            id = "feedmatch-com.example.app-evil.example",
            kind = DangerKind.NETWORK_THREAT_FEED,
        ).copy(
            destinationHost = "evil.example",
            severity = DangerSeverity.MEDIUM,
        )
        val strongFeed = destDanger.copy(severity = DangerSeverity.HIGH)
        assertEquals(null, NonThreatLogic.markFrom(strongFeed, null, 1_000L))
        val mark = NonThreatLogic.markFrom(destDanger, null, 1_000L)!!
        assertTrue(NonThreatLogic.isSuppressed(destDanger, listOf(mark), null))
        // A different destination is a different detection.
        val otherDest = destDanger.copy(
            id = "feedmatch-com.example.app-other.example",
            destinationHost = "other.example",
        )
        assertFalse(NonThreatLogic.isSuppressed(otherDest, listOf(mark), null))
    }

    @Test
    fun deviceDangerCannotBeMarked() {
        val posture = danger().copy(app = null)
        assertEquals(null, NonThreatLogic.markFrom(posture, "h", 1_000L))
        assertFalse(NonThreatLogic.isSuppressed(posture, emptyList(), "h"))
    }

    @Test
    fun listManagement() {
        val markA = NonThreatLogic.markFrom(danger(), "h1", 1_000L)!!
        val markB = NonThreatLogic.markFrom(
            danger(id = "combo-com.example.app", kind = DangerKind.SENSITIVE_COMBO),
            "h1", 2_000L,
        )!!
        var marks = NonThreatLogic.addMark(emptyList(), markA)
        marks = NonThreatLogic.addMark(marks, markB)
        assertEquals(2, marks.size)
        // Re-marking the same detection replaces, never duplicates.
        marks = NonThreatLogic.addMark(marks, markA.copy(markedAtMs = 3_000L))
        assertEquals(2, marks.size)
        marks = NonThreatLogic.removeMark(
            marks, "com.example.app", "offline-com.example.app",
        )
        assertEquals(1, marks.size)
        marks = NonThreatLogic.removeForPackage(marks, "com.example.app")
        assertTrue(marks.isEmpty())
    }

    @Test
    fun markRebuildsDanger() {
        val mark = NonThreatLogic.markFrom(danger(), "h1", 1_000L)!!
        val rebuilt = mark.toDanger()
        assertEquals("offline-com.example.app", rebuilt.id)
        assertEquals(DangerKind.SENSITIVE_COMBO, rebuilt.kind)
        assertEquals("com.example.app", rebuilt.app?.packageName)
    }

    @Test
    fun codecRoundTrips() {
        val mark = NonThreatLogic.markFrom(danger(), "hash-v1", 1_000L)!!
        val decoded = NonThreatCodec.decode(NonThreatCodec.encode(listOf(mark)))
        assertEquals(1, decoded.size)
        assertEquals(mark.packageName, decoded.first().packageName)
        assertEquals("hash-v1", decoded.first().apkSha256)
        assertEquals(mark.detectionId, decoded.first().detectionId)
        assertEquals(DangerKind.SENSITIVE_COMBO, decoded.first().kind)
        assertTrue(NonThreatCodec.decode("garbage").isEmpty())
        assertTrue(NonThreatCodec.decode(null).isEmpty())
    }

    @Test
    fun codecNullHashRoundTripsAsNullAndStillSuppresses() {
        // v2.1.3 regression: org.json renders JSONObject.NULL as
        // the string "null"; decoding it as a literal hash broke
        // suppression matching for destination marks (and any
        // null-hash mark) after a restart.
        val mark = NonThreatLogic.markFrom(danger(), null, 1_000L)!!
        val decoded = NonThreatCodec.decode(NonThreatCodec.encode(listOf(mark)))
        assertEquals(1, decoded.size)
        assertEquals(null, decoded.first().apkSha256)
        assertEquals(null, decoded.first().destinationHost)
        assertEquals(null, decoded.first().destinationIp)
        // The decoded mark still suppresses its detection.
        assertTrue(NonThreatLogic.isSuppressed(danger(), decoded, null))
        assertTrue(NonThreatLogic.hasMarkFor(danger(), decoded))
    }

    @Test
    fun unmarkRestoresDetectionAndScoreDeduction() {
        // v2.1.3: removing a mark resumes detection — the danger
        // is no longer suppressed and its score deduction returns.
        val mark = NonThreatLogic.markFrom(danger(), "hash-v1", 1_000L)!!
        val marks = NonThreatLogic.addMark(emptyList(), mark)
        assertTrue(NonThreatLogic.isSuppressed(danger(), marks, "hash-v1"))
        val scoreWhileMarked = ScoreEngine.score(emptyList())

        val unmarked = NonThreatLogic.removeMark(marks, mark.packageName, mark.detectionId)
        assertTrue(unmarked.isEmpty())
        assertTrue(!NonThreatLogic.isSuppressed(danger(), unmarked, "hash-v1"))
        val scoreAfterUnmark = ScoreEngine.score(listOf(danger()))
        assertTrue(scoreAfterUnmark < scoreWhileMarked)
    }

    @Test
    fun historyNonThreatOutcomeLifecycle() {
        val recorded = DangerHistoryLogic.record(emptyList(), listOf(danger()), 1_000L)
        val marked = DangerHistoryLogic.nonThreat(
            recorded, listOf("offline-com.example.app"), 2_000L,
        )
        assertEquals(DangerOutcome.NON_THREAT, marked.first().outcome)
        assertTrue(DangerHistoryLogic.active(marked).isEmpty())
        // Re-record (suppression still holds at the pipeline, which
        // re-marks): record reactivates, nonThreat re-applies.
        val reRecorded = DangerHistoryLogic.record(marked, listOf(danger()), 3_000L)
        assertEquals(DangerOutcome.ACTIVE, reRecorded.first().outcome)
        val reMarked = DangerHistoryLogic.nonThreat(
            reRecorded, listOf("offline-com.example.app"), 3_000L,
        )
        assertEquals(DangerOutcome.NON_THREAT, reMarked.first().outcome)
        // Unmark reactivates for good.
        val unmarked = DangerHistoryLogic.reactivate(
            reMarked, listOf("offline-com.example.app"), 4_000L,
        )
        assertEquals(DangerOutcome.ACTIVE, unmarked.first().outcome)
        assertEquals(1, DangerHistoryLogic.active(unmarked).size)
    }

    // -- v2.1.7: manual trust never silences malware/spoof --

    @Test
    fun malwareCannotBeTrusted() {
        val malware = danger(kind = DangerKind.OFFLINE_MALWARE)
        assertEquals(null, NonThreatLogic.markFrom(malware, "h", 1_000L))
        val spyware = danger(kind = DangerKind.KNOWN_SPYWARE)
        assertEquals(null, NonThreatLogic.markFrom(spyware, "h", 1_000L))
    }

    @Test
    fun spoofCannotBeTrusted() {
        val spoof = danger(
            id = "spoof-com.example.app",
            kind = DangerKind.SIDELOADED_RISK,
        )
        assertEquals(null, NonThreatLogic.markFrom(spoof, "h", 1_000L))
    }

    @Test
    fun warningFindingCanBeTrusted() {
        val warning = danger(kind = DangerKind.SENSITIVE_COMBO)
        val mark = NonThreatLogic.markFrom(warning, "h", 1_000L)
        assertTrue(mark != null)
        assertEquals("com.example.app", mark!!.packageName)
    }
}
