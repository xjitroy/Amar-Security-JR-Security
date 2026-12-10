package com.appcontrol.pro.v2.platform

import com.appcontrol.pro.v2.engine.DangerModeCategory
import com.appcontrol.pro.v2.engine.DangerModeCounts
import com.appcontrol.pro.v2.engine.DangerModeItemResult
import com.appcontrol.pro.v2.engine.DangerModeItemStatus
import com.appcontrol.pro.v2.engine.DangerModeMalwareOutcome
import com.appcontrol.pro.v2.engine.DangerModeMalwareStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Danger Mode checkpoint persistence (Jit, 9 Dec 2026):
 * kill mid-run → resume continues at the next app with
 * counts and results preserved.
 */
@RunWith(RobolectricTestRunner::class)
class DangerModeCheckpointTest {

    private val context get() = RuntimeEnvironment.getApplication()

    private fun checkpoint() = DangerModeCheckpoint(
        runId = "dm-test-1",
        kind = DangerModeRunController.KIND_EXECUTE,
        snapshotId = "snap-1",
        counts = DangerModeCounts(
            totalApps = 10, affectedApps = 4, exemptApps = 6,
            bgDataApps = 2, overlayApps = 1, writeSettingsApps = 0,
            installPackagesApps = 0, deviceAdminApps = 0,
            permissionRevocations = 3, permissionApps = 2,
            fixedPermissionsSkipped = 0, malwareDeleteApps = 1,
            malwareContainApps = 0, malwareNoticeApps = 0,
            plannedItems = 7,
        ),
        items = listOf(
            DangerModeItemResult(
                packageName = "com.example.a", label = "App A",
                category = DangerModeCategory.PERMISSIONS,
                status = DangerModeItemStatus.DONE,
                permission = "android.permission.CAMERA",
            ),
            DangerModeItemResult(
                packageName = "com.evil.app", label = "Evil",
                category = DangerModeCategory.MALWARE_DELETE,
                status = DangerModeItemStatus.DONE,
            ),
        ),
        malware = listOf(
            DangerModeMalwareOutcome(
                packageName = "com.evil.app", label = "Evil",
                dangerId = "d1", detectionTitle = "Malware",
                status = DangerModeMalwareStatus.DELETED,
                detail = "Deleted by Danger Mode", atMs = 5_000L,
            ),
        ),
        startedMs = 1_000L,
        updatedMs = 2_000L,
    )

    @Test
    fun checkpointRoundTripsThroughStore() {
        val store = DangerModeStore(context)
        store.clearCheckpoint()
        assertNull(store.loadCheckpoint())
        store.saveCheckpoint(checkpoint())
        val loaded = store.loadCheckpoint()!!
        assertEquals("dm-test-1", loaded.runId)
        assertEquals(DangerModeRunController.KIND_EXECUTE, loaded.kind)
        assertEquals("snap-1", loaded.snapshotId)
        assertEquals(7, loaded.counts?.plannedItems)
        assertEquals(2, loaded.items.size)
        assertEquals("android.permission.CAMERA", loaded.items[0].permission)
        assertEquals(1, loaded.malware.size)
        assertEquals(
            DangerModeMalwareStatus.DELETED, loaded.malware[0].status,
        )
        store.clearCheckpoint()
        assertNull(store.loadCheckpoint())
    }

    @Test
    fun codecRejectsGarbage() {
        assertNull(DangerModeCheckpointCodec.decode(null))
        assertNull(DangerModeCheckpointCodec.decode("not json"))
        assertNull(DangerModeCheckpointCodec.decode("{}"))
    }

    @Test
    fun resumeWithoutCheckpointIsNoOp() {
        DangerModeStore(context).clearCheckpoint()
        assertTrue(!DangerModeRunController.resumeIfCheckpoint(context))
    }
}
