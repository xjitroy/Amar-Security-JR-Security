package com.appcontrol.pro.v2.data

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.domain.FlowRecord

/**
 * Amar Security v2 — repository interfaces (contracts.md §3).
 *
 * Implementations live in sibling layers (Shizuku gateway, inventory,
 * usage signals, network tracking). The scan engine codes against these
 * interfaces only, so every signal source can fail independently and the
 * scan degrades to a partial report instead of crashing (v1 audit B17).
 */

// PrivilegedGateway, AppInventory and UsageSignals interfaces live in
// their sibling-owned files (PrivilegedGateway.kt, AppInventory.kt,
// UsageSignals.kt) — this file holds the remaining scan-engine seams.

/** Persisted network flows (Network Security Tracking). */
interface FlowStore {
    suspend fun record(flows: List<FlowRecord>)
    suspend fun destinationsByApp(sinceMs: Long): Map<String, List<FlowRecord>>
    suspend fun flaggedDestinations(countries: Set<String>, sinceMs: Long): List<FlowRecord>

    /**
     * Blocked destinations per country since [sinceMs]
     * (distinct destinations with at least one blocked flow).
     * Powers the Blocked countries rows (real data only).
     */
    suspend fun blockedCountsByCountry(sinceMs: Long): Map<String, Int> = emptyMap()

    /** Deletes all recorded flows (user-initiated clear). Default: unsupported. */
    suspend fun clearAll() {}
}

/** FlowStore used when tracking has never run — always empty, never throws. */
object EmptyFlowStore : FlowStore {
    override suspend fun record(flows: List<FlowRecord>) = Unit
    override suspend fun destinationsByApp(sinceMs: Long): Map<String, List<FlowRecord>> = emptyMap()
    override suspend fun flaggedDestinations(countries: Set<String>, sinceMs: Long): List<FlowRecord> = emptyList()
}

/** Per-app security signals (permissions, roles, signing, APK paths). */
interface AppSignalsProvider {
    suspend fun signalsFor(apps: List<AppRef>): Map<String, AppSignals>
}

/** Device posture inputs (ADB, security patch age, build tags, proxy). */
interface DevicePostureProvider {
    suspend fun posture(): DevicePosture
}

/** One finding from the Rust `acp-security` scanner (JSON bridge). */
data class RustFinding(
    val id: String,
    val packageName: String?,
    val category: String,
    /** INFO, LOW, MEDIUM, HIGH (Rust enum tops at High; v2 adds Critical in Kotlin). */
    val severity: String,
    val evidence: String,
    val remediation: String,
)

data class RustScanResult(
    val findings: List<RustFinding>,
    val trackers: List<Pair<String, String>>,
    val appsScanned: Int,
    val error: String?,
)

/** Runs the Rust scanner over the inventory (Dispatchers.Default). */
interface RustScanner {
    suspend fun scan(
        apps: List<AppRef>,
        signals: Map<String, AppSignals>,
        posture: DevicePosture,
    ): RustScanResult
}

/** Streams a SHA-256 of an app's base APK (Dispatchers.IO). */
interface ApkHasher {
    suspend fun sha256OfBaseApk(pkg: String): String?
}

/** Clock abstraction so rate-limit/TTL logic is testable with a fake clock. */
fun interface Clock {
    fun nowMs(): Long
}

object SystemClock : Clock {
    override fun nowMs(): Long = System.currentTimeMillis()
}
