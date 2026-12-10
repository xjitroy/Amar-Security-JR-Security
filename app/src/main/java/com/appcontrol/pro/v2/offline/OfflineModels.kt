package com.appcontrol.pro.v2.offline

import com.appcontrol.pro.v2.domain.DangerSeverity

/**
 * Amar Security v2.1 — offline malware detection types.
 *
 * The offline engine (Rust `acp-offline` via JNI) works against a local DB
 * pack (manifest.json + rules.yar + hashes.bin + indicators.json) seeded
 * from app assets and kept current by [OfflineDbUpdater]. Everything is
 * automatic: Smart Scan runs the engine, updates run on app open and daily
 * in the background. There are no user-facing toggles for this system.
 */

/** One matched rule/indicator from the offline engine. */
data class OfflineMatch(
    /** "eset" | "amnesty" | "echap" | "amar" */
    val source: String,
    /** "yara" | "hash" | "package" | "cert" | "domain" | "ip" */
    val matchKind: String,
    val ruleOrIndicator: String,
    val severity: DangerSeverity,
    val evidence: String,
)

/** Offline verdict for one package (mirrors the Rust OfflineVerdict JSON). */
data class OfflineVerdict(
    val packageName: String,
    val sha256: String,
    val matches: List<OfflineMatch>,
    val scannedMs: Long,
    val error: String?,
) {
    val isClean: Boolean get() = error == null && matches.isEmpty()
}

/** Installed DB pack facts (from manifest.json / nativeOfflineInfo). */
data class OfflinePackInfo(
    val version: String,
    val builtMs: Long,
    val ruleCount: Int,
    val hashCount: Int,
    val packageCount: Int,
    val certCount: Int,
    val domainCount: Int,
    val ipCount: Int,
    val engineAvailable: Boolean,
) {
    val totalSignatures: Int
        get() = ruleCount + hashCount + packageCount + certCount + domainCount + ipCount
}

/** UI/observable state of the offline database. */
data class OfflineDbState(
    val ready: Boolean = false,
    val pack: OfflinePackInfo? = null,
    val lastUpdatedMs: Long = 0L,
    val lastCheckedMs: Long = 0L,
    val updating: Boolean = false,
    val lastError: String? = null,
    /**
     * True when the live pack failed verification and silent recovery
     * (previous-pack rollback / bundled seed) restored a verified
     * pack. Recovery is invisible to the user (v2.1.2).
     */
    val recoveredSilently: Boolean = false,
    /**
     * True only for a genuine unrecoverable failure: the database
     * cannot be verified AND rollback/re-download failed. This is
     * the one state that surfaces the plain retry-update warning
     * ([ProtectionDbWarning]); persisted across restarts.
     */
    val unrecoverable: Boolean = false,
)

/** Outcome of one update check. */
sealed interface OfflineUpdateOutcome {
    data class Updated(val newVersion: String) : OfflineUpdateOutcome
    data object UpToDate : OfflineUpdateOutcome
    data object SkippedTooSoon : OfflineUpdateOutcome
    data class Failed(val reason: String) : OfflineUpdateOutcome
}

/** Per-source metadata recorded in the pack manifest. */
data class OfflineSourceMeta(
    val id: String,
    val name: String,
    val license: String,
    val commit: String,
    val fetchedMs: Long,
    val counts: Map<String, Int>,
)

/** Parsed pack manifest (manifest.json). */
data class OfflineManifest(
    val packVersion: String,
    val builtMs: Long,
    val sources: List<OfflineSourceMeta>,
    /** file name -> lowercase hex SHA-256 */
    val files: Map<String, String>,
)
