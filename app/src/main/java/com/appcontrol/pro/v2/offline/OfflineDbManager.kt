package com.appcontrol.pro.v2.offline

import android.content.Context
import com.appcontrol.pro.jni.NativeBridge
import com.appcontrol.pro.v2.data.ApkHashing
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

/**
 * Owns the on-device offline DB pack lifecycle:
 *
 * ```
 * filesDir/offline-db/
 *   current/    live pack (manifest.json, rules.yar, hashes.bin, indicators.json, NOTICES.txt, cache/)
 *   previous/   last good pack (rollback target)
 *   staging/    candidate pack being built/verified
 *   state.json  lastUpdatedMs / lastCheckedMs / per-source ETags+commits
 * ```
 *
 * Seeding copies the bundled starter pack from `assets/offline-db/` so the
 * first scan works offline immediately. Updates build a staging pack, verify
 * every file against its manifest SHA-256, then swap atomically
 * (current → previous, staging → current). Any verification failure deletes
 * staging and leaves the working DB untouched — the safe-rollback guarantee.
 *
 * The native engine is (re)initialized whenever the live pack changes.
 */
class OfflineDbManager(
    private val context: Context,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val rootDir: File get() = File(context.filesDir, "offline-db")
    private val currentDir: File get() = File(rootDir, "current")
    private val previousDir: File get() = File(rootDir, "previous")
    private val stagingDir: File get() = File(rootDir, "staging")
    private val stateFile: File get() = File(rootDir, "state.json")

    private val mutex = Mutex()

    private val _state = MutableStateFlow(OfflineDbState())
    val state: StateFlow<OfflineDbState> = _state.asStateFlow()

    /** Directory of the live pack (may not exist before seeding). */
    fun packDir(): File = currentDir

    /** Staging directory the updater builds into. */
    fun stagingDir(): File = stagingDir

    /**
     * Seeds the starter pack from assets on first launch and initializes the
     * native engine. Safe to call on every app open; a verified live pack is
     * left untouched. If the live pack fails verification (corruption), the
     * previous pack is restored; if that fails too, the seed is re-copied.
     */
    suspend fun ensureSeeded(): OfflineDbState = mutex.withLock {
        withContext(io) {
            runCatching {
                rootDir.mkdirs()
                val currentOk = verifyPack(currentDir) != null
                var recovered = false
                if (!currentOk) {
                    val previousOk = verifyPack(previousDir) != null
                    if (previousOk) {
                        swapIn(previousDir, keepAsPrevious = false)
                    } else {
                        seedFromAssets()
                    }
                    // Silent recovery (v2.1.2): a corrupt live pack
                    // repaired by rollback/seed never warns the user.
                    recovered = verifyPack(currentDir) != null
                }
                val manifest = verifyPack(currentDir)
                val info = if (manifest != null) initEngineLocked() else null
                val persisted = readPersistedState()
                // A verified pack clears any earlier unrecoverable
                // failure; an unverified pack keeps the persisted
                // flag (a re-download already failed before) until
                // the updater decides again.
                val unrecoverable = manifest == null && persisted.unrecoverable
                if (manifest != null && persisted.unrecoverable) {
                    writePersistedState(persisted.copy(unrecoverable = false))
                }
                _state.value = OfflineDbState(
                    ready = manifest != null,
                    pack = info,
                    lastUpdatedMs = persisted.lastUpdatedMs,
                    lastCheckedMs = persisted.lastCheckedMs,
                    updating = _state.value.updating,
                    lastError = if (manifest == null) "Offline database could not be prepared." else null,
                    recoveredSilently = recovered,
                    unrecoverable = unrecoverable,
                )
            }.onFailure { err ->
                _state.value = _state.value.copy(
                    ready = false,
                    lastError = "Offline database error: ${err.message ?: "unknown"}",
                )
            }
            _state.value
        }
    }

    /**
     * Verifies a pack directory: manifest parses, every listed file exists
     * and matches its SHA-256, and the pack is non-empty. Returns the parsed
     * manifest on success, null on any failure. Pure file logic (unit-testable
     * via [verifyPackDir]).
     */
    fun verifyPack(dir: File): OfflineManifest? = verifyPackDir(dir)

    /**
     * Atomically promotes a verified staging pack to live: current → previous,
     * staging → current, then re-initializes the engine. Returns false (and
     * leaves the live pack untouched) when staging fails verification.
     */
    suspend fun promoteStaging(nowMs: Long): Boolean = mutex.withLock {
        withContext(io) {
            val manifest = verifyPack(stagingDir) ?: run {
                stagingDir.deleteRecursively()
                return@withContext false
            }
            runCatching {
                previousDir.deleteRecursively()
                if (currentDir.exists()) {
                    check(currentDir.renameTo(previousDir)) { "could not rotate current pack" }
                }
                check(stagingDir.renameTo(currentDir)) { "could not promote staging pack" }
                val info = initEngineLocked()
                val persisted = readPersistedState()
                writePersistedState(persisted.copy(lastUpdatedMs = nowMs, unrecoverable = false))
                _state.value = _state.value.copy(
                    ready = true,
                    pack = info,
                    lastUpdatedMs = nowMs,
                    lastError = null,
                    recoveredSilently = false,
                    unrecoverable = false,
                )
                manifest.packVersion.isNotBlank()
            }.getOrElse { err ->
                // Roll back: restore previous as current if the swap broke midway.
                runCatching {
                    if (!currentDir.exists() && previousDir.exists()) {
                        previousDir.renameTo(currentDir)
                        initEngineLocked()
                    }
                }
                _state.value = _state.value.copy(
                    lastError = "Database update failed and was rolled back: ${err.message ?: "unknown"}",
                )
                false
            }
        }
    }

    /** Marks an update check as started/finished (drives the status line). */
    fun setUpdating(updating: Boolean) {
        _state.value = _state.value.copy(updating = updating)
    }

    /** Records a completed update check time (persisted across restarts). */
    suspend fun markChecked(nowMs: Long) = mutex.withLock {
        withContext(io) {
            val persisted = readPersistedState()
            writePersistedState(persisted.copy(lastCheckedMs = nowMs))
            _state.value = _state.value.copy(lastCheckedMs = nowMs)
        }
    }

    /** Content digest of the live pack (v2.1.7); "" when unknown. */
    suspend fun contentDigest(): String = withContext(io) {
        readPersistedState().contentDigest
    }

    /** Records the live pack's content digest after a promotion. */
    suspend fun saveContentDigest(digest: String) = mutex.withLock {
        withContext(io) {
            val persisted = readPersistedState()
            writePersistedState(persisted.copy(contentDigest = digest))
        }
    }

    /** Persists per-source fetch state (ETag/commit) for conditional requests. */
    suspend fun sourceState(sourceId: String): SourceFetchState = withContext(io) {
        readPersistedState().sources[sourceId] ?: SourceFetchState()
    }

    suspend fun saveSourceState(sourceId: String, fetchState: SourceFetchState) = mutex.withLock {
        withContext(io) {
            val persisted = readPersistedState()
            writePersistedState(persisted.copy(sources = persisted.sources + (sourceId to fetchState)))
        }
    }

    fun setError(message: String?) {
        _state.value = _state.value.copy(lastError = message)
    }

    /**
     * Records the integrity verdict after a re-download attempt
     * (v2.1.2): [unrecoverable] is true only when the database
     * cannot be verified AND rollback/re-download failed
     * ([DbIntegrityPolicy]). Persisted so the plain retry-update
     * warning survives restarts; cleared by any verified pack.
     */
    suspend fun setUnrecoverable(unrecoverable: Boolean) = mutex.withLock {
        withContext(io) {
            val persisted = readPersistedState()
            if (persisted.unrecoverable != unrecoverable) {
                writePersistedState(persisted.copy(unrecoverable = unrecoverable))
            }
            _state.value = _state.value.copy(unrecoverable = unrecoverable)
        }
    }

    /** Trusted-apps list facts from the live pack (v2.1.3 UI). */
    data class TrustedAppsInfo(
        /** Verified package+certificate entries; 0 when absent. */
        val entryCount: Int,
        /** List version from trusted-apps.json (e.g. "2026.12.08-1"). */
        val listVersion: String,
    )

    /**
     * Reads the live pack's trusted-apps list facts for display:
     * entry count + list version from `trusted-apps.json`, falling
     * back to the manifest's `amar-trusted` source counts (pack
     * version as the list version) when the JSON is unreadable.
     * Returns 0/"" when the pack carries no trusted list yet.
     */
    suspend fun trustedAppsInfo(): TrustedAppsInfo = withContext(io) {
        runCatching {
            val file = File(currentDir, "trusted-apps.json")
            if (file.isFile) {
                val json = JSONObject(file.readText())
                val count = json.optJSONArray("entries")?.length() ?: 0
                if (count > 0) {
                    return@withContext TrustedAppsInfo(
                        entryCount = count,
                        listVersion = json.optString("listVersion"),
                    )
                }
            }
            val manifest = verifyPack(currentDir)
            val trusted = manifest?.sources?.firstOrNull { it.id == "amar-trusted" }
            val count = trusted?.counts?.get("trusted") ?: 0
            TrustedAppsInfo(
                entryCount = count,
                listVersion = if (count > 0) manifest?.packVersion ?: "" else "",
            )
        }.getOrDefault(TrustedAppsInfo(entryCount = 0, listVersion = ""))
    }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    data class SourceFetchState(val etag: String? = null, val commit: String? = null)

    private data class PersistedState(
        val lastUpdatedMs: Long = 0L,
        val lastCheckedMs: Long = 0L,
        val sources: Map<String, SourceFetchState> = emptyMap(),
        val unrecoverable: Boolean = false,
        /** Content digest of the live pack (v2.1.7); "" = unknown. */
        val contentDigest: String = "",
    )

    private fun seedFromAssets() {
        val assetRoot = "offline-db"
        val manifestText = context.assets.open("$assetRoot/manifest.json").use { input ->
            input.readBytes().toString(Charsets.UTF_8)
        }
        val manifest = JSONObject(manifestText)
        val filesObject = manifest.optJSONObject("files")
            ?: error("starter offline pack manifest has no files")
        val names = buildList {
            add("manifest.json")
            val keys = filesObject.keys()
            while (keys.hasNext()) add(keys.next())
            // The updater reads the IANA TLD list from assets directly, but
            // keeping it beside the seeded pack makes the starter pack
            // self-contained and harmless to verification (extras ignored).
            add("iana-tlds.txt")
        }.distinct()
        check(names.size > 1) { "starter offline pack missing from assets" }
        val tmp = File(rootDir, "seed-tmp")
        tmp.deleteRecursively()
        tmp.mkdirs()
        for (name in names) {
            val assetPath = "$assetRoot/$name"
            val children = context.assets.list(assetPath)?.toList().orEmpty()
            check(children.isEmpty()) { "starter offline pack entry is not a file: $name" }
            context.assets.open(assetPath).use { input ->
                File(tmp, name).outputStream().use { output -> input.copyTo(output) }
            }
        }
        check(verifyPack(tmp) != null) { "starter offline pack failed verification" }
        currentDir.deleteRecursively()
        check(tmp.renameTo(currentDir)) { "could not install starter pack" }
        val persisted = readPersistedState()
        if (persisted.lastUpdatedMs == 0L) {
            writePersistedState(persisted.copy(lastUpdatedMs = System.currentTimeMillis()))
        }
    }

    private fun swapIn(source: File, keepAsPrevious: Boolean) {
        val backup = File(rootDir, "swap-tmp")
        backup.deleteRecursively()
        check(source.renameTo(backup)) { "swap failed" }
        currentDir.deleteRecursively()
        check(backup.renameTo(currentDir)) { "swap failed" }
        if (keepAsPrevious) previousDir.mkdirs()
    }

    /** Initializes the native engine on the live pack; returns pack info. */
    private fun initEngineLocked(): OfflinePackInfo? {
        val manifest = verifyPack(currentDir) ?: return null
        val response = runCatching { NativeBridge.nativeOfflineInit(currentDir.absolutePath) }
            .getOrElse { return manifest.toPackInfo(engineAvailable = false) }
        val json = runCatching { JSONObject(response) }.getOrNull()
            ?: return manifest.toPackInfo(engineAvailable = false)
        if (!json.optBoolean("ok", false)) return manifest.toPackInfo(engineAvailable = false)
        val counts = json.optJSONObject("counts")
        val hashTotal = counts?.let {
            it.optInt("hashesSha256") + it.optInt("hashesSha1") + it.optInt("hashesMd5")
        }?.takeIf { it > 0 } ?: manifest.countOf("hashes")
        return OfflinePackInfo(
            version = json.optString("version", manifest.packVersion),
            builtMs = json.optLong("builtMs", manifest.builtMs),
            ruleCount = counts?.optInt("rules") ?: manifest.countOf("rules"),
            hashCount = hashTotal,
            packageCount = counts?.optInt("packages") ?: manifest.countOf("packages"),
            certCount = counts?.optInt("certs") ?: manifest.countOf("certs"),
            domainCount = counts?.optInt("domains") ?: manifest.countOf("domains"),
            ipCount = counts?.optInt("ips") ?: manifest.countOf("ips"),
            engineAvailable = json.optBoolean("engineAvailable", true),
        )
    }

    private fun OfflineManifest.toPackInfo(engineAvailable: Boolean): OfflinePackInfo = OfflinePackInfo(
        version = packVersion,
        builtMs = builtMs,
        ruleCount = countOf("rules"),
        hashCount = countOf("hashes"),
        packageCount = countOf("packages"),
        certCount = countOf("certs"),
        domainCount = countOf("domains"),
        ipCount = countOf("ips"),
        engineAvailable = engineAvailable,
    )

    private fun OfflineManifest.countOf(key: String): Int =
        sources.sumOf { it.counts[key] ?: 0 }

    private fun readPersistedState(): PersistedState = runCatching {
        if (!stateFile.exists()) return PersistedState()
        val json = JSONObject(stateFile.readText())
        val sourcesJson = json.optJSONObject("sources")
        val sources = mutableMapOf<String, SourceFetchState>()
        sourcesJson?.keys()?.forEach { id ->
            val entry = sourcesJson.optJSONObject(id) ?: return@forEach
            sources[id] = SourceFetchState(
                etag = entry.optString("etag").ifBlank { null },
                commit = entry.optString("commit").ifBlank { null },
            )
        }
        PersistedState(
            lastUpdatedMs = json.optLong("lastUpdatedMs"),
            lastCheckedMs = json.optLong("lastCheckedMs"),
            sources = sources,
            unrecoverable = json.optBoolean("unrecoverable", false),
            contentDigest = json.optString("contentDigest"),
        )
    }.getOrDefault(PersistedState())

    private fun writePersistedState(state: PersistedState) {
        runCatching {
            val sourcesJson = JSONObject()
            state.sources.forEach { (id, fetch) ->
                sourcesJson.put(id, JSONObject().apply {
                    fetch.etag?.let { put("etag", it) }
                    fetch.commit?.let { put("commit", it) }
                })
            }
            val json = JSONObject().apply {
                put("lastUpdatedMs", state.lastUpdatedMs)
                put("lastCheckedMs", state.lastCheckedMs)
                put("sources", sourcesJson)
                put("unrecoverable", state.unrecoverable)
                put("contentDigest", state.contentDigest)
            }
            val tmp = File(rootDir, "state.json.tmp")
            tmp.writeText(json.toString())
            tmp.renameTo(stateFile)
        }
    }

    companion object {
        /** Required pack files (manifest itself is verified separately). */
        val REQUIRED_FILES = listOf("rules.yar", "hashes.bin", "indicators.json")

        /**
         * Pure verification of a pack directory. Returns the manifest when
         * every listed file exists with a matching SHA-256 and the pack
         * carries at least one signature; null otherwise.
         */
        fun verifyPackDir(dir: File): OfflineManifest? {
            if (!dir.isDirectory) return null
            val manifestFile = File(dir, "manifest.json")
            if (!manifestFile.isFile) return null
            val manifest = runCatching { parseManifest(manifestFile.readText()) }.getOrNull()
                ?: return null
            if (manifest.packVersion.isBlank()) return null
            for (required in REQUIRED_FILES) {
                if (required !in manifest.files) return null
            }
            for ((name, expectedSha) in manifest.files) {
                val file = File(dir, name)
                if (!file.isFile || file.length() == 0L) return null
                val actual = runCatching { ApkHashing.sha256Hex(file) }.getOrNull() ?: return null
                if (!actual.equals(expectedSha, ignoreCase = true)) return null
            }
            val total = manifest.sources.sumOf { source ->
                source.counts.values.sum()
            }
            if (total <= 0) return null
            return manifest
        }

        /** Parses manifest.json text into [OfflineManifest]; throws on bad shape. */
        fun parseManifest(text: String): OfflineManifest {
            val json = JSONObject(text)
            val sources = mutableListOf<OfflineSourceMeta>()
            val sourcesArray = json.optJSONArray("sources")
            if (sourcesArray != null) {
                for (i in 0 until sourcesArray.length()) {
                    val entry = sourcesArray.optJSONObject(i) ?: continue
                    val counts = mutableMapOf<String, Int>()
                    entry.optJSONObject("counts")?.let { countsJson ->
                        countsJson.keys().forEach { key -> counts[key] = countsJson.optInt(key) }
                    }
                    sources += OfflineSourceMeta(
                        id = entry.optString("id"),
                        name = entry.optString("name"),
                        license = entry.optString("license"),
                        commit = entry.optString("commit"),
                        fetchedMs = entry.optLong("fetchedMs"),
                        counts = counts,
                    )
                }
            }
            val files = mutableMapOf<String, String>()
            json.optJSONObject("files")?.let { filesJson ->
                filesJson.keys().forEach { key -> files[key] = filesJson.optString(key) }
            }
            return OfflineManifest(
                packVersion = json.optString("packVersion"),
                builtMs = json.optLong("builtMs"),
                sources = sources,
                files = files,
            )
        }
    }
}
