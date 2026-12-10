package com.appcontrol.pro.v2.platform

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.appcontrol.pro.v2.engine.TrustedList
import com.appcontrol.pro.v2.engine.TrustedVerdict
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Loads the curated trusted-apps list and answers trust
 * verdicts (v2.1.2 trusted-apps rule).
 *
 * Source order: the live offline DB pack's `trusted-apps.json`
 * (manifest SHA-256 verified with the pack, versioned with it,
 * refreshed by the 2×daily/on-open pack updates) → the bundled
 * asset copy (pre-seed / pack predates the file) → empty list
 * (exempts nothing). The pack file is re-read when it changes
 * (mtime+length stamp), so a pack update takes effect without
 * an app restart.
 */
object TrustedAppsStore {

    private const val PACK_FILE = "trusted-apps.json"
    private const val ASSET_PATH = "offline-db/trusted-apps.json"

    @Volatile
    private var cachedList: TrustedList = TrustedList.EMPTY

    @Volatile
    private var cachedStamp: String = ""

    /** Per-package cert cache, keyed by package + lastUpdateTime. */
    private val certCache = ConcurrentHashMap<String, Set<String>>()

    /** Hard cap for [certCache]; trims back to [CERT_CACHE_TRIM_TO]. */
    private const val CERT_CACHE_MAX_ENTRIES = 512
    private const val CERT_CACHE_TRIM_TO = 384

    /**
     * Bounds a cert cache (Worker M): drops stale entries for
     * the same package (older lastUpdateTime keys), then slice-
     * evicts arbitrary old entries until the cache is back at
     * [trimTo]. The just-written [protectedKey] always stays.
     * Pure over the map so the bound is unit-testable.
     */
    internal fun trimCertCacheEntries(
        cache: MutableMap<String, Set<String>>,
        packageName: String,
        protectedKey: String,
        maxEntries: Int = CERT_CACHE_MAX_ENTRIES,
        trimTo: Int = CERT_CACHE_TRIM_TO,
    ) {
        val stalePrefix = "$packageName@"
        cache.keys.removeAll { it.startsWith(stalePrefix) && it != protectedKey }
        if (cache.size <= maxEntries) return
        val iterator = cache.keys.iterator()
        while (cache.size > trimTo && iterator.hasNext()) {
            val key = iterator.next()
            if (key != protectedKey) iterator.remove()
        }
    }

    /** The current trusted list (pack first, bundled asset fallback). */
    fun list(context: Context): TrustedList {
        val appContext = context.applicationContext
        val packFile = File(
            File(appContext.filesDir, "offline-db/current"),
            PACK_FILE,
        )
        val stamp = if (packFile.isFile) {
            "pack:${packFile.lastModified()}:${packFile.length()}"
        } else {
            "asset"
        }
        if (stamp == cachedStamp) return cachedList
        synchronized(this) {
            if (stamp == cachedStamp) return cachedList
            val loaded = runCatching {
                val text = if (packFile.isFile) {
                    packFile.readText()
                } else {
                    appContext.assets.open(ASSET_PATH).use {
                        it.readBytes().toString(Charsets.UTF_8)
                    }
                }
                TrustedList.parse(text)
            }.getOrDefault(TrustedList.EMPTY)
            // A pack file that fails to parse must not silently
            // drop to "exempt nothing" when the bundled asset is
            // fine — but a verified pack file failing parse means
            // corruption the pack verifier already rejected, so
            // EMPTY (flag everything) is the safe outcome.
            cachedList = loaded
            cachedStamp = stamp
            return loaded
        }
    }

    /** Trust verdict for one package with already-read certs (scan path). */
    fun verdict(
        context: Context,
        packageName: String,
        certSha256s: Set<String>,
        isSystemApp: Boolean,
    ): TrustedVerdict = list(context).verdictFor(packageName, certSha256s, isSystemApp)

    /** Display name of the impersonated trusted app (spoof wording). */
    fun trustedName(context: Context, packageName: String): String? =
        list(context).entryFor(packageName)?.name

    /**
     * Trust verdict reading certs straight from PackageManager
     * (alert-boundary path, where scan signals are unavailable).
     * Unreadable certs → UNTRUSTED (never exempt on a guess).
     */
    fun verdictFromPackageManager(context: Context, packageName: String): TrustedVerdict {
        val appContext = context.applicationContext
        val list = list(appContext)
        val entry = list.entryFor(packageName)
        if (entry == null && !list.isGooglePackage(packageName)) {
            return TrustedVerdict.UNTRUSTED
        }
        val (certs, isSystem) = certsAndSystemFlag(appContext, packageName)
        return list.verdictFor(packageName, certs, isSystem)
    }

    /** Signing-cert SHA-256s (all certs incl. rotation history) + system flag. */
    private fun certsAndSystemFlag(
        context: Context,
        packageName: String,
    ): Pair<Set<String>, Boolean> = runCatching {
        val pm = context.packageManager
        val flags = PackageManager.GET_SIGNING_CERTIFICATES
        val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, flags)
        }
        val isSystem = (pi.applicationInfo?.flags
            ?: 0) and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0
        val cacheKey = "$packageName@${pi.lastUpdateTime}"
        certCache[cacheKey]?.let { return it to isSystem }
        val info = pi.signingInfo ?: return emptySet<String>() to isSystem
        val certs = buildList {
            info.apkContentsSigners?.let { addAll(it) }
            info.signingCertificateHistory?.let { addAll(it) }
        }
        val md = MessageDigest.getInstance("SHA-256")
        val digests = certs.map { sig ->
            md.digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }.toSet()
        certCache[cacheKey] = digests
        trimCertCacheEntries(certCache, packageName, cacheKey)
        digests to isSystem
    }.getOrDefault(emptySet<String>() to false)
}
