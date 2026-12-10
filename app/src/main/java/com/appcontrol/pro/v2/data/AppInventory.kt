package com.appcontrol.pro.v2.data

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.appcontrol.pro.v2.domain.AppRef
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Package inventory (contracts.md §3): the app list every v2 feature screen
 * renders. Implementations cache and invalidate on package changes.
 */
interface AppInventory {
    suspend fun listApps(): List<AppRef>

    suspend fun uidOf(pkg: String): Int? =
        listApps().firstOrNull { it.packageName == pkg }?.uid

    suspend fun labelOf(pkg: String): String? =
        listApps().firstOrNull { it.packageName == pkg }?.label

    /**
     * Context-aware verification signals per package (v2.1.3):
     * declared Android category, held roles (RoleManager + default
     * IME + contacts provider), declared hardware features. The
     * scan engine merges these into each app's
     * [com.appcontrol.pro.v2.engine.PermissionContext]. Default:
     * none gathered (purpose still classifies from scan signals).
     */
    suspend fun contextSignalsFor(
        apps: List<AppRef>,
    ): Map<String, com.appcontrol.pro.v2.engine.AppContextSignals> = emptyMap()
}

/**
 * [PackageManager]-backed inventory producing contract [AppRef]s.
 *
 * Lightweight by design (v1 audit B21): no component flags are requested;
 * launcher presence comes from one MAIN/LAUNCHER query. The cache is
 * invalidated by a runtime PACKAGE_ADDED/REMOVED/REPLACED receiver and by
 * a TTL, so feature screens never render a stale package set as truth.
 */
class PackageManagerAppInventory(private val context: Context) : AppInventory {

    private val mutex = Mutex()
    private var cache: List<AppRef>? = null
    private var cacheAtMs: Long = 0L
    private var receiverRegistered = false

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(receiverContext: Context?, intent: Intent?) {
            // Synchronous invalidation; the next listApps() rescans.
            cache = null
            cacheAtMs = 0L
            contextCache = null
            contextCacheAtMs = 0L
        }
    }

    override suspend fun listApps(): List<AppRef> = withContext(Dispatchers.IO) {
        ensureReceiverRegistered()
        mutex.withLock {
            val cached = cache
            if (cached != null && System.currentTimeMillis() - cacheAtMs < CACHE_TTL_MS) {
                return@withLock cached
            }
            val fresh = scanPackages()
            cache = fresh
            cacheAtMs = System.currentTimeMillis()
            fresh
        }
    }

    /** Single-app lookup against the (cached) inventory. */
    suspend fun appByPackage(packageName: String): AppRef? =
        listApps().firstOrNull { it.packageName == packageName }

    private var contextCache: Map<String, com.appcontrol.pro.v2.engine.AppContextSignals>? = null
    private var contextCacheAtMs: Long = 0L

    override suspend fun contextSignalsFor(
        apps: List<AppRef>,
    ): Map<String, com.appcontrol.pro.v2.engine.AppContextSignals> = withContext(Dispatchers.IO) {
        mutex.withLock {
            val cached = contextCache
            if (cached != null && System.currentTimeMillis() - contextCacheAtMs < CACHE_TTL_MS) {
                return@withLock cached
            }
            val fresh = scanContextSignals()
            contextCache = fresh
            contextCacheAtMs = System.currentTimeMillis()
            fresh
        }
    }

    private fun scanContextSignals(): Map<String, com.appcontrol.pro.v2.engine.AppContextSignals> {
        val pm = context.packageManager
        val rolesByPkg = resolveRoleHolders()
        val hintsByPkg = resolveIntentHints()
        val flags = PackageManager.GET_PROVIDERS or PackageManager.GET_CONFIGURATIONS
        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(flags)
            }
        }.getOrDefault(emptyList())
        val out = mutableMapOf<String, com.appcontrol.pro.v2.engine.AppContextSignals>()
        for (packageInfo in packages) {
            val pkg = packageInfo.packageName
            val appInfo = packageInfo.applicationInfo ?: continue
            val roles = rolesByPkg[pkg].orEmpty().toMutableSet()
            // Contacts provider: serves the com.android.contacts authority.
            if (packageInfo.providers?.any { it.authority == "com.android.contacts" } == true) {
                roles += com.appcontrol.pro.v2.engine.AppRole.CONTACTS_PROVIDER
            }
            out[pkg] = com.appcontrol.pro.v2.engine.AppContextSignals(
                androidCategory = appInfo.category,
                roles = roles,
                features = packageInfo.reqFeatures
                    ?.mapNotNull { it.name }
                    ?.toSet()
                    .orEmpty(),
                intentHints = hintsByPkg[pkg].orEmpty(),
            )
        }
        return out
    }

    /**
     * Intent-filter purpose hints (v2.1.4): packages handling
     * camera capture or image viewing. One query per contract;
     * failures degrade to no hints (purpose still classifies
     * from label/package/features).
     */
    private fun resolveIntentHints(): Map<String, Set<com.appcontrol.pro.v2.engine.IntentHint>> {
        val out = mutableMapOf<String, MutableSet<com.appcontrol.pro.v2.engine.IntentHint>>()
        fun add(intent: Intent, hint: com.appcontrol.pro.v2.engine.IntentHint) {
            runCatching {
                val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    context.packageManager.queryIntentActivities(
                        intent,
                        PackageManager.ResolveInfoFlags.of(
                            PackageManager.MATCH_ALL.toLong(),
                        ),
                    )
                } else {
                    @Suppress("DEPRECATION")
                    context.packageManager.queryIntentActivities(intent, PackageManager.MATCH_ALL)
                }
                resolved.forEach { info ->
                    info.activityInfo?.packageName?.let { pkg ->
                        out.getOrPut(pkg) { mutableSetOf() } += hint
                    }
                }
            }
        }
        add(
            Intent(android.provider.MediaStore.ACTION_IMAGE_CAPTURE),
            com.appcontrol.pro.v2.engine.IntentHint.IMAGE_CAPTURE,
        )
        add(
            Intent(android.provider.MediaStore.ACTION_VIDEO_CAPTURE),
            com.appcontrol.pro.v2.engine.IntentHint.VIDEO_CAPTURE,
        )
        add(
            Intent(Intent.ACTION_VIEW).setType("image/*"),
            com.appcontrol.pro.v2.engine.IntentHint.VIEW_IMAGE,
        )
        add(
            Intent(Intent.ACTION_GET_CONTENT).setType("image/*"),
            com.appcontrol.pro.v2.engine.IntentHint.VIEW_IMAGE,
        )
        add(
            Intent(Intent.ACTION_MAIN).addCategory("android.intent.category.APP_GALLERY"),
            com.appcontrol.pro.v2.engine.IntentHint.APP_GALLERY_CATEGORY,
        )
        return out
    }

    /**
     * Role holders via public APIs only (RoleManager.getRoleHolders
     * is a system API, unavailable to regular apps): default
     * dialer/SMS from Telecom/Telephony, browser/home/emergency
     * from default-activity resolution, assistant from
     * Settings.Secure, call screening from the single-candidate
     * CallScreeningService (no public holder getter exists; a
     * lone candidate is the holder in practice), IME from
     * Settings.Secure. Approximations only affect purpose
     * confidence, never trust verdicts.
     */
    private fun resolveRoleHolders(): Map<String, Set<com.appcontrol.pro.v2.engine.AppRole>> {
        val out = mutableMapOf<String, MutableSet<com.appcontrol.pro.v2.engine.AppRole>>()
        fun add(pkg: String?, role: com.appcontrol.pro.v2.engine.AppRole) {
            if (!pkg.isNullOrBlank()) out.getOrPut(pkg) { mutableSetOf() } += role
        }
        val pm = context.packageManager
        runCatching {
            add(
                context.getSystemService(android.telecom.TelecomManager::class.java)
                    ?.defaultDialerPackage,
                com.appcontrol.pro.v2.engine.AppRole.DIALER,
            )
        }
        runCatching {
            add(
                android.provider.Telephony.Sms.getDefaultSmsPackage(context),
                com.appcontrol.pro.v2.engine.AppRole.SMS,
            )
        }
        runCatching {
            val browser = pm.resolveActivity(
                android.content.Intent(
                    android.content.Intent.ACTION_VIEW,
                    android.net.Uri.parse("https://example.com"),
                ).addCategory(android.content.Intent.CATEGORY_BROWSABLE),
                PackageManager.MATCH_DEFAULT_ONLY,
            )?.activityInfo?.packageName
            add(browser, com.appcontrol.pro.v2.engine.AppRole.BROWSER)
        }
        runCatching {
            val home = pm.resolveActivity(
                android.content.Intent(android.content.Intent.ACTION_MAIN)
                    .addCategory(android.content.Intent.CATEGORY_HOME),
                PackageManager.MATCH_DEFAULT_ONLY,
            )?.activityInfo?.packageName
            add(home, com.appcontrol.pro.v2.engine.AppRole.HOME_LAUNCHER)
        }
        runCatching {
            val emergency = pm.resolveActivity(
                android.content.Intent("android.intent.action.CALL_EMERGENCY"),
                PackageManager.MATCH_DEFAULT_ONLY,
            )?.activityInfo?.packageName
            add(emergency, com.appcontrol.pro.v2.engine.AppRole.EMERGENCY)
        }
        runCatching {
            val candidates = pm.queryIntentServices(
                android.content.Intent("android.telecom.CallScreeningService"),
                0,
            ).mapNotNull { it.serviceInfo?.packageName }.distinct()
            if (candidates.size == 1) {
                add(candidates.single(), com.appcontrol.pro.v2.engine.AppRole.CALL_SCREENING)
            }
        }
        runCatching {
            val assistant = android.provider.Settings.Secure.getString(
                context.contentResolver,
                "assistant",
            ) ?: android.provider.Settings.Secure.getString(
                context.contentResolver,
                "voice_interaction_service",
            )
            add(assistant?.substringBefore('/'), com.appcontrol.pro.v2.engine.AppRole.ASSISTANT)
        }
        runCatching {
            val ime = android.provider.Settings.Secure.getString(
                context.contentResolver,
                android.provider.Settings.Secure.DEFAULT_INPUT_METHOD,
            )
            add(ime?.substringBefore('/'), com.appcontrol.pro.v2.engine.AppRole.IME)
        }
        return out
    }

    /** Drops the cache so the next [listApps] rescans immediately. */
    fun invalidate() {
        cache = null
        cacheAtMs = 0L
        contextCache = null
        contextCacheAtMs = 0L
    }

    /** Unregisters the package-change receiver. Call when the owner goes away. */
    fun dispose() {
        if (receiverRegistered) {
            runCatching { context.unregisterReceiver(packageReceiver) }
            receiverRegistered = false
        }
    }

    private fun ensureReceiverRegistered() {
        if (receiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        runCatching {
            ContextCompat.registerReceiver(
                context,
                packageReceiver,
                filter,
                ContextCompat.RECEIVER_EXPORTED,
            )
            receiverRegistered = true
        }
    }

    private fun scanPackages(): List<AppRef> {
        val pm = context.packageManager
        val launcherPackages = resolveLauncherPackages(pm)
        val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(0)
        }
        return packages.mapNotNull { packageInfo ->
            val appInfo = packageInfo.applicationInfo ?: return@mapNotNull null
            val pkg = packageInfo.packageName
            AppRef(
                packageName = pkg,
                label = runCatching { pm.getApplicationLabel(appInfo).toString() }
                    .getOrDefault(pkg),
                uid = appInfo.uid,
                isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                versionCode = packageInfo.longVersionCode,
                installer = runCatching { pm.getInstallSourceInfo(pkg).installingPackageName }
                    .getOrNull(),
                firstInstallMs = packageInfo.firstInstallTime,
                lastUpdateMs = packageInfo.lastUpdateTime,
                hasLauncher = pkg in launcherPackages,
            )
        }.sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.label })
    }

    private fun resolveLauncherPackages(pm: PackageManager): Set<String> {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        return runCatching {
            pm.queryIntentActivities(intent, 0)
                .mapNotNull { it.activityInfo?.packageName }
                .toSet()
        }.getOrDefault(emptySet())
    }

    companion object {
        private const val CACHE_TTL_MS = 5L * 60 * 1000
    }
}
