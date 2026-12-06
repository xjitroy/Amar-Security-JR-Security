package `in`.amar.security

import android.content.Context
import android.content.pm.ComponentInfo
import android.content.pm.PackageManager
import java.io.File

internal data class ComponentEvidence(
    val kind: String,
    val name: String,
    val exported: Boolean,
    val enabled: Boolean,
    val declaredPermission: String?
)
internal data class AppInspection(
    val apkBytes: Long?,
    val splitCount: Int?,
    val components: List<ComponentEvidence>?,
    val failure: String? = null
)

@Suppress("DEPRECATION")
internal fun inspectApp(context: Context, packageName: String): AppInspection {
    return try {
        val flags = PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS or
            PackageManager.MATCH_DISABLED_COMPONENTS
        val info = context.packageManager.getPackageInfo(packageName, flags)
        val app = info.applicationInfo
        val paths = app?.let { listOf(it.sourceDir) + it.splitSourceDirs.orEmpty() }
            ?.filterNotNull()?.distinct()
        val bytes = paths?.takeIf { it.isNotEmpty() }?.let { sources ->
            val lengths = sources.map { path ->
                runCatching { File(path).takeIf { it.isFile && it.canRead() }?.length() }.getOrNull()
            }
            if (lengths.any { it == null }) null else lengths.filterNotNull().fold(0L) { acc, size ->
                Math.addExact(acc, size)
            }
        }
        fun row(kind: String, c: ComponentInfo, permission: String?) =
            ComponentEvidence(kind, c.name, c.exported, c.enabled, permission)
        val components = buildList {
            info.activities.orEmpty().forEach { add(row("Activity", it, it.permission)) }
            info.services.orEmpty().forEach { add(row("Service", it, it.permission)) }
            info.receivers.orEmpty().forEach { add(row("Receiver", it, it.permission)) }
            info.providers.orEmpty().forEach {
                add(row("Provider", it, listOfNotNull(it.readPermission, it.writePermission).distinct().joinToString(" / ").ifBlank { null }))
            }
        }.sortedWith(compareBy<ComponentEvidence> { it.kind }.thenBy { it.name })
        AppInspection(bytes, app?.splitSourceDirs?.size ?: if (app != null) 0 else null, components)
    } catch (_: PackageManager.NameNotFoundException) {
        AppInspection(null, null, null, "App no longer visible or installed")
    } catch (_: Exception) {
        AppInspection(null, null, null, "Inspection unavailable")
    }
}
