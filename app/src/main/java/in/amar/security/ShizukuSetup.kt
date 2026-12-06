package `in`.amar.security

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import rikka.shizuku.Shizuku

internal enum class ShizukuState { MISSING, STOPPED, CONSENT, READY, UNKNOWN }

internal object ShizukuSetup {
    const val PACKAGE = "moe.shizuku.privileged.api"
    private const val STORE = "https://play.google.com/store/apps/details?id=" + PACKAGE
    private const val GUIDE = "https://shizuku.rikka.app/guide/setup.html"

    @Suppress("DEPRECATION")
    fun state(context: Context): ShizukuState {
        return try {
            if (Shizuku.pingBinder()) {
                if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED)
                    ShizukuState.READY else ShizukuState.CONSENT
            } else {
                context.packageManager.getPackageInfo(PACKAGE, 0)
                ShizukuState.STOPPED
            }
        } catch (_: PackageManager.NameNotFoundException) {
            ShizukuState.MISSING
        } catch (_: Exception) {
            ShizukuState.UNKNOWN
        }
    }

    fun download(context: Context): Boolean {
        // Official Play Store first. HTTPS fallback never downloads an APK from an unknown source.
        val play = Intent(Intent.ACTION_VIEW, Uri.parse(STORE)).setPackage("com.android.vending")
        return launch(context, play) || launch(context, Intent(Intent.ACTION_VIEW, Uri.parse(STORE)))
    }

    fun open(context: Context): Boolean {
        val app = runCatching { context.packageManager.getLaunchIntentForPackage(PACKAGE) }.getOrNull()
        return (app != null && launch(context, app)) || guide(context)
    }

    fun guide(context: Context): Boolean =
        launch(context, Intent(Intent.ACTION_VIEW, Uri.parse(GUIDE)))

    private fun launch(context: Context, intent: Intent): Boolean = runCatching {
        context.startActivity(intent)
        true
    }.getOrDefault(false)
}

@Composable
internal fun ShizukuSetupCard(
    state: ShizukuState,
    onAction: () -> Unit,
    onHelp: () -> Unit,
    modifier: Modifier = Modifier
) {
    val detail = when (state) {
        ShizukuState.MISSING -> "Install to enable advanced controls"
        ShizukuState.STOPPED -> "Installed · start Shizuku"
        ShizukuState.CONSENT -> "Permission required"
        ShizukuState.READY -> "Authorized · control support varies"
        ShizukuState.UNKNOWN -> "Connection unavailable"
    }
    val button = when (state) {
        ShizukuState.MISSING -> "Download"
        ShizukuState.STOPPED -> "Open"
        ShizukuState.CONSENT -> "Authorize"
        ShizukuState.READY -> "Manage"
        ShizukuState.UNKNOWN -> "Setup"
    }
    Surface(
        modifier = modifier.fillMaxWidth().animateContentSize(tween(180)),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Row(Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(Modifier.weight(1f)) {
                Text("Shizuku", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Text(detail, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (state == ShizukuState.STOPPED || state == ShizukuState.UNKNOWN)
                    TextButton(onClick = onHelp) { Text("Setup guide") }
            }
            Button(onClick = onAction, contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)) {
                Text(button)
            }
        }
    }
}
