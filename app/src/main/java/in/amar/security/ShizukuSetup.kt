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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.platform.LocalDensity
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
        ShizukuState.MISSING -> stringResource(R.string.exp_shizuku_missing)
        ShizukuState.STOPPED -> stringResource(R.string.exp_shizuku_stopped)
        ShizukuState.CONSENT -> stringResource(R.string.exp_shizuku_consent)
        ShizukuState.READY -> stringResource(R.string.exp_shizuku_ready)
        ShizukuState.UNKNOWN -> stringResource(R.string.exp_shizuku_unknown)
    }
    val button = when (state) {
        ShizukuState.MISSING -> stringResource(R.string.exp_download)
        ShizukuState.STOPPED -> stringResource(R.string.exp_open)
        ShizukuState.CONSENT -> stringResource(R.string.exp_authorize)
        ShizukuState.READY -> stringResource(R.string.exp_manage)
        ShizukuState.UNKNOWN -> stringResource(R.string.exp_setup)
    }
    Surface(
        modifier = modifier.fillMaxWidth().then(if(android.animation.ValueAnimator.areAnimatorsEnabled()) Modifier.animateContentSize(tween(180)) else Modifier),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        val compact=LocalDensity.current.fontScale>1.35f
        val info: @Composable ()->Unit = {
            Text("Shizuku", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            Text(detail, style = MaterialTheme.typography.bodySmall,color = MaterialTheme.colorScheme.onSurfaceVariant)
            if(state==ShizukuState.STOPPED||state==ShizukuState.UNKNOWN)
                TextButton(onClick=onHelp,modifier=Modifier.heightIn(min=48.dp)){Text(stringResource(R.string.exp_setup_guide))}
        }
        val action: @Composable ()->Unit = {
            Button(onClick=onAction,modifier=Modifier.heightIn(min=48.dp),contentPadding=PaddingValues(horizontal=12.dp,vertical=8.dp)){Text(button)}
        }
        if(compact) Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){info();action()}
        else Row(Modifier.padding(horizontal=12.dp,vertical=6.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(8.dp)){
            Column(Modifier.weight(1f)){info()}
            action()
        }
    }
}
