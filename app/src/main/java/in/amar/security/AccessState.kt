package `in`.amar.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal data class AccessState(val usage:Boolean,val listener:Boolean,val alerts:Boolean)
internal fun readAccessState(c:Context)=AccessState(usageAccessGranted(c),NotificationEvidence.accessGranted(c),
    Build.VERSION.SDK_INT<33||c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)==PackageManager.PERMISSION_GRANTED)
@Composable internal fun rememberAccessState(refresh:Int):AccessState?{
    val c=LocalContext.current
    var state by remember(c,refresh){mutableStateOf<AccessState?>(null)}
    LaunchedEffect(refresh){state=withContext(Dispatchers.IO){readAccessState(c)}}
    return state
}
