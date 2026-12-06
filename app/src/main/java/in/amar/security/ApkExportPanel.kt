package `in`.amar.security

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun ApkExportPanel(app:AppEntry) {
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    var pending by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf(false) }
    var job by remember { mutableStateOf<Job?>(null) }
    var status by remember { mutableStateOf("") }
    val launcher=rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { uri ->
        pending=false
        if(uri!=null) {
            status="Exporting installed APK files…"
            job=scope.launch {
                try {
                    val result=withContext(Dispatchers.IO) { exportInstalledApks(context,app,uri) }
                    status="Exported ${result.files} APK file(s) · ${android.text.format.Formatter.formatFileSize(context,result.bytes)}"
                } catch(e:kotlinx.coroutines.CancellationException) {
                    status="Export canceled. The selected document may contain incomplete data."
                    throw e
                } catch(_:Exception) {
                    status="Export failed. The selected document may contain incomplete data."
                } finally {job=null}
            }
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(4.dp)) {
        OutlinedButton(enabled=app.signatureSha256!=null && !pending && job==null,onClick={confirm=true}) {Text("Export installed APKs")}
        if(job!=null) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
            TextButton(onClick={job?.cancel()}) {Text("Cancel export")}
        }
        if(status.isNotBlank()) Text(status,style=MaterialTheme.typography.bodySmall)
    }
    if(confirm) AlertDialog(onDismissRequest={confirm=false},title={Text("Export APK archive?")},
        text={Text("Save readable base and split APKs with SHA-256 hashes. Private app data is not included. This is not a full backup or install guarantee.")},
        confirmButton={TextButton(onClick={confirm=false;pending=true;launcher.launch(app.packageName+".zip")}) {Text("Choose destination")}},
        dismissButton={TextButton(onClick={confirm=false}) {Text("Cancel")}})
}
