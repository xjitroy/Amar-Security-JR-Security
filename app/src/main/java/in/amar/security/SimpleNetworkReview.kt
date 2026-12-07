package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch

@Composable internal fun SimpleNetworkReview(apps:List<AppEntry>?){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    var busy by remember{mutableStateOf(false)}
    var totals by remember{mutableStateOf<Map<Int,Long>?>(null)}
    var attempted by remember{mutableStateOf(false)}
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Background network review · 24 h",style=MaterialTheme.typography.titleMedium)
        Text("Read-only OS data, not live server or country evidence. Shared or recently changed identities excluded.",style=MaterialTheme.typography.bodySmall)
        MotionOutlinedButton(enabled=!busy&&apps!=null,onClick={
            val snapshot=apps ?: return@MotionOutlinedButton
            busy=true;attempted=true;totals=null
            scope.launch{
                try{totals=withContext(Dispatchers.IO){if(readUsageEvidence(c).accessGranted)dataReview(c,snapshot,System.currentTimeMillis())else null}}
                finally{busy=false}
            }
        },modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text("Check usage")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(attempted&&!busy&&totals==null)Text("Usage access or compatible statistics unavailable.")
        totals?.let{observed->
            val top=apps.orEmpty().filter{it.uniqueUid&&it.uid in observed}.sortedByDescending{observed[it.uid]}.take(20)
            if(top.isEmpty())Text("No compatible app-attributed background-state records.")
            for(a in top){Text(a.label+" · "+android.text.format.Formatter.formatFileSize(c,observed[a.uid]?:0))}
        }
    }
}
