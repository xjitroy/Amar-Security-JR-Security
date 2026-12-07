package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun SystemReviewPanel(app:AppEntry){
    if(!app.system)return
    val context=LocalContext.current
    val store=remember(context){SystemReviewStore(context)}
    val scope=rememberCoroutineScope()
    var busy by remember{mutableStateOf(false)}
    var evidence by remember{mutableStateOf<SystemReview?>(null)}
    var approved by remember{mutableStateOf(store.approved(app))}
    var confirmation by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
        Text("Non-essential system app review",style=MaterialTheme.typography.titleMedium)
        Text("A system flag alone does not prove criticality. Review roles, signing, UID, exemptions, manifest dependencies and shared libraries. OEM capability remains unverified. A separately confirmed debug-only qualification trial may be available; production system writes remain disabled.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy,onClick={
            busy=true
            scope.launch{
                try{evidence=withContext(Dispatchers.IO){reviewSystemApp(context,app.packageName,app.uid,app.signatureSha256,app.lastUpdated)}}
                finally{busy=false}
            }
        }){Text("Check dependency evidence")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        evidence?.let{r->
            Text(if(r.candidate)"Candidate for further review" else "Protected, unsupported or unknown")
            r.reasons.forEach{Text(it,style=MaterialTheme.typography.bodySmall)}
            if(r.candidate&&!approved)OutlinedButton(enabled=!busy,onClick={confirmation=true}){Text("Approve for future review")}
        }
        if(approved){
            Text("Identity-bound review intent recorded; no system setting has been changed.")
            TextButton(enabled=!busy,onClick={
                scope.launch{
                    approved=!withContext(Dispatchers.IO){store.set(app,false)}
                    message=if(approved)"Could not remove approval" else "Review intent removed"
                }
            }){Text("Remove approval")}
        }
        TextButton(onClick={if(!openAppSettings(context,app,false))message="Native settings unavailable"}){Text("Open native app settings")}
        if(message.isNotBlank())Text(message)
    }
    if(confirmation)AlertDialog(onDismissRequest={confirmation=false},title={Text("Approve for non-essential system review?")},
        text={Text("This saves your intent for this exact installed identity. It is not permission to bypass protected roles or OEM capability checks, and makes no Android setting change.")},
        confirmButton={TextButton(onClick={
            confirmation=false
            scope.launch{
                busy=true
                try{
                    val ok=withContext(Dispatchers.IO){
                        val fresh=reviewSystemApp(context,app.packageName,app.uid,app.signatureSha256,app.lastUpdated)
                        fresh.candidate&&store.set(app,true)
                    }
                    approved=ok;message=if(ok)"Review intent saved" else "Candidate no longer eligible"
                }finally{busy=false}
            }
        }){Text("Approve")}},
        dismissButton={TextButton(onClick={confirmation=false}){Text("Cancel")}})
}
