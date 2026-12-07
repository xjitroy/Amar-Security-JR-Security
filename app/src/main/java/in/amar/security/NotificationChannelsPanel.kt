package `in`.amar.security

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable internal fun NotificationChannelsPanel(app:AppEntry){
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    var channels by remember{mutableStateOf<List<String>>(emptyList())}
    var summary by remember{mutableStateOf("Refresh observed evidence")}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    @Suppress("DEPRECATION")
    fun validIdentity():Boolean=runCatching{
        val p=context.packageManager.getPackageInfo(app.packageName,android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
        app.signatureSha256!=null&&p.applicationInfo?.uid==app.uid&&p.lastUpdateTime==app.lastUpdated&&signingDigest(p)==app.signatureSha256
    }.getOrDefault(false)
    Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
        Text("Notification channels & frequency",style=MaterialTheme.typography.titleMedium)
        Text("Only observed package events and channel identifiers, in memory since connection or midnight. Updates may count twice. This is not a complete channel inventory, spam classifier or delivery guarantee.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy,onClick={
            busy=true
            scope.launch{
                try{
                    if(!withContext(Dispatchers.IO){validIdentity()}){channels=emptyList();summary="App identity changed";return@launch}
                    val data=NotificationEvidence.snapshot()
                    if(!NotificationEvidence.accessGranted(context)||!data.active){
                        channels=emptyList();summary="Notification access not connected"
                    }else if(data.beganAt==null||data.beganAt<app.lastUpdated){
                        channels=emptyList();summary="Observation window predates app identity; reconnect listener to reset"
                    }else{
                        channels=NotificationEvidence.channelsFor(app.packageName)
                        val count=data.counts[app.packageName] ?: 0L
                        val minutes=(System.currentTimeMillis()-data.beganAt)/60000.0
                        summary=if(minutes<10)"$count observed events · at least 10 minutes needed for rate"
                        else{
                            val rate=count/minutes
                            "$count observed events · "+java.text.NumberFormat.getNumberInstance().apply{maximumFractionDigits=1}.format(rate)+" per minute"+if(rate>=5)" · high observed frequency (review, not spam proof)" else ""
                        }
                    }
                }finally{busy=false}
            }
        }){Text("Refresh channels and frequency")}
        Text(summary,style=MaterialTheme.typography.bodySmall)
        for((i,channel) in channels.withIndex()){
            OutlinedButton(enabled=!busy,onClick={
                busy=true
                scope.launch{
                    try{
                        if(!withContext(Dispatchers.IO){validIdentity()})message="App identity changed"
                        else runCatching{context.startActivity(Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                            .putExtra(Settings.EXTRA_APP_PACKAGE,app.packageName).putExtra(Settings.EXTRA_CHANNEL_ID,channel))}
                            .onFailure{message="Channel settings unavailable"}
                    }finally{busy=false}
                }
            }){Text("Review observed channel ${i+1}")}
        }
        TextButton(onClick={if(!openAppSettings(context,app,true))message="Notification settings unavailable"}){Text("All notification settings")}
        if(message.isNotBlank())Text(message)
    }
}
