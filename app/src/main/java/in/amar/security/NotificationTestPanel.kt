package `in`.amar.security

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import java.util.UUID

internal object SelfNotificationTest {
    const val ID=7328
    private var tag:String?=null
    private var observed=false
    @Synchronized fun begin():String{
        observed=false
        return UUID.randomUUID().toString().also{tag=it}
    }
    @Synchronized fun observe(id:Int,value:String?){
        if(id==ID&&value!=null&&value==tag)observed=true
    }
    @Synchronized fun status(value:String):Boolean=tag==value&&observed
    @Synchronized fun clear(value:String){if(tag==value){tag=null;observed=false}}
}

@Composable internal fun NotificationTestPanel(){
    val c=LocalContext.current
    val manager=c.getSystemService(NotificationManager::class.java)
    var tag by remember{mutableStateOf<String?>(null)}
    var result by remember{mutableStateOf("No test sent in this screen")}
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()){
        result=if(it)"Permission granted. Tap Send test to continue." else "Notification permission denied."
    }
    fun refresh(){
        val t=tag ?: return
        result=runCatching{
            val active=manager?.activeNotifications?.any{it.id==SelfNotificationTest.ID&&it.tag==t}
            val callback=SelfNotificationTest.status(t)
            "Active in Android: "+when(active){true->"yes";false->"not currently";null->"unavailable"}+
                " · Listener callback: "+if(callback)"observed" else "not observed"
        }.getOrDefault("Test evidence unavailable")
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Notification delivery test",style=MaterialTheme.typography.titleMedium)
        Text("Posts one visible test from Amar Security only. Active-list or listener evidence is not proof that another app's message was delivered or that you heard a sound.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(onClick={
            if(Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED){
                permission.launch(Manifest.permission.POST_NOTIFICATIONS)
            }else if(manager==null||!manager.areNotificationsEnabled()){
                result="Own-app notifications are unavailable or disabled."
            }else runCatching{
                tag?.let{manager.cancel(it,SelfNotificationTest.ID);SelfNotificationTest.clear(it)}
                val t=SelfNotificationTest.begin()
                tag=t
                val channel="explicit_delivery_test"
                manager.createNotificationChannel(NotificationChannel(channel,"Delivery test",NotificationManager.IMPORTANCE_DEFAULT))
                manager.notify(t,SelfNotificationTest.ID,Notification.Builder(c,channel)
                    .setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle("Amar Security test")
                    .setContentText("User-requested local notification test").setAutoCancel(true).setTimeoutAfter(120000L).build())
                refresh()
            }.onFailure{result="Test notification could not be posted"}
        }){Text("Send test")}
        OutlinedButton(enabled=tag!=null,onClick={refresh()}){Text("Refresh actual result")}
        TextButton(enabled=tag!=null,onClick={
            tag?.let{manager?.cancel(it,SelfNotificationTest.ID);SelfNotificationTest.clear(it)}
            tag=null;result="Test cleared"
        }){Text("Clear test")}
        Text(result,style=MaterialTheme.typography.bodySmall)
    }
}
