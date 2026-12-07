package `in`.amar.security
import android.annotation.SuppressLint
import android.content.*
import android.os.Build
import kotlinx.coroutines.*
internal object SmartScanEvents{
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
    private var registered=false
    @SuppressLint("UnspecifiedRegisterReceiverFlag")
    @Synchronized fun register(context:Context){
        if(registered)return
        val c=context.applicationContext
        val filter=IntentFilter().apply{addAction(Intent.ACTION_PACKAGE_ADDED);addAction(Intent.ACTION_PACKAGE_REPLACED);addDataScheme("package")}
        val receiver=object:BroadcastReceiver(){
            override fun onReceive(context:Context,intent:Intent){
                if(intent.action !in setOf(Intent.ACTION_PACKAGE_ADDED,Intent.ACTION_PACKAGE_REPLACED))return
                val pkg=intent.data?.schemeSpecificPart?:return
                if(pkg==c.packageName)return
                val pending=goAsync()
                scope.launch{try{SimpleSchedule.requestPackage(c,pkg,install=true)}finally{pending.finish()}}
            }
        }
        registered=runCatching{
            if(Build.VERSION.SDK_INT>=33)c.registerReceiver(receiver,filter,Context.RECEIVER_NOT_EXPORTED)
            else c.registerReceiver(receiver,filter)
            true
        }.getOrDefault(false)
    }
    fun notificationAnomaly(context:Context,pkg:String){scope.launch{SimpleSchedule.requestPackage(context.applicationContext,pkg)}}
}
