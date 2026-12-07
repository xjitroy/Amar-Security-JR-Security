package `in`.amar.security

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import kotlinx.coroutines.*

private const val IOC_UPDATE_JOB=62043
internal object IocUpdates{
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
    private var foreground:Job?=null
    @Synchronized fun appOpened(context:Context){
        val c=context.applicationContext
        if(foreground?.isActive==true)return
        foreground=scope.launch{
            OfflineIocDatabase.recordSchedule(c,ensureDaily(c))
            try{if(OfflineIocDatabase.refresh(c))SimpleSchedule.requestEvent(c)}catch(e:CancellationException){throw e}catch(_:Exception){}
        }
    }
    private fun ensureDaily(c:Context):Boolean{
        val js=c.getSystemService(JobScheduler::class.java)?:return false
        if(js.getPendingJob(IOC_UPDATE_JOB)!=null)return true
        val info=JobInfo.Builder(IOC_UPDATE_JOB,ComponentName(c,IocUpdateJob::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true)
            .setPeriodic(86400000L).setRequiresBatteryNotLow(true).setRequiresStorageNotLow(true).build()
        return runCatching{js.schedule(info)}.getOrNull()==JobScheduler.RESULT_SUCCESS
    }
}
class IocUpdateJob:JobService(){
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.Main.immediate)
    private var active:Job?=null
    override fun onStartJob(params:JobParameters):Boolean{
        if(active?.isActive==true)return false
        val job=scope.launch(start=CoroutineStart.LAZY){
            try{if(OfflineIocDatabase.refresh(applicationContext))SimpleSchedule.requestEvent(applicationContext)}
            catch(e:CancellationException){throw e}
            catch(_:Exception){}
            finally{if(active===coroutineContext[Job]){active=null;if(isActive)jobFinished(params,false)}}
        }
        active=job;job.start();return true
    }
    override fun onStopJob(params:JobParameters):Boolean{active?.cancel();active=null;return true}
    override fun onDestroy(){scope.cancel();super.onDestroy()}
}
