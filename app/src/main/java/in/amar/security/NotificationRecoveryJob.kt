package `in`.amar.security

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import kotlinx.coroutines.*

class NotificationRecoveryJob:JobService(){
    companion object{
        private const val ID=7303
        internal fun ensureScheduled(c:Context):Boolean=runCatching{
            val scheduler=c.getSystemService(JobScheduler::class.java) ?: return@runCatching false
            if(scheduler.getPendingJob(ID)!=null)return@runCatching true
            val info=JobInfo.Builder(ID,ComponentName(c,NotificationRecoveryJob::class.java))
                .setPeriodic(15*60*1000L).setPersisted(true).build()
            scheduler.schedule(info)==JobScheduler.RESULT_SUCCESS
        }.getOrDefault(false)
        internal fun cancel(c:Context){c.getSystemService(JobScheduler::class.java)?.cancel(ID)}
    }
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.Main.immediate)
    private var task:Job?=null
    override fun onStartJob(params:JobParameters):Boolean{
        task?.cancel()
        task=scope.launch{
            try{NotificationChangeStore(applicationContext).reconcileExpired()}
            catch(e:CancellationException){throw e}
            catch(_:Exception){}
            jobFinished(params,false)
        }
        return true
    }
    override fun onStopJob(params:JobParameters):Boolean{task?.cancel();task=null;return false}
    override fun onDestroy(){scope.cancel();super.onDestroy()}
}
