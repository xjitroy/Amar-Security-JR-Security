package `in`.amar.security

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Calendar
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.atomic.AtomicBoolean

internal object PowerHistory {
    private const val JOB_ID=7301
    private const val PERIOD=30*60*1000L
    private const val RETENTION=7*24*60*60*1000L
    private const val MAX=336
    private val lock=Any()
    private fun file(c:Context)=AtomicFile(File(c.noBackupFilesDir,"power-history-v1.json"))
    private fun prefs(c:Context)=c.getSharedPreferences("power-history-settings",Context.MODE_PRIVATE)
    private fun scheduler(c:Context)=c.getSystemService(JobScheduler::class.java)
    fun enabled(c:Context)=prefs(c).getBoolean("enabled",false) && runCatching{scheduler(c)?.getPendingJob(JOB_ID)!=null}.getOrDefault(false)

    fun setEnabled(c:Context,value:Boolean):Boolean=synchronized(lock){
        val js=scheduler(c) ?: return@synchronized false
        if(!value){
            check(prefs(c).edit().putBoolean("enabled",false).commit())
            js.cancel(JOB_ID)
            return@synchronized true
        }
        if(!prefs(c).edit().putBoolean("enabled",true).commit())return@synchronized false
        val info=JobInfo.Builder(JOB_ID,ComponentName(c,PowerSampleJob::class.java)).setPeriodic(PERIOD)
            .setRequiresStorageNotLow(true).build()
        val success=runCatching{js.schedule(info)==JobScheduler.RESULT_SUCCESS}.getOrDefault(false)
        if(!success)prefs(c).edit().putBoolean("enabled",false).commit()
        success
    }

    private fun readLocked(c:Context):List<JSONObject>{
        val f=file(c)
        val data=try{
            f.openRead().use{input->
                val bytes=ByteArray(1024*1024+1)
                var n=0
                while(n<bytes.size){
                    val count=input.read(bytes,n,bytes.size-n)
                    if(count<0)break
                    n+=count
                }
                check(n<bytes.size){"History too large"}
                String(bytes,0,n,Charsets.UTF_8)
            }
        }catch(e:java.io.FileNotFoundException){
            if(f.baseFile.exists()||File(f.baseFile.path+".bak").exists()||File(f.baseFile.path+".new").exists())throw e
            return emptyList()
        }
        val a=JSONArray(data)
        check(a.length()<=MAX)
        return (0 until a.length()).map{a.getJSONObject(it)}
    }
    fun read(c:Context):List<JSONObject> = synchronized(lock){readLocked(c)}
    fun clear(c:Context){synchronized(lock){file(c).delete()}}

    private fun sample(c:Context):JSONObject? {
        val b=c.registerReceiver(null,IntentFilter(Intent.ACTION_BATTERY_CHANGED)) ?: return null
        val level=b.getIntExtra(BatteryManager.EXTRA_LEVEL,-1)
        val scale=b.getIntExtra(BatteryManager.EXTRA_SCALE,-1)
        if(level<0||scale<=0||level>scale)return null
        val status=b.getIntExtra(BatteryManager.EXTRA_STATUS,-1)
        val plugged=b.getIntExtra(BatteryManager.EXTRA_PLUGGED,-1)
        if(plugged<0||status<0)return null
        val power=c.getSystemService(PowerManager::class.java)
        val bm=c.getSystemService(BatteryManager::class.java)
        val charge=runCatching{bm?.getLongProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER)?.takeIf{it>=0}}.getOrNull()
        val boot=runCatching{Settings.Global.getInt(c.contentResolver,Settings.Global.BOOT_COUNT)}.getOrNull()
        return JSONObject().put("wall_ms",System.currentTimeMillis()).put("elapsed_ms",SystemClock.elapsedRealtime())
            .put("boot",boot ?: JSONObject.NULL).put("level",(level.toLong()*100/scale).toInt())
            .put("charging",status==BatteryManager.BATTERY_STATUS_CHARGING).put("plugged",plugged!=0)
            .put("interactive",power?.isInteractive ?: JSONObject.NULL)
            .put("thermal",power?.currentThermalStatus ?: JSONObject.NULL)
            .put("temperature_tenths",b.getIntExtra(BatteryManager.EXTRA_TEMPERATURE,Int.MIN_VALUE).takeUnless{it==Int.MIN_VALUE} ?: JSONObject.NULL)
            .put("charge_uah",charge ?: JSONObject.NULL)
            .put("hour",Calendar.getInstance().get(Calendar.HOUR_OF_DAY)).put("power_save",power?.isPowerSaveMode ?: JSONObject.NULL)
    }
    fun capture(c:Context,scheduled:Boolean=false,canceled:()->Boolean={false}):String=synchronized(lock){
        if(canceled()||(scheduled&&!prefs(c).getBoolean("enabled",false)))return@synchronized "Sampling canceled"
        val now=sample(c) ?: return@synchronized "Battery evidence unavailable"
        val old=readLocked(c)
        val prior=old.lastOrNull()
        if(NativeCore.analyzePower(now.toString(),prior?.toString())==null)return@synchronized "Native sample validation failed"
        if(prior!=null&&prior.optLong("boot",-1)==now.optLong("boot",-2)&&
            now.optLong("elapsed_ms")-prior.optLong("elapsed_ms") in 0 until 60_000L)return@synchronized "A recent sample already exists"
        val wall=now.getLong("wall_ms")
        val kept=(old.filter{it.optLong("wall_ms") in (wall-RETENTION)..wall}+now).takeLast(MAX)
        val bytes=JSONArray(kept).toString().toByteArray(Charsets.UTF_8)
        check(bytes.size<=1024*1024)
        if(canceled()||(scheduled&&!prefs(c).getBoolean("enabled",false)))return@synchronized "Sampling canceled"
        val f=file(c)
        val output=f.startWrite()
        try{output.write(bytes);f.finishWrite(output)}catch(e:Exception){f.failWrite(output);throw e}
        val outcome=runCatching{AdvisoryAutomation.evaluate(c,now)}.getOrDefault("Rule evidence unavailable")
        "Battery sample saved · advisory: $outcome"
    }
}

class PowerSampleJob:JobService(){
    private val executor=Executors.newSingleThreadExecutor()
    private var task:Future<*>?=null
    private var canceled:AtomicBoolean?=null
    override fun onStartJob(params:JobParameters):Boolean{
        val flag=AtomicBoolean(false)
        canceled=flag
        task=executor.submit{
            try{PowerHistory.capture(applicationContext,true){flag.get()||Thread.currentThread().isInterrupted}}
            catch(_:Exception){}
            android.os.Handler(mainLooper).post{if(!flag.get())jobFinished(params,false)}
        }
        return true
    }
    override fun onStopJob(params:JobParameters):Boolean{
        canceled?.set(true);task?.cancel(true)
        return false
    }
    override fun onDestroy(){
        canceled?.set(true);task?.cancel(true);executor.shutdownNow()
        super.onDestroy()
    }
}
