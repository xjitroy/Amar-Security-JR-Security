package `in`.amar.security

import android.app.Service
import android.content.Intent
import android.os.*
import kotlinx.coroutines.*

/** Private isolated process: it has no app network or storage permission.
 * Only a caller-provided read-only APK descriptor is accepted. */
object YaraNative{
    val available by lazy{runCatching{System.loadLibrary("amar_yara")}.isSuccess}
    external fun scanFd(fd:Int):Int
}
class YaraScanService:Service(){
    private lateinit var thread:HandlerThread
    private lateinit var endpoint:Messenger
    override fun onCreate(){
        super.onCreate()
        thread=HandlerThread("offline-yara").apply{start()}
        endpoint=Messenger(Handler(thread.looper){m->
            val code=if(m.what==1){
                @Suppress("DEPRECATION")
                val fd=m.data.getParcelable<ParcelFileDescriptor>("apk")
                fd?.use{if(YaraNative.available)runCatching{YaraNative.scanFd(it.fd)}.getOrDefault(-1)else -1}?:-1
            }else -1
            runCatching{m.replyTo?.send(Message.obtain(null,2,code,m.arg2))}
            true
        })
    }
    override fun onBind(intent:Intent?):IBinder=endpoint.binder
    override fun onDestroy(){thread.quitSafely();super.onDestroy()}
}
