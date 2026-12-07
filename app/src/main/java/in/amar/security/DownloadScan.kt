package `in`.amar.security

import android.content.Context
import android.content.Intent
import android.database.ContentObserver
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import java.security.MessageDigest
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

internal data class DownloadScanStatus(val folder:Boolean=false,val busy:Boolean=false,val last:String="",val checked:Int=0)
internal object DownloadScan{
    private const val MAX=128L*1024*1024
    private val mutex=Mutex()
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
    private val mutable=MutableStateFlow(DownloadScanStatus())
    val state=mutable.asStateFlow()
    private fun prefs(c:Context)=c.getSharedPreferences("download-scan-v1",Context.MODE_PRIVATE)
    private var observer:ContentObserver?=null
    private var observedUri:String?=null
    private var pending:Job?=null
    @Synchronized fun register(c:Context){
        val raw=prefs(c).getString("folder",null)
        if(raw==observedUri)return
        observer?.let{runCatching{c.contentResolver.unregisterContentObserver(it)}}
        observer=null;observedUri=null
        if(raw==null){mutable.value=mutable.value.copy(folder=false);return}
        val uri=Uri.parse(raw)
        val o=object:ContentObserver(Handler(Looper.getMainLooper())){
            override fun onChange(selfChange:Boolean){
                synchronized(DownloadScan){
                    requestCheck(c)
                }
            }
        }
        if(runCatching{c.contentResolver.registerContentObserver(uri,true,o)}.isSuccess){observer=o;observedUri=raw}
        mutable.value=mutable.value.copy(folder=true)
    }
    @Synchronized fun requestCheck(c:Context){
        if(pending?.isActive==true)return
        pending=scope.launch{
            delay(5000)
            repeat(4){
                if(!checkWatched(c.applicationContext))return@launch
                delay(2000)
            }
        }
    }
    suspend fun chooseFolder(c:Context,uri:Uri)=withContext(Dispatchers.IO){
        mutex.withLock{
            c.contentResolver.takePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION)
            val old=prefs(c).getString("folder",null)
            check(prefs(c).edit().putString("folder",uri.toString()).remove("known").commit())
            if(old!=null&&old!=uri.toString())runCatching{c.contentResolver.releasePersistableUriPermission(Uri.parse(old),Intent.FLAG_GRANT_READ_URI_PERMISSION)}
            register(c)
        }
        checkWatched(c)
    }
    suspend fun stop(c:Context)=withContext(Dispatchers.IO){
        mutex.withLock{
            val p=prefs(c);val raw=p.getString("folder",null)
            p.edit().clear().commit()
            if(raw!=null)runCatching{c.contentResolver.releasePersistableUriPermission(Uri.parse(raw),Intent.FLAG_GRANT_READ_URI_PERMISSION)}
            register(c);mutable.value=DownloadScanStatus()
        }
    }
    private suspend fun hash(c:Context,uri:Uri,label:String):String=withContext(Dispatchers.IO){
        val digest=MessageDigest.getInstance("SHA-256")
        val apk=label.endsWith(".apk",true)||runCatching{c.contentResolver.getType(uri)=="application/vnd.android.package-archive"}.getOrDefault(false)
        val dir=java.io.File(c.cacheDir,"download-review")
        var scratch:java.io.File?=null
        var size=0L
        try{
            if(apk){
                check(dir.isDirectory||dir.mkdirs())
                // Only this scanner owns this directory and holds its mutex.
                dir.listFiles()?.filter{it.isFile&&it.name.startsWith("review-")&&it.name.endsWith(".apk")}?.forEach{it.delete()}
                scratch=java.io.File.createTempFile("review-",".apk",dir)
            }
            val ok=withTimeoutOrNull(30000L){
                val out=scratch?.outputStream()
                try{
                    c.contentResolver.openInputStream(uri)?.use{input->
                        val buf=ByteArray(65536)
                        try{
                            while(true){
                                kotlin.coroutines.coroutineContext.ensureActive()
                                val n=input.read(buf);if(n<0)break
                                size+=n;check(size<=MAX);digest.update(buf,0,n);out?.write(buf,0,n)
                            }
                        }finally{buf.fill(0)}
                    }?:error("File unavailable")
                    true
                }finally{out?.close()}
            }==true
            if(!ok||size==0L)return@withContext "File scan timed out or empty; unknown"
            val h=digest.digest().joinToString(""){"%02x".format(it.toInt() and 255)}
            val bits=OfflineIocDatabase.snapshot(c).hashes[h]?:0
            if(bits!=0)SecurityAlerts.report(c,SimpleFinding("file:$h:offline-ioc",label,
                "Selected accessible file matched a known SHA-256 indicator: "+offlineSourceNames(bits)+". No file was executed or deleted.",category="Security"))
            val pattern=if(scratch!=null)scanDownloadedApk(c,scratch)else null
            if(pattern==1)SecurityAlerts.report(c,SimpleFinding("file:$h:yara-ioc",label,
                "Downloaded APK snapshot matched a curated NoviSpy DEX research pattern. Review the file; no installation, execution or deletion.",category="Security"))
            val hashResult=if(bits!=0)"Known hash indicator matched" else "No known hash match"
            val patternResult=when(pattern){1->" · Known APK pattern matched";0->" · No curated APK pattern match";2->" · No DEX code";null->"";else->" · APK pattern coverage unknown"}
            hashResult+patternResult+if(bits==0&&pattern!=1)" · not a clean verdict" else ""
        }finally{scratch?.delete()}
    }
    suspend fun single(c:Context,uri:Uri)=withContext(Dispatchers.IO){
        mutex.withLock{
            mutable.value=mutable.value.copy(busy=true)
            try{
                val name=runCatching{c.contentResolver.query(uri,arrayOf(OpenableColumns.DISPLAY_NAME),null,null,null)?.use{if(it.moveToFirst())it.getString(0) else null}}.getOrNull()?: "Selected file"
                val result=hash(c,uri,name.take(120))
                mutable.value=mutable.value.copy(last=name.take(120)+" · "+result,checked=mutable.value.checked+1)
            }catch(e:CancellationException){throw e}catch(_:Exception){mutable.value=mutable.value.copy(last="File unavailable, too large or unreadable; unknown")}
            finally{mutable.value=mutable.value.copy(busy=false)}
        }
    }
    suspend fun checkWatched(c:Context)=withContext(Dispatchers.IO){
        mutex.withLock{
            val p=prefs(c)
            val raw=p.getString("folder",null)?:return@withLock false
            val tree=Uri.parse(raw)
            mutable.value=mutable.value.copy(folder=true,busy=true)
            var more=false
            try{
                val parent=DocumentsContract.getTreeDocumentId(tree)
                val children=DocumentsContract.buildChildDocumentsUriUsingTree(tree,parent)
                val columns=arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID,DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                    DocumentsContract.Document.COLUMN_SIZE,DocumentsContract.Document.COLUMN_LAST_MODIFIED,DocumentsContract.Document.COLUMN_MIME_TYPE)
                val old=runCatching{JSONObject(p.getString("known","{}")?:"{}")}.getOrDefault(JSONObject())
                val first=!p.contains("known")
                val current=JSONObject()
                var count=0;var examined=0
                c.contentResolver.query(children,columns,null,null,null)?.use{rows->
                    while(rows.moveToNext()){
                        kotlin.coroutines.coroutineContext.ensureActive()
                        if(++examined>2048)error("Folder limit")
                        if(rows.getString(4)==DocumentsContract.Document.MIME_TYPE_DIR)continue
                        val id=rows.getString(0);val name=rows.getString(1).orEmpty();val size=rows.getLong(2);val changed=rows.getLong(3)
                        if(id.length>512)continue
                        val stamp="$size|$changed"
                        if(first||old.optString(id)==stamp){current.put(id,stamp);continue}
                        if(size !in 1..MAX||changed<=0){if(old.has(id))current.put(id,old.optString(id));continue}
                        if(count>=3){more=true;if(old.has(id))current.put(id,old.optString(id));continue}
                        val uri=DocumentsContract.buildDocumentUriUsingTree(tree,id)
                        val result=try{hash(c,uri,name.take(120))}catch(e:CancellationException){throw e}catch(_:Exception){"File unreadable or changed; unknown"}
                        val unchanged=runCatching{c.contentResolver.query(uri,arrayOf(DocumentsContract.Document.COLUMN_SIZE,DocumentsContract.Document.COLUMN_LAST_MODIFIED),null,null,null)?.use{it.moveToFirst()&&it.getLong(0)==size&&it.getLong(1)==changed}==true}.getOrDefault(false)
                        if(unchanged&&(!result.contains("unknown")||result.contains("indicator matched")||result.contains("pattern matched")))current.put(id,stamp)
                        count++
                        mutable.value=mutable.value.copy(last=name.take(120)+" · "+result,checked=mutable.value.checked+1)
                    }
                }?:error("Folder unavailable")
                if(!p.edit().putString("known",current.toString()).commit())more=false
            }catch(e:CancellationException){throw e}catch(_:Exception){more=false;mutable.value=mutable.value.copy(last="Watched folder unavailable or exceeds limits")}
            finally{mutable.value=mutable.value.copy(busy=false)}
            more
        }
    }
}
@Composable internal fun DownloadScanPanel(){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    val scope=rememberCoroutineScope()
    val s by DownloadScan.state.collectAsState()
    var message by remember{mutableStateOf("")}
    val pick=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()){uri->if(uri!=null)scope.launch{DownloadScan.single(c,uri)}}
    val folder=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()){uri->if(uri!=null)scope.launch{
        try{DownloadScan.chooseFolder(c,uri);message=""}catch(e:CancellationException){throw e}catch(_:Exception){message=tr("Folder access unavailable","ফোল্ডার অ্যাক্সেস পাওয়া যায়নি")}
    }}
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text(tr("Targeted file scan","নির্দিষ্ট ফাইল স্ক্যান"),style=MaterialTheme.typography.titleMedium)
        Text(tr("Select a file or grant access to an allowed download subfolder. New/changed direct child files are checked locally for known hashes and accessible APKs for curated isolated malware patterns, up to 128 MB each, max 3 per observation. Android may restrict the Downloads root, private browser files and other apps' storage. No full scan or file deletion.","একটি ফাইল বা অনুমোদিত ডাউনলোড সাবফোল্ডার বাছুন। নতুন/পরিবর্তিত সরাসরি ফাইলের পরিচিত hash ও APK-এর isolated malware pattern যাচাই হবে, প্রতি ফাইল সর্বোচ্চ ১২৮ MB, প্রতি পর্যবেক্ষণে ৩টি। Android Downloads root, private browser file ও অন্য অ্যাপের storage সীমিত করতে পারে। ফুল স্ক্যান বা ফাইল ডিলিট নয়।"),style=MaterialTheme.typography.bodySmall)
        MotionOutlinedButton(enabled=!s.busy,onClick={pick.launch(arrayOf("*/*"))}){Text(tr("Scan selected file","নির্বাচিত ফাইল স্ক্যান"))}
        MotionOutlinedButton(enabled=!s.busy,onClick={folder.launch(null)}){Text(if(s.folder)tr("Change watched folder","পর্যবেক্ষিত ফোল্ডার বদলান")else tr("Watch download folder","ডাউনলোড ফোল্ডার পর্যবেক্ষণ"))}
        if(s.folder)MotionTextButton(enabled=!s.busy,onClick={scope.launch{DownloadScan.stop(c)}}){Text(tr("Stop watching folder","ফোল্ডার পর্যবেক্ষণ বন্ধ"))}
        if(s.busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(s.last.isNotBlank())Text(s.last,style=MaterialTheme.typography.bodySmall)
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
}
