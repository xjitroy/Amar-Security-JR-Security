package `in`.amar.security

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext

private const val MAX_APK=256L*1024*1024
private data class ApkCandidate(val file:File,val pkg:String,val version:String,val code:Long,val signer:String,val sha:String,val size:Long)
private fun MessageDigest.hex()=digest().joinToString(""){"%02x".format(it.toInt() and 255)}

@Suppress("DEPRECATION")
private fun inspectArchive(context:Context,file:File,sha:String):ApkCandidate{
    val info=context.packageManager.getPackageArchiveInfo(file.absolutePath,PackageManager.GET_SIGNING_CERTIFICATES)
        ?: error("Invalid or unsupported APK")
    val signer=signingDigest(info) ?: error("Signing evidence unavailable")
    check(info.packageName.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")))
    check(info.packageName!=context.packageName)
    return ApkCandidate(file,info.packageName,info.versionName.orEmpty(),info.longVersionCode,signer,sha,file.length())
}

private suspend fun stageApk(context:Context,uri:Uri):ApkCandidate{
    require(uri.scheme=="content")
    val dir=File(context.cacheDir,"apk-import")
    check(dir.isDirectory||dir.mkdirs())
    dir.listFiles()?.filter{it.isFile&&System.currentTimeMillis()-it.lastModified()>24*60*60*1000L}?.forEach{it.delete()}
    val file=File.createTempFile("selected-",".apk",dir)
    try{
        val digest=MessageDigest.getInstance("SHA-256")
        var total=0L
        val input=context.contentResolver.openInputStream(uri) ?: error("File unavailable")
        input.buffered(64*1024).use{source->
            file.outputStream().buffered(64*1024).use{out->
                val b=ByteArray(64*1024)
                while(true){
                    coroutineContext.ensureActive()
                    val n=source.read(b);if(n<0)break
                    total+=n;check(total<=MAX_APK){"APK exceeds 256 MiB"}
                    digest.update(b,0,n);out.write(b,0,n)
                }
            }
        }
        check(total>0)
        return inspectArchive(context,file,digest.hex())
    }catch(e:Exception){file.delete();throw e}
}

@Suppress("DEPRECATION")
private suspend fun checkCandidate(context:Context,c:ApkCandidate):Boolean{
    if(!c.file.isFile||c.file.length()!=c.size)return false
    val digest=MessageDigest.getInstance("SHA-256")
    c.file.inputStream().buffered(64*1024).use{input->
        val b=ByteArray(64*1024)
        while(true){
            coroutineContext.ensureActive()
            val n=input.read(b);if(n<0)break;digest.update(b,0,n)
        }
    }
    if(digest.hex()!=c.sha)return false
    val fresh=inspectArchive(context,c.file,c.sha)
    if(fresh!=c)return false
    val pm=context.packageManager
    val existing=try{pm.getPackageInfo(c.pkg,PackageManager.GET_SIGNING_CERTIFICATES)}
        catch(_:PackageManager.NameNotFoundException){null}
    if(existing!=null){
        val a=existing.applicationInfo ?: return false
        val signer=signingDigest(existing) ?: return false
        if(signer!=c.signer||c.code<existing.longVersionCode||
            !firewallEligible(context,c.pkg,a.uid,signer,existing.lastUpdateTime))return false
    }
    return true
}

@Composable internal fun ApkInstallPanel(){
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    var candidate by remember{mutableStateOf<ApkCandidate?>(null)}
    var busy by remember{mutableStateOf(false)}
    var confirm by remember{mutableStateOf(false)}
    var handedOff by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    val picker=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()){uri->
        if(uri!=null)scope.launch{
            busy=true;message=""
            try{
                candidate?.let{old->if(!handedOff)withContext(Dispatchers.IO){old.file.delete()}}
                candidate=null;handedOff=false
                val selected=withContext(Dispatchers.IO){stageApk(context,uri)}
                candidate=selected;message="APK metadata read; review before installation"
            }catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){message="APK unavailable, invalid, oversized or missing signing evidence"}
            finally{busy=false}
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Install local APK",style=MaterialTheme.typography.titleLarge)
        Text("Choose one local APK (up to 256 MiB). Review package, version, SHA-256 and signer. Android must confirm installation. Split APK sets and archives are not supported by this path. Metadata does not prove an APK is safe.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy,onClick={picker.launch(arrayOf("application/vnd.android.package-archive","application/octet-stream"))}){Text("Choose APK")}
        candidate?.let{c->
            Text(c.pkg,style=MaterialTheme.typography.titleMedium)
            Text("Version: ${c.version} (${c.code})")
            Text("File SHA-256: ${c.sha}",style=MaterialTheme.typography.bodySmall)
            Text("Signer SHA-256: ${c.signer}",style=MaterialTheme.typography.bodySmall)
            Button(enabled=!busy&&!handedOff,onClick={confirm=true}){Text("Review & install")}
            TextButton(enabled=!busy,onClick={
                scope.launch{
                    if(!handedOff)withContext(Dispatchers.IO){c.file.delete()}
                    candidate=null;message="Selection cleared"
                }
            }){Text("Clear selection")}
        }
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text("Continue to Android installer?")},
        text={Text("Only install APKs you trust. Existing protected apps, signer mismatches and downgrades are rejected by this tool. Android independently checks the package and requests confirmation.")},
        confirmButton={TextButton(onClick={
            confirm=false
            val c=candidate ?: return@TextButton
            busy=true
            scope.launch{
                try{
                    if(!withContext(Dispatchers.IO){checkCandidate(context,c)})message="APK or existing package failed the identity review"
                    else if(!context.packageManager.canRequestPackageInstalls()){
                        message="Allow installation from this app in Android settings, then review again"
                        runCatching{context.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Uri.fromParts("package",context.packageName,null)))}
                            .onFailure{message="Install-source settings unavailable"}
                    }else{
                        val uri=FileProvider.getUriForFile(context,context.packageName+".apkfiles",c.file)
                        @Suppress("DEPRECATION")
                        val intent=Intent(Intent.ACTION_INSTALL_PACKAGE).setData(uri)
                            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        @Suppress("DEPRECATION")
                        val installers=context.packageManager.queryIntentActivities(intent,PackageManager.MATCH_DEFAULT_ONLY)
                            .filter{it.activityInfo.applicationInfo.flags and (android.content.pm.ApplicationInfo.FLAG_SYSTEM or android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)!=0}
                            .map{android.content.ComponentName(it.activityInfo.packageName,it.activityInfo.name)}.distinct()
                        check(installers.size==1){"Trusted system installer not uniquely identified"}
                        context.startActivity(intent.setComponent(installers.single()))
                        handedOff=true;message="Handed to Android installer. Installation result is not yet verified."
                    }
                }catch(e:kotlinx.coroutines.CancellationException){throw e}
                catch(_:Exception){message="Android installer unavailable or package review failed"}
                finally{busy=false}
            }
        }){Text("Continue")}},
        dismissButton={TextButton(onClick={confirm=false}){Text("Cancel")}})
}
