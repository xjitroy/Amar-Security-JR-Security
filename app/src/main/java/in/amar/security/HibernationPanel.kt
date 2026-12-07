package `in`.amar.security

import android.content.pm.ApplicationInfo
import android.os.Build
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** Exact shell output only; errors and extra text are never interpreted as false. */
internal fun parseHibernationState(raw:String?):Boolean?=when(raw?.trim()){
    "true"->true
    "false"->false
    else->null
}

@Composable internal fun HibernationPanel(app:AppEntry,ready:Boolean){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    val supported=Build.VERSION.SDK_INT>=31
    val debug=(c.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE)!=0
    val signature=app.signatureSha256
    var actual by remember(app.packageName,app.uid,app.lastUpdated,signature,ready){mutableStateOf<Boolean?>(null)}
    var busy by remember(app.packageName,app.uid,app.lastUpdated,signature,ready){mutableStateOf(false)}
    var confirm by remember(app.packageName,app.uid,app.lastUpdated,signature,ready){mutableStateOf<Boolean?>(null)}
    var typed by remember(app.packageName,app.uid,app.lastUpdated,signature){mutableStateOf("")}
    var result by remember(app.packageName,app.uid,app.lastUpdated,signature,ready){mutableStateOf<Int?>(null)}
    suspend fun read():Boolean?{
        if(!supported||!ready||signature==null)return null
        return parseHibernationState(withBackgroundService(c){it.readHibernation(app.packageName,app.uid,signature,app.lastUpdated)})
    }
    fun refresh(){
        if(busy)return
        busy=true;actual=null;result=null
        scope.launch{
            try{actual=read()}
            catch(e:CancellationException){throw e}
            catch(_:Exception){actual=null}
            finally{busy=false}
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text(stringResource(R.string.hib_title),style=MaterialTheme.typography.titleMedium)
        Text(stringResource(R.string.hib_notice),style=MaterialTheme.typography.bodySmall)
        if(!supported)Text(stringResource(R.string.hib_api))
        else if(!ready)Text(stringResource(R.string.bulk_stop_auth))
        if(!debug)Text(stringResource(R.string.hib_read_only),style=MaterialTheme.typography.bodySmall)
        Text(stringResource(when(actual){true->R.string.hib_on;false->R.string.hib_off;null->R.string.hib_unknown}))
        OutlinedButton(enabled=supported&&ready&&signature!=null&&!busy,onClick={refresh()},modifier=Modifier.heightIn(min=48.dp)){
            Text(stringResource(R.string.hib_refresh))
        }
        if(debug&&supported){
            OutlinedButton(enabled=ready&&!busy&&actual!=null&&signature!=null,onClick={confirm=actual?.not();typed=""},modifier=Modifier.heightIn(min=48.dp)){
                Text(stringResource(if(actual==true)R.string.hib_wake else R.string.hib_sleep))
            }
        }
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        result?.let{Text(stringResource(it),style=MaterialTheme.typography.bodySmall)}
    }
    confirm?.let{desired->
        AlertDialog(onDismissRequest={confirm=null},title={Text(stringResource(if(desired)R.string.hib_sleep else R.string.hib_wake))},
            text={Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
                Text(stringResource(R.string.hib_warning),color=MaterialTheme.colorScheme.error)
                Text(app.packageName)
                OutlinedTextField(typed,{typed=it},label={Text(stringResource(R.string.hib_type))},singleLine=true)
            }},
            confirmButton={TextButton(enabled=typed==app.packageName&&!busy&&actual==!desired&&ready&&debug,onClick={
                confirm=null;busy=true
                val expected=!desired
                scope.launch{
                    try{
                        val raw=if(signature==null)null else withBackgroundService(c){it.changeHibernation(app.packageName,app.uid,signature,app.lastUpdated,expected,desired)}
                        actual=read()
                        result=when{
                            raw=="VERIFIED"&&actual==desired->R.string.hib_verified
                            raw=="REJECTED"||raw=="STALE"->R.string.hib_rejected
                            raw=="UNCHANGED"&&actual==expected->R.string.hib_unchanged
                            else->R.string.hib_uncertain
                        }
                    }catch(e:CancellationException){throw e}
                    catch(_:Exception){actual=null;result=R.string.hib_uncertain}
                    finally{busy=false}
                }
            }){Text(stringResource(R.string.bulk_freeze_confirm))}},
            dismissButton={TextButton(onClick={confirm=null}){Text(stringResource(android.R.string.cancel))}})
    }
}
