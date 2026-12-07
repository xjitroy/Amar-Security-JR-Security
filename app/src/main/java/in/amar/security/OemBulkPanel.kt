package `in`.amar.security

import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Batch navigation, never claims a vendor state change or bypasses the OS. */
@Composable internal fun OemBulkPanel(targets:List<AppEntry>,onBack:()->Unit){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    val selected=remember(targets){targets.distinctBy{it.packageName}}
    var desired by remember(selected){mutableStateOf<Boolean?>(null)}
    var secondWarning by remember(selected){mutableStateOf(false)}
    var busy by remember(selected){mutableStateOf(false)}
    var result by remember(selected){mutableStateOf<Int?>(null)}
    var roles by remember(selected){mutableStateOf<Set<String>>(emptySet())}
    var rolesReady by remember(selected){mutableStateOf(false)}
    var visibleCount by remember(selected){mutableIntStateOf(30)}
    var onlyImportant by remember(selected){mutableStateOf(false)}
    LaunchedEffect(selected){
        rolesReady=false
        roles=withContext(Dispatchers.IO){readProtectedRoles(c).protectedPackages}
        rolesReady=true
    }
    val important=remember(selected,roles){selected.filter{autostartWarning(it.packageName,it.protectionStatus,it.system,roles)}}
    val launcher=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){
        result=R.string.oem_return
    }
    fun open(){
        busy=true
        scope.launch{
            try{
                val resolved=withContext(Dispatchers.IO){
                    if(selected.isEmpty()||selected.any{!matchingTarget(c,it)})null
                    else reviewIntent(c,selected.first(),false)
                }
                if(resolved==null){result=R.string.oem_bulk_stale;return@launch}
                if(!runCatching{launcher.launch(resolved.first)}.isSuccess){
                    val fallback=withContext(Dispatchers.IO){
                        if(selected.any{!matchingTarget(c,it)})null else runCatching{
                            val request=Intent(Settings.ACTION_SETTINGS)
                            @Suppress("DEPRECATION")
                            val info=c.packageManager.resolveActivity(request,PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo
                            if(info!=null&&trustedHandler(c,info))request.setComponent(ComponentName(info.packageName,info.name)) else null
                        }.getOrNull()
                    }
                    if(fallback==null||!runCatching{launcher.launch(fallback)}.isSuccess)result=R.string.oem_unavailable
                }
            }finally{busy=false}
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        TextButton(onClick=onBack,modifier=Modifier.heightIn(min=48.dp)){Text(stringResource(R.string.exp_back))}
        Text(stringResource(R.string.oem_bulk_review,selected.size),style=MaterialTheme.typography.titleLarge)
        Text(stringResource(R.string.oem_direct_unavailable),style=MaterialTheme.typography.bodySmall)
        Text(stringResource(R.string.oem_bulk_manual),style=MaterialTheme.typography.bodySmall)
        if(important.isNotEmpty()){
            Text(stringResource(R.string.oem_risk_count,important.size),color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.titleSmall)
            Text(stringResource(R.string.oem_important_warning),color=MaterialTheme.colorScheme.error)
        }
        OutlinedButton(enabled=!busy&&rolesReady&&selected.isNotEmpty(),onClick={secondWarning=false;desired=true},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(stringResource(R.string.oem_enable_request))}
        OutlinedButton(enabled=!busy&&rolesReady&&selected.isNotEmpty(),onClick={secondWarning=false;desired=false},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(stringResource(R.string.oem_disable_request))}
        if(busy||!rolesReady)LinearProgressIndicator(Modifier.fillMaxWidth())
        result?.let{Text(stringResource(it))}
        // The existing lazy app list is the selection surface. Keep this preview bounded.
        FilterChip(selected=onlyImportant,onClick={onlyImportant=!onlyImportant;visibleCount=30},label={Text(stringResource(R.string.oem_important_only))},modifier=Modifier.heightIn(min=48.dp))
        val preview=if(onlyImportant)important else selected
        preview.take(visibleCount).forEach{app->
            Text(app.label,style=MaterialTheme.typography.titleSmall)
            Text(app.packageName,style=MaterialTheme.typography.bodySmall)
            if(app in important)Text(stringResource(R.string.oem_risk_label),color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.labelMedium)
        }
        if(preview.size>visibleCount)TextButton(onClick={visibleCount=(visibleCount+30).coerceAtMost(preview.size)}){Text(stringResource(R.string.oem_show_more,preview.size-visibleCount))}
    }
    desired?.let{enable->
        val risk=!enable&&important.isNotEmpty()
        AlertDialog(onDismissRequest={desired=null},
            title={Text(stringResource(if(enable)R.string.oem_enable_request else R.string.oem_disable_request))},
            text={Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
                Text(stringResource(if(enable)R.string.oem_bulk_enable else R.string.oem_bulk_disable,selected.size))
                if(risk){
                    Text(stringResource(if(secondWarning)R.string.oem_confirm_risk else R.string.oem_important_warning),color=MaterialTheme.colorScheme.error)
                    Text(important.take(5).joinToString(", "){it.label},color=MaterialTheme.colorScheme.error)
                    if(important.size>5)Text(stringResource(R.string.oem_more,important.size-5))
                }
            }},
            confirmButton={TextButton(onClick={
                if(risk&&!secondWarning)secondWarning=true else {desired=null;open()}
            }){Text(stringResource(if(risk&&!secondWarning)R.string.oem_continue else R.string.oem_open))}},
            dismissButton={TextButton(onClick={desired=null}){Text(stringResource(android.R.string.cancel))}})
    }
}
