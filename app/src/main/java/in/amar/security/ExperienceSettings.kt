package `in`.amar.security

import android.content.Context
import android.content.res.Configuration
import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import java.util.Locale

internal object ExperiencePreferences {
    private fun store(context:Context)=context.getSharedPreferences("experience-v1",Context.MODE_PRIVATE)
    fun language(context:Context)=store(context).getString("language","en")?.takeIf{it in setOf("en","bn")} ?: "en"
    fun theme(context:Context)=store(context).getString("theme","system")?.takeIf{it in setOf("system","light","dark","amoled","dynamic")} ?: "system"
    fun setLanguage(context:Context,value:String):Boolean = value in setOf("en","bn") && store(context).edit().putString("language",value).commit()
    fun setTheme(context:Context,value:String):Boolean = value in setOf("system","light","dark","amoled","dynamic") && store(context).edit().putString("theme",value).commit()
    fun localizedContext(context:Context):Context{
        val locale=Locale.forLanguageTag(language(context))
        val configuration=Configuration(context.resources.configuration)
        configuration.setLocale(locale)
        return context.createConfigurationContext(configuration)
    }
}

@Composable internal fun SecurityTheme(mode:String,content:@Composable ()->Unit){
    val context=LocalContext.current
    val systemDark=isSystemInDarkTheme()
    val dark=mode=="dark"||mode=="amoled"||((mode=="system"||mode=="dynamic")&&systemDark)
    val colors=when{
        mode=="dynamic"&&Build.VERSION.SDK_INT>=31->if(dark)dynamicDarkColorScheme(context)else dynamicLightColorScheme(context)
        mode=="amoled"->darkColorScheme(primary=Color(0xFF65D9B9),onPrimary=Color(0xFF00382D),background=Color.Black,surface=Color.Black,onSurface=Color(0xFFE1EEE8),surfaceContainer=Color(0xFF101715),surfaceContainerHigh=Color(0xFF18231F))
        dark->darkColorScheme(primary=Color(0xFF65D9B9),onPrimary=Color(0xFF00382D),background=Color(0xFF101715),surface=Color(0xFF101715),onSurface=Color(0xFFE1EEE8))
        else->lightColorScheme(primary=Color(0xFF087F68),onPrimary=Color.White,background=Color(0xFFF7F9F8),surface=Color(0xFFF7F9F8),onSurface=Color(0xFF152521))
    }
    MaterialTheme(colorScheme=colors,content=content)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun ExperienceSettingsPanel(theme:String,onTheme:(String)->Unit,onLanguage:(String)->Unit){
    val context=LocalContext.current
    val lang=remember{ExperiencePreferences.language(context)}
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text(stringResource(R.string.exp_preferences),style=MaterialTheme.typography.titleLarge,modifier=Modifier.semantics{heading()})
        Text(stringResource(R.string.exp_language),style=MaterialTheme.typography.titleMedium)
        FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            FilterChip(selected=lang=="en",onClick={if(lang!="en")onLanguage("en")},label={Text("English")},modifier=Modifier.heightIn(min=48.dp))
            FilterChip(selected=lang=="bn",onClick={if(lang!="bn")onLanguage("bn")},label={Text("বাংলা")},modifier=Modifier.heightIn(min=48.dp))
        }
        Text(stringResource(R.string.exp_language_scope),style=MaterialTheme.typography.bodySmall)
        Text(stringResource(R.string.exp_theme),style=MaterialTheme.typography.titleMedium)
        val themes=listOf("system" to R.string.exp_system,"light" to R.string.exp_light,"dark" to R.string.exp_dark,"amoled" to R.string.exp_amoled,"dynamic" to R.string.exp_dynamic)
        FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
            themes.forEach{(key,label)->
                FilterChip(selected=theme==key,enabled=key!="dynamic"||Build.VERSION.SDK_INT>=31,
                    onClick={onTheme(key)},label={Text(stringResource(label))},modifier=Modifier.heightIn(min=48.dp))
            }
        }
        if(Build.VERSION.SDK_INT<31)Text(stringResource(R.string.exp_dynamic_unavailable),style=MaterialTheme.typography.bodySmall)
    }
}

internal fun navigationIcon(page:String):Int=when(page){
    "Home"->R.drawable.nav_home
    "Apps"->R.drawable.nav_apps
    "Monitor"->R.drawable.nav_monitor
    "Security"->R.drawable.nav_security
    else->R.drawable.nav_settings
}
internal fun pageLabel(page:String):Int=when(page){
    "Home"->R.string.exp_home
    "Apps"->R.string.exp_apps
    "Monitor"->R.string.exp_monitor
    "Security"->R.string.exp_security
    "Settings"->R.string.exp_settings
    "Background Activity"->R.string.exp_background
    "Notifications"->R.string.exp_notifications
    "Power Saver"->R.string.exp_power_saver
    else->R.string.exp_advanced
}
