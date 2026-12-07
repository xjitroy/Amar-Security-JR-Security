package `in`.amar.security

import android.annotation.SuppressLint
import android.graphics.Color
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.webkit.WebSettings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Provider's verification remains on its real page. No JS bridge, script
 * injection, file permissions, automatic clipboard reads or hidden enrollment. */
@SuppressLint("SetJavaScriptEnabled")
@Composable internal fun FreeWireSetupPanel(country:VpnCountry,onClose:()->Unit,onReady:()->Unit){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    val scope=rememberCoroutineScope()
    var web by remember{mutableStateOf<WebView?>(null)}
    var paste by remember{mutableStateOf("")}
    var pasteVisible by remember{mutableStateOf(false)}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    var count by remember{mutableIntStateOf(0)}
    var accepted by remember{mutableStateOf(false)}
    val commit: (com.wireguard.config.Config)->Unit={cfg->
        CountryVpnProfiles.putVpnBook(country,cfg)
        count++
        message=tr("Compatible free profile added. Add another server or connect.","সামঞ্জস্যপূর্ণ ফ্রি প্রোফাইল যোগ হয়েছে। অন্য সার্ভার যোগ করুন অথবা সংযোগ করুন।")
    }
    DisposableEffect(Unit){onDispose{paste="";web?.apply{stopLoading();loadUrl("about:blank");clearHistory();destroy()};web=null}}
    Dialog(onDismissRequest={if(!busy)onClose()},properties=DialogProperties(usePlatformDefaultWidth=false)){
        Surface(Modifier.fillMaxSize(),color=MaterialTheme.colorScheme.surface){
            Column(Modifier.fillMaxSize().padding(12.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
                Text(tr("Free VPN setup","ফ্রি VPN সেটআপ"),style=MaterialTheme.typography.titleLarge)
                Text(country.flag+" "+country.label+" · VPNBook",style=MaterialTheme.typography.titleMedium)
                Text(tr("The official provider requires you to choose its server, accept its terms and complete its check. It may log connection metadata. Generate a fresh configuration; imported age is not verified. No fee, no external browser. Only compatible dual-stack profiles for the selected country are accepted.","অফিসিয়াল প্রোভাইডারের সার্ভার বাছাই, শর্ত গ্রহণ ও যাচাই করতে হবে। কানেকশন তথ্য লগ হতে পারে। নতুন configuration তৈরি করুন; আমদানির প্রকৃত বয়স যাচাই হয় না। ফি বা বাইরের ব্রাউজার নেই। শুধু নির্বাচিত দেশের সামঞ্জস্যপূর্ণ dual-stack প্রোফাইল গ্রহণ করা হবে।"),style=MaterialTheme.typography.bodySmall)
                if(!accepted){
                    Row(verticalAlignment=androidx.compose.ui.Alignment.CenterVertically){
                        MotionCheckbox(checked=accepted,onCheckedChange={accepted=it})
                        Text(tr("Open the official free provider in this app","অ্যাপের মধ্যে অফিসিয়াল ফ্রি প্রোভাইডার খুলুন"),modifier=Modifier.weight(1f))
                    }
                    Spacer(Modifier.weight(1f))
                }else{
                    AndroidView(factory={ctx->
                        WebView(ctx).apply{
                            web=this
                            settings.javaScriptEnabled=true
                            settings.domStorageEnabled=true
                            settings.allowFileAccess=false
                            settings.allowContentAccess=false
                            settings.javaScriptCanOpenWindowsAutomatically=false
                            settings.setSupportMultipleWindows(false)
                            settings.mixedContentMode=WebSettings.MIXED_CONTENT_NEVER_ALLOW
                            settings.saveFormData=false
                            CookieManager.getInstance().setAcceptThirdPartyCookies(this,false)
                            webViewClient=object:WebViewClient(){
                                override fun shouldOverrideUrlLoading(view:WebView,request:WebResourceRequest):Boolean{
                                    val u=request.url.toString()
                                    return if(request.isForMainFrame)!FreeWireProvider.providerUrl(u) else request.url.scheme!="https"
                                }
                            }
                            setDownloadListener{url,agent,_,_,_->
                                if(busy)return@setDownloadListener
                                if(!FreeWireProvider.providerUrl(url)){
                                    message=tr("Use the provider's Copy configuration button and paste below. This download type is not supported.","প্রোভাইডারের Copy configuration ব্যবহার করে নিচে পেস্ট করুন। এই ডাউনলোডটি সমর্থিত নয়।")
                                    pasteVisible=true
                                    return@setDownloadListener
                                }
                                busy=true
                                val cookie=CookieManager.getInstance().getCookie(url)
                                scope.launch{
                                    try{val cfg=withContext(Dispatchers.IO){FreeWireProvider.download(country,url,cookie,agent)};commit(cfg)}
                                    catch(e:kotlinx.coroutines.CancellationException){throw e}
                                    catch(_:Exception){message=tr("Download rejected. Check country, profile compatibility, or use Copy configuration.","ডাউনলোড বাতিল। দেশ, প্রোফাইল সামঞ্জস্য যাচাই করুন অথবা Copy configuration ব্যবহার করুন।");pasteVisible=true}
                                    finally{busy=false}
                                }
                            }
                            loadUrl(FreeWireProvider.PAGE)
                        }
                    },modifier=Modifier.weight(1f).fillMaxWidth())
                    MotionTextButton(onClick={pasteVisible=!pasteVisible},enabled=!busy){Text(tr("Paste generated configuration","তৈরি করা configuration পেস্ট করুন"))}
                    if(pasteVisible){
                        OutlinedTextField(value=paste,onValueChange={if(it.length<=65536)paste=it},modifier=Modifier.fillMaxWidth().heightIn(max=100.dp),
                            label={Text(tr("WireGuard configuration","WireGuard configuration"))},
                            visualTransformation=PasswordVisualTransformation(),keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Password))
                        MotionOutlinedButton(enabled=!busy&&paste.isNotBlank(),onClick={
                            busy=true
                            val data=paste.toByteArray(Charsets.UTF_8);paste=""
                            scope.launch{
                                try{val cfg=withContext(Dispatchers.Default){FreeWireProvider.validate(country,data)};commit(cfg)}
                                catch(e:kotlinx.coroutines.CancellationException){throw e}
                                catch(_:Exception){message=tr("Invalid or incompatible selected-country profile","ভুল বা নির্বাচিত দেশের অসমর্থিত প্রোফাইল")}
                                finally{data.fill(0);busy=false}
                            }
                        }){Text(tr("Use configuration","Configuration ব্যবহার করুন"))}
                    }
                }
                if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
                if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
                Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(8.dp)){
                    MotionOutlinedButton(enabled=!busy,onClick=onClose,modifier=Modifier.weight(1f).heightIn(min=48.dp)){Text(tr("Close","বন্ধ করুন"))}
                    MotionButton(enabled=!busy&&count>0,onClick=onReady,modifier=Modifier.weight(1f).heightIn(min=48.dp)){Text(tr("Connect","সংযোগ করুন"))}
                }
            }
        }
    }
}
