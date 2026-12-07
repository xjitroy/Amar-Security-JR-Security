package `in`.amar.security

import android.animation.ValueAnimator
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** No looping animation, no background work, no external dependencies. */
@Composable
internal fun OpeningBrand(onFinished: () -> Unit) {
    val context = LocalContext.current
    val motion = remember { ValueAnimator.areAnimatorsEnabled() }
    val progress = remember { Animatable(if (motion) 0f else 1f) }
    val finish by rememberUpdatedState(onFinished)
    val density = LocalDensity.current.density
    val approved = remember(context) {
        context.resources.getIdentifier("brand_approved", "drawable", context.packageName)
    }
    LaunchedEffect(motion) {
        if (motion) progress.animateTo(1f, tween(durationMillis = 650, easing = FastOutSlowInEasing))
        finish()
    }
    val p = progress.value
    Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.graphicsLayer {
                alpha = 0.65f + p * 0.35f
                scaleX = 0.93f + p * 0.07f
                scaleY = scaleX
                rotationX = (1f - p) * 8f
                rotationY = (1f - p) * -5f
                cameraDistance = 16f * density
                translationY = (1f - p) * 12.dp.toPx()
            }) {
            if (approved != 0) {
                Image(painterResource(approved), "Amar Security, JR Security",
                    modifier = Modifier.fillMaxWidth(0.82f).aspectRatio(1f))
            } else {
                Image(painterResource(R.drawable.brand_mark), null, modifier = Modifier.size(112.dp))
                Spacer(Modifier.height(12.dp))
                Text("Amar Security", style = MaterialTheme.typography.headlineLarge,
                    fontWeight = FontWeight.Bold)
                Text("JR Security", color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.labelMedium.copy(letterSpacing = 1.2.sp))
            }
        }
    }
}

/** Compose Home on the first frame; animate its layer, never gate navigation.
 * No fixed splash delay, no repeat on recomposition, respect system reduced motion. */
@Composable internal fun FastOpeningSurface(content:@Composable ()->Unit){
    val motion=remember{ValueAnimator.areAnimatorsEnabled()}
    var played by androidx.compose.runtime.saveable.rememberSaveable{mutableStateOf(false)}
    val progress=remember{Animatable(if(motion&&!played)0f else 1f)}
    LaunchedEffect(Unit){
        if(!played){
            played=true
            if(motion)progress.animateTo(1f,tween(220,easing=FastOutSlowInEasing))
            else progress.snapTo(1f)
        }
    }
    Box(Modifier.fillMaxSize().graphicsLayer{
        val p=progress.value
        alpha=0.88f+0.12f*p
        scaleX=0.975f+0.025f*p
        scaleY=scaleX
    }){content()}
}
