package `in`.amar.security

import android.animation.ValueAnimator
import androidx.compose.animation.core.*
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.dp

@Composable internal fun motionDuration(ms:Int):Int=if(ValueAnimator.areAnimatorsEnabled())ms else 0

/** Preserve Material interaction/ripple and accessibility; only animate the rendering layer. */
@Composable private fun Modifier.softPress(source:MutableInteractionSource,enabled:Boolean):Modifier{
    val pressed by source.collectIsPressedAsState()
    val duration=motionDuration(if(pressed)100 else 190)
    val scale=animateFloatAsState(if(pressed&&enabled&&duration>0)0.965f else 1f,tween(duration,easing=FastOutSlowInEasing),label="press")
    return graphicsLayer{scaleX=scale.value;scaleY=scale.value}
}
@Composable internal fun MotionButton(onClick:()->Unit,modifier:Modifier=Modifier,enabled:Boolean=true,
    shape:Shape=ButtonDefaults.shape,contentPadding:PaddingValues=ButtonDefaults.ContentPadding,content:@Composable RowScope.()->Unit){
    val source=remember{MutableInteractionSource()}
    Button(onClick=onClick,modifier=modifier.softPress(source,enabled),enabled=enabled,shape=shape,contentPadding=contentPadding,interactionSource=source,content=content)
}
@Composable internal fun MotionOutlinedButton(onClick:()->Unit,modifier:Modifier=Modifier,enabled:Boolean=true,
    contentPadding:PaddingValues=ButtonDefaults.ContentPadding,content:@Composable RowScope.()->Unit){
    val source=remember{MutableInteractionSource()}
    OutlinedButton(onClick=onClick,modifier=modifier.softPress(source,enabled),enabled=enabled,contentPadding=contentPadding,interactionSource=source,content=content)
}
@Composable internal fun MotionTextButton(onClick:()->Unit,modifier:Modifier=Modifier,enabled:Boolean=true,
    contentPadding:PaddingValues=PaddingValues(horizontal=12.dp,vertical=8.dp),content:@Composable RowScope.()->Unit){
    val source=remember{MutableInteractionSource()}
    TextButton(onClick=onClick,modifier=modifier.softPress(source,enabled),enabled=enabled,contentPadding=contentPadding,interactionSource=source,content=content)
}
@Composable internal fun MotionTonalButton(onClick:()->Unit,modifier:Modifier=Modifier,enabled:Boolean=true,
    shape:Shape=ButtonDefaults.shape,contentPadding:PaddingValues=ButtonDefaults.ContentPadding,content:@Composable RowScope.()->Unit){
    val source=remember{MutableInteractionSource()}
    FilledTonalButton(onClick=onClick,modifier=modifier.softPress(source,enabled),enabled=enabled,shape=shape,contentPadding=contentPadding,interactionSource=source,content=content)
}
@Composable internal fun MotionCheckbox(checked:Boolean,onCheckedChange:((Boolean)->Unit)?,enabled:Boolean=true){
    val source=remember{MutableInteractionSource()}
    Checkbox(checked=checked,onCheckedChange=onCheckedChange,enabled=enabled,interactionSource=source,modifier=Modifier.softPress(source,enabled))
}
@Composable internal fun MotionChip(selected:Boolean,onClick:()->Unit,label:@Composable ()->Unit,modifier:Modifier=Modifier){
    val source=remember{MutableInteractionSource()}
    FilterChip(selected=selected,onClick=onClick,label=label,modifier=modifier.softPress(source,true),interactionSource=source)
}
@Composable internal fun MotionCard(onClick:()->Unit,modifier:Modifier=Modifier,shape:Shape,content:@Composable ColumnScope.()->Unit){
    val source=remember{MutableInteractionSource()}
    ElevatedCard(onClick=onClick,modifier=modifier.softPress(source,true).border(1.dp,MaterialTheme.colorScheme.outlineVariant.copy(alpha=.45f),shape),
        shape=shape,interactionSource=source,colors=CardDefaults.elevatedCardColors(containerColor=MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha=.9f)),content=content)
}
@Composable internal fun GlassBackdrop(){
    val colors=MaterialTheme.colorScheme
    // Two decorative static blurred layers only, never blur text or the entire scrolling surface.
    Box(Modifier.fillMaxSize()){
        Box(Modifier.align(Alignment.TopEnd).offset(x=36.dp,y=(-12).dp).size(210.dp).blur(42.dp)
            .background(Brush.radialGradient(listOf(colors.primary.copy(alpha=.24f),colors.primary.copy(alpha=0f))),CircleShape))
        Box(Modifier.align(Alignment.BottomStart).offset(x=(-32).dp,y=32.dp).size(230.dp).blur(48.dp)
            .background(Brush.radialGradient(listOf(colors.tertiary.copy(alpha=.20f),colors.tertiary.copy(alpha=0f))),CircleShape))
    }
}
