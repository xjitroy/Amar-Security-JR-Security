package com.appcontrol.pro.ui.v2.screens

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.components.DnsRadialPicker
import com.appcontrol.pro.ui.v2.components.EntranceItem
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.MintButton
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.components.dnsDisplayName
import com.appcontrol.pro.ui.v2.components.dnsPurposeDesc
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.DnsOption
import com.appcontrol.pro.ui.v2.state.DnsPurpose
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.CardTints
import com.appcontrol.pro.ui.v2.theme.LocalGlassTokens
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.motionSpring
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale

/**
 * Private DNS screen (mockup orbit design).
 *
 * Radial picker (AdGuard / Family / Quad9 / Cloudflare satellites around a
 * DNS center disc) + matching pill selectors + Automatic. Tapping a satellite
 * or pill reports the option id through [onSelectDns]; the coordinator tries
 * the Shizuku auto-set and verifies, feeding progress/errors back through
 * `state.dns`. Copy-hostname and Open-settings are always available as the
 * manual fallback. Hostnames come from state — never hard-coded here.
 */
@Composable
fun DnsScreen(
    state: DashboardUiState,
    onSelectDns: (String) -> Unit,
    onCopyHostname: (String) -> Unit,
    onOpenDnsSettings: () -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val dns = state.dns
    val customHostname = dns.customHostname
    // Mockup pill order: AdGuard, Family / Quad9, Cloudflare.
    val providers = remember(dns.options) {
        dns.options
            .filter { it.purpose != DnsPurpose.AUTOMATIC }
            .sortedBy { option ->
                when (option.purpose) {
                    DnsPurpose.AD_BLOCKER -> 0
                    DnsPurpose.FAMILY -> 1
                    DnsPurpose.SECURE -> 2
                    DnsPurpose.PRIVACY -> 3
                    DnsPurpose.AUTOMATIC -> 4
                }
            }
    }
    val automatic = dns.options.firstOrNull { it.purpose == DnsPurpose.AUTOMATIC }
    // Detail block follows the option being applied, else the active one.
    val detailOption = dns.options.firstOrNull { it.id == dns.applyingId } ?: dns.active
    val detailHostname = if (dns.isApplying) detailOption.hostname else dns.displayHostname

    V2ScreenScaffold(
        modifier = modifier,
        title = stringResource(R.string.v2_dns_card_title),
        subtitle = stringResource(R.string.v2_dns_card_sub),
        onBack = onBack,
    ) { listPadding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = listPadding,
            verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
        ) {
            item(key = "picker", contentType = "dnsPicker") {
                EntranceItem(index = 0) {
                GlassCard(
                    modifier = Modifier.fillMaxWidth(),
                    tint = CardTints.dns().container,
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        DnsRadialPicker(
                            state = dns,
                            onSelect = onSelectDns,
                        )

                        Spacer(Modifier.height(16.dp))

                        // Pill selectors: 2×2 providers + Automatic.
                        providers.chunked(2).forEach { rowOptions ->
                            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                rowOptions.forEach { option ->
                                    DnsPill(
                                        option = option,
                                        isActive = option.id == dns.active.id && dns.customHostname == null,
                                        isApplying = dns.applyingId == option.id,
                                        enabled = !dns.isApplying,
                                        onClick = { onSelectDns(option.id) },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                                if (rowOptions.size == 1) {
                                    Spacer(Modifier.weight(1f))
                                }
                            }
                            Spacer(Modifier.height(12.dp))
                        }
                        automatic?.let { option ->
                            DnsPill(
                                option = option,
                                isActive = option.id == dns.active.id && dns.customHostname == null,
                                isApplying = dns.applyingId == option.id,
                                enabled = !dns.isApplying,
                                onClick = { onSelectDns(option.id) },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }

                        Spacer(Modifier.height(16.dp))

                        // Purpose + hostname for the shown option.
                        // Selection changes crossfade + slide this block.
                        val purposeText = if (customHostname != null && !dns.isApplying) {
                            stringResource(R.string.v2_dns_custom, customHostname)
                        } else {
                            dnsPurposeDesc(detailOption)
                        }
                        val hostnameText = detailHostname
                            ?: stringResource(R.string.v2_dns_automatic_desc)
                        val activeText = stringResource(
                            R.string.v2_dns_active_fmt,
                            customHostname ?: dnsDisplayName(dns.active),
                        )
                        val detailMotionScale = rememberMotionScale()
                        AnimatedContent(
                            targetState = Triple(purposeText, hostnameText, activeText),
                            transitionSpec = {
                                (fadeIn(
                                    motionTween(MotionTokens.DurationStandard, detailMotionScale),
                                ) + slideInVertically(
                                    animationSpec = motionTween(
                                        MotionTokens.DurationStandard,
                                        detailMotionScale,
                                    ),
                                    initialOffsetY = { it / 3 },
                                )) togetherWith
                                    (fadeOut(
                                        motionTween(MotionTokens.DurationFast, detailMotionScale),
                                    ) + slideOutVertically(
                                        animationSpec = motionTween(
                                            MotionTokens.DurationFast,
                                            detailMotionScale,
                                        ),
                                        targetOffsetY = { -it / 3 },
                                    ))
                            },
                            label = "dnsDetail",
                        ) { (purpose, hostname, active) ->
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = purpose,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.primary,
                                    textAlign = TextAlign.Center,
                                )
                                Spacer(Modifier.height(8.dp))
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .background(
                                            MaterialTheme.colorScheme.primary.copy(alpha = 0.10f),
                                        )
                                        .padding(horizontal = 14.dp, vertical = 7.dp),
                                ) {
                                    Text(
                                        text = hostname,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        textAlign = TextAlign.Center,
                                        // Two lines: a long custom hostname
                                        // wraps instead of truncating — the
                                        // full value stays readable (v2.1.4).
                                        maxLines = 2,
                                        overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                                    )
                                }
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    text = active,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                )
                            }
                        }

                        AnimatedVisibility(
                            visible = dns.isApplying,
                            enter = fadeIn(motionTween(MotionTokens.DurationFast, detailMotionScale)) +
                                scaleIn(
                                    animationSpec = motionSpring(
                                        MotionTokens.BouncySpring,
                                        detailMotionScale,
                                    ),
                                    initialScale = 0.85f,
                                ),
                            exit = fadeOut(motionTween(MotionTokens.DurationFast, detailMotionScale)),
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Spacer(Modifier.height(10.dp))
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(16.dp),
                                        strokeWidth = 2.5.dp,
                                        color = MaterialTheme.colorScheme.primary,
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        text = stringResource(R.string.v2_dns_applying),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }

                        AnimatedVisibility(
                            visible = dns.lastError != null,
                            enter = fadeIn(motionTween(MotionTokens.DurationStandard, detailMotionScale)),
                            exit = fadeOut(motionTween(MotionTokens.DurationFast, detailMotionScale)),
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Spacer(Modifier.height(10.dp))
                                Text(
                                    text = dns.lastError.orEmpty(),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                    textAlign = TextAlign.Center,
                                )
                            }
                        }

                        Spacer(Modifier.height(16.dp))
                        if (detailHostname == null) {
                            // Automatic DNS has no hostname to copy —
                            // explain instead of a dead disabled
                            // button (v2.1.4).
                            Text(
                                text = stringResource(
                                    R.string.v214g_dns_automatic_note,
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                            )
                        } else if (!state.shizukuSettledConnected) {
                            // Tier-0: Copy + Open settings IS the primary
                            // path — say so, and make Copy the mint CTA.
                            Text(
                                text = stringResource(R.string.v2_dns_tier0_note),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                            )
                            Spacer(Modifier.height(12.dp))
                            MintButton(
                                text = stringResource(R.string.v2_dns_copy_hostname),
                                onClick = { detailHostname?.let(onCopyHostname) },
                                icon = Icons.Rounded.ContentCopy,
                                enabled = detailHostname != null,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        } else {
                            val copyInteraction = remember { MutableInteractionSource() }
                            Button(
                                onClick = { detailHostname?.let(onCopyHostname) },
                                enabled = detailHostname != null,
                                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                                interactionSource = copyInteraction,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.onSurface,
                                    contentColor = MaterialTheme.colorScheme.background,
                                    disabledContainerColor = MaterialTheme.colorScheme.surfaceVariant,
                                    disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                ),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
                                    .pressScale(
                                        haptic = detailHostname != null,
                                        interactionSource = copyInteraction,
                                    ),
                            ) {
                                Icon(
                                    Icons.Rounded.ContentCopy,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = stringResource(R.string.v2_dns_copy_hostname),
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        val settingsInteraction = remember { MutableInteractionSource() }
                        OutlinedButton(
                            onClick = onOpenDnsSettings,
                            shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                            interactionSource = settingsInteraction,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .pressScale(interactionSource = settingsInteraction),
                        ) {
                            Icon(
                                Icons.Rounded.OpenInNew,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = stringResource(R.string.v2_dns_open_settings),
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }
                }
            }

            item(key = "warning", contentType = "dnsWarning") {
                EntranceItem(index = 1) {
                    Text(
                        text = stringResource(R.string.v2_dns_strict_warning),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun DnsPill(
    option: DnsOption,
    isActive: Boolean,
    isApplying: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalGlassTokens.current
    val name = dnsDisplayName(option)
    val description = stringResource(
        R.string.v2_dns_bubble_desc,
        dnsPurposeDesc(option),
        name,
    )
    val motionScale = rememberMotionScale()
    val primary = MaterialTheme.colorScheme.primary
    val containerColor by animateColorAsState(
        targetValue = if (isActive) primary else tokens.surface,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "dnsPillFill",
    )
    val borderColor by animateColorAsState(
        targetValue = if (isActive) primary else tokens.border,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "dnsPillBorder",
    )
    val textColor by animateColorAsState(
        targetValue = if (isActive) {
            MaterialTheme.colorScheme.onPrimary
        } else {
            MaterialTheme.colorScheme.onSurface
        },
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "dnsPillText",
    )
    val selectionScale by animateFloatAsState(
        targetValue = if (isActive) 1.03f else 1f,
        animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
        label = "dnsPillScale",
    )
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = modifier
            .heightIn(min = 48.dp)
            .graphicsLayer {
                scaleX = selectionScale
                scaleY = selectionScale
            }
            .pressScale(scale = 0.96f, haptic = enabled, interactionSource = interaction)
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape())
            .background(containerColor)
            .border(
                width = 1.dp,
                color = borderColor,
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
            )
            .semantics {
                role = Role.RadioButton
                selected = isActive
                contentDescription = description
            }
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled && !isActive,
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        // Auto-fit label (v2.1.4): in the 2-column pill grid,
        // "Cloudflare" plus the applying spinner ellipsized at
        // 320 dp / font-scale 1.3. The label now shrinks to the
        // measured pill width instead of truncating.
        androidx.compose.foundation.layout.BoxWithConstraints(
            contentAlignment = Alignment.Center,
        ) {
            val spinnerSlot = if (isApplying) 24.dp else 0.dp
            val textMaxWidth = (maxWidth - 24.dp - spinnerSlot).coerceAtLeast(40.dp)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.padding(horizontal = 12.dp),
            ) {
                AnimatedVisibility(
                    visible = isApplying,
                    enter = fadeIn(motionTween(MotionTokens.DurationFast, motionScale)) +
                        scaleIn(
                            animationSpec = motionSpring(MotionTokens.BouncySpring, motionScale),
                            initialScale = 0.6f,
                        ),
                    exit = fadeOut(motionTween(MotionTokens.DurationFast, motionScale)),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.5.dp,
                            color = if (isActive) {
                                MaterialTheme.colorScheme.onPrimary
                            } else {
                                MaterialTheme.colorScheme.primary
                            },
                        )
                        Spacer(Modifier.width(8.dp))
                    }
                }
                com.appcontrol.pro.ui.v2.components.AutoFitText(
                    text = name,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = if (isActive) FontWeight.Bold else FontWeight.SemiBold,
                    color = textColor,
                    textAlign = TextAlign.Center,
                    maxWidth = textMaxWidth,
                    minFontSize = 10.sp,
                )
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF0B1210, heightDp = 1100)
@Composable
private fun DnsScreenPreview() {
    AmarV2Theme {
        DnsScreen(
            state = DashboardUiState(
                shizukuStatus = ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
            ),
            onSelectDns = {},
            onCopyHostname = {},
            onOpenDnsSettings = {},
            onBack = {},
        )
    }
}
