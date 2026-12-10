package com.appcontrol.pro.ui.v2.screens

import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.toggleable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountBalanceWallet
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.AppIcon
import com.appcontrol.pro.ui.v2.components.EntranceItem
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.ui.v2.components.V2ScreenScaffold
import com.appcontrol.pro.ui.v2.components.V2SearchField
import com.appcontrol.pro.ui.v2.state.BypassCandidateUi
import com.appcontrol.pro.ui.v2.state.NetworkTrackingUiState
import com.appcontrol.pro.ui.v2.theme.AmarV2Theme
import com.appcontrol.pro.ui.v2.theme.CardTints
import com.appcontrol.pro.ui.v2.theme.MotionTokens
import com.appcontrol.pro.ui.v2.theme.ScoreColors
import com.appcontrol.pro.ui.v2.theme.motionSpringSize
import com.appcontrol.pro.ui.v2.theme.motionTween
import com.appcontrol.pro.ui.v2.theme.rememberMotionScale
import com.appcontrol.pro.ui.v2.theme.pressScale
import com.appcontrol.pro.v2.vpnmode.CountryList
import com.appcontrol.pro.v2.vpnmode.CountryServers
import com.appcontrol.pro.v2.vpnmode.EgressSelection
import com.appcontrol.pro.v2.vpnmode.EgressUiState
import com.appcontrol.pro.v2.vpnmode.NearestCountries
import com.appcontrol.pro.v2.vpnmode.PoolRepository
import com.appcontrol.pro.v2.vpnmode.RiseupClient
import com.appcontrol.pro.v2.vpnmode.ServerSource
import com.appcontrol.pro.v2.vpnmode.TrustLabel
import com.appcontrol.pro.v2.vpnmode.VpnServerUi
import com.appcontrol.pro.v2.vpnmode.VpnSessionState
import com.appcontrol.pro.v2.vpnmode.WaitingReason
import com.appcontrol.pro.v2.vpnmode.countryFlagEmoji
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date
import java.util.Locale

/**
 * Global VPN place (v2.1.1 UI separation): its own dashboard section
 * for the country-locked tunnel — country picker, connect, server
 * lists, sources, import, and the banking-app bypass list. The engine
 * stays unified: with Global VPN on, monitoring, threat detection,
 * firewall enforcement and browser threat protection all keep running
 * inbuilt in the tunnel path; detailed live rows live in the Network
 * Monitoring place.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GlobalVpnScreen(
    state: NetworkTrackingUiState,
    egressState: EgressUiState,
    importedConfigs: List<Pair<String, String>>,
    onBack: () -> Unit,
    onSelectDirect: () -> Unit,
    onSelectCountry: (String) -> Unit,
    onAcceptSuggestion: (String) -> Unit,
    onConnect: () -> Unit,
    onStopVpn: () -> Unit,
    onRefreshPool: () -> Unit,
    onSearchQuery: (String) -> Unit,
    onImportConfig: (String, String) -> Unit,
    onRemoveImport: (String) -> Unit,
    onToggleBypass: (String, Boolean) -> Unit,
    onOpenMonitoring: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val locale = Locale.getDefault()
    V2ScreenScaffold(
        modifier = modifier,
        title = stringResource(R.string.v211_global_vpn_title),
        subtitle = stringResource(R.string.v211_global_vpn_subtitle),
        onBack = onBack,
    ) { listPadding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = listPadding,
            verticalArrangement = Arrangement.spacedBy(com.appcontrol.pro.ui.v2.theme.innerGeometry().cardSpacing),
        ) {

            item(key = "protections") {
                EntranceItem(index = 1) {
                    ProtectionsCard(
                        monitoringActive = state.trackingEnabled,
                        protectionsActive = state.protectionsActive,
                        threatsBlocked = state.threatsBlockedCount,
                    )
                }
            }

            item(key = "egress") {
                EntranceItem(index = 2) {
                    EgressPicker(
                        egressState = egressState,
                        locale = locale,
                        onSelectDirect = onSelectDirect,
                        onSelectCountry = onSelectCountry,
                        onAcceptSuggestion = onAcceptSuggestion,
                        onConnect = onConnect,
                        onStopVpn = onStopVpn,
                        onRefreshPool = onRefreshPool,
                        onSearchQuery = onSearchQuery,
                    )
                }
            }

            item(key = "banking") {
                EntranceItem(index = 3) {
                    BankingBypassCard(
                        candidates = state.bypassCandidates,
                        vpnCountryCode = egressState.selectedCountryCode,
                        onToggleBypass = onToggleBypass,
                    )
                }
            }

            item(key = "monitoring-link") {
                EntranceItem(index = 4) {
                    MonitoringLinkCard(
                        monitoringActive = state.trackingEnabled,
                        onOpenMonitoring = onOpenMonitoring,
                    )
                }
            }

            item(key = "privacy") {
                EntranceItem(index = 5) {
                    PrivacyCard(egressState = egressState)
                }
            }

            item(key = "sources") {
                EntranceItem(index = 6) {
                    SourcesCard(egressState = egressState)
                }
            }

            item(key = "import") {
                EntranceItem(index = 7) {
                    ImportCard(
                        egressState = egressState,
                        importedConfigs = importedConfigs,
                        onImportConfig = onImportConfig,
                        onRemoveImport = onRemoveImport,
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Banking bypass
// ---------------------------------------------------------------------------

/**
 * Per-app VPN bypass for banking/finance apps (v2.1.1). Amar suggests;
 * Jit confirms per app — never silent. The honest Android limit is
 * stated on the card: a bypassed app also exits traffic inspection.
 */
@Composable
private fun BankingBypassCard(
    candidates: List<BypassCandidateUi>,
    vpnCountryCode: String?,
    onToggleBypass: (String, Boolean) -> Unit,
) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.AccountBalanceWallet,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.v211_banking_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(R.string.v211_banking_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (vpnCountryCode == "IN") {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = stringResource(R.string.v211_banking_india_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(10.dp))
            if (candidates.isEmpty()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                        .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f))
                        .padding(12.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.AccountBalanceWallet,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = stringResource(R.string.v211_banking_none),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                candidates.forEach { candidate ->
                    val rowInteraction = remember(candidate.packageName) { MutableInteractionSource() }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 56.dp)
                            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                            .semantics { contentDescription = candidate.appName }
                            .pressScale(scale = 0.99f, interactionSource = rowInteraction)
                            .toggleable(
                                value = candidate.bypassed,
                                interactionSource = rowInteraction,
                                indication = null,
                                role = Role.Switch,
                                onValueChange = { onToggleBypass(candidate.packageName, it) },
                            )
                            .padding(horizontal = 8.dp, vertical = 6.dp),
                    ) {
                        AppIcon(
                            packageName = candidate.packageName,
                            appName = candidate.appName,
                            size = 40.dp,
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = candidate.appName,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = stringResource(
                                    if (candidate.bypassed) {
                                        R.string.v211_banking_bypassed
                                    } else {
                                        R.string.v211_banking_inspected
                                    },
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.width(12.dp))
                        Switch(
                            checked = candidate.bypassed,
                            // Row toggleable single-sources the toggle semantics.
                            onCheckedChange = null,
                            colors = com.appcontrol.pro.ui.v2.components.v2SwitchColors(),
                        )
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.v211_banking_limit),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun MonitoringLinkCard(
    monitoringActive: Boolean,
    onOpenMonitoring: () -> Unit,
) {
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(16.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Radar,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.v211_monitoring_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = stringResource(
                        if (monitoringActive) {
                            R.string.v211_vpn_monitoring_active
                        } else {
                            R.string.v211_vpn_monitoring_off
                        },
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(12.dp))
            val interaction = remember { MutableInteractionSource() }
            OutlinedButton(
                onClick = onOpenMonitoring,
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                interactionSource = interaction,
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .pressScale(interactionSource = interaction),
            ) {
                Text(stringResource(R.string.v211_vpn_open_monitoring))
            }
        }
    }
}


@Composable
private fun EgressPicker(
    egressState: EgressUiState,
    locale: Locale,
    onSelectDirect: () -> Unit,
    onSelectCountry: (String) -> Unit,
    onAcceptSuggestion: (String) -> Unit,
    onConnect: () -> Unit,
    onStopVpn: () -> Unit,
    onRefreshPool: () -> Unit,
    onSearchQuery: (String) -> Unit,
) {
    GlassCard(modifier = Modifier.fillMaxWidth(), strong = true) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.Public,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.vpnmode_egress_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                if (egressState.poolLoading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.5.dp,
                        trackColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.2f),
                    )
                } else {
                    val refreshInteraction = remember { MutableInteractionSource() }
                    TextButton(
                        onClick = onRefreshPool,
                        interactionSource = refreshInteraction,
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .pressScale(interactionSource = refreshInteraction),
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(stringResource(R.string.vpnmode_refresh))
                    }
                }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                text = stringResource(R.string.vpnmode_egress_sub),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (!egressState.tunnelCoreAvailable) {
                Spacer(Modifier.height(10.dp))
                WarningBanner(stringResource(R.string.vpnmode_core_unavailable))
            }

            Spacer(Modifier.height(12.dp))
            SessionCard(
                egressState = egressState,
                locale = locale,
                onConnect = onConnect,
                onStopVpn = onStopVpn,
                onAcceptSuggestion = onAcceptSuggestion,
            )

            Spacer(Modifier.height(12.dp))
            DirectRow(
                selected = egressState.selection is EgressSelection.Direct,
                onClick = onSelectDirect,
            )

            Spacer(Modifier.height(12.dp))
            V2SearchField(
                value = egressState.searchQuery,
                onValueChange = onSearchQuery,
                placeholder = stringResource(R.string.vpnmode_search_country),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))

            // Filtered once per countries/query change (v2.1.2): live
            // session/ping state recomposes this card often, and the
            // filter re-ran on every one of those recompositions.
            val filtered = remember(egressState.countries, egressState.searchQuery) {
                CountryList.filter(egressState.countries, egressState.searchQuery) { code ->
                    PoolRepository.countryNameBn(code)
                }
            }
            if (filtered.isEmpty()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                        .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f))
                        .padding(12.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Search,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = stringResource(R.string.vpnmode_no_country_match),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.height(8.dp))
            }
            filtered.forEach { country ->
                // Stable identity per country (Worker M): row
                // state (expanded, interaction) follows the
                // country across filter/session recompositions
                // instead of the list position.
                key(country.code) {
                    CountryRow(
                        country = country,
                        locale = locale,
                        selected = egressState.selectedCountryCode == country.code,
                        sessionActive = egressState.isBusy || egressState.isConnected,
                        onClick = { onSelectCountry(country.code) },
                    )
                    Spacer(Modifier.height(8.dp))
                }
            }

            egressState.poolFetchedAtMs?.let { fetchedAt ->
                Spacer(Modifier.height(4.dp))
                val poolUpdatedLabel = remember(fetchedAt) {
                    DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                        .format(Date(fetchedAt))
                }
                Text(
                    text = stringResource(
                        R.string.vpnmode_pool_updated,
                        poolUpdatedLabel,
                    ) + if (egressState.poolFromCache) {
                        " · " + stringResource(R.string.vpnmode_pool_cached)
                    } else {
                        ""
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            egressState.poolError?.let { error ->
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.vpnmode_pool_error, error),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun SessionCard(
    egressState: EgressUiState,
    locale: Locale,
    onConnect: () -> Unit,
    onStopVpn: () -> Unit,
    onAcceptSuggestion: (String) -> Unit,
) {
    val session = egressState.session
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .background(CardTints.tracking().container.copy(alpha = 0.55f))
            .padding(16.dp),
    ) {
        Column {
            when (session) {
                VpnSessionState.Idle -> {
                    val selected = egressState.selectedCountryCode
                    if (selected != null) {
                        Text(
                            text = stringResource(
                                R.string.vpnmode_session_selected,
                                displayCountry(selected, locale),
                            ),
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(10.dp))
                        val connectInteraction = remember { MutableInteractionSource() }
                        Button(
                            onClick = onConnect,
                            shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                            interactionSource = connectInteraction,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
                                .pressScale(interactionSource = connectInteraction),
                        ) {
                            Icon(Icons.Rounded.VpnKey, contentDescription = null, modifier = Modifier.size(19.dp))
                            Spacer(Modifier.width(7.dp))
                            Text(
                                stringResource(
                                    R.string.vpnmode_connect_country,
                                    displayCountry(selected, locale),
                                ),
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    } else {
                        Text(
                            text = stringResource(R.string.vpnmode_session_direct),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                }
                is VpnSessionState.Connecting -> {
                    BusyRow(
                        text = if (session.attempt == 0) {
                            stringResource(
                                R.string.vpnmode_session_probing,
                                displayCountry(session.countryCode, locale),
                            )
                        } else {
                            stringResource(
                                R.string.vpnmode_session_trying,
                                session.attempt,
                                session.total,
                                session.serverHost,
                            )
                        },
                    )
                    session.bestPingMs?.let { ping ->
                        Text(
                            text = stringResource(
                                R.string.vpnmode_session_ping_fmt, ping,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    LockLine(session.countryCode, locale)
                    StopVpnButton(onStopVpn)
                }
                is VpnSessionState.Verifying -> {
                    BusyRow(
                        text = stringResource(R.string.vpnmode_session_verifying, session.serverHost),
                    )
                    LockLine(session.countryCode, locale)
                    StopVpnButton(onStopVpn)
                }
                is VpnSessionState.Connected -> {
                    ConnectedDetails(session = session, locale = locale)
                    StopVpnButton(onStopVpn)
                }
                is VpnSessionState.Reconnecting -> {
                    BusyRow(
                        text = stringResource(
                            R.string.vpnmode_session_reconnecting,
                            session.attempt,
                            session.total,
                        ),
                    )
                    LockLine(session.countryCode, locale)
                    StopVpnButton(onStopVpn)
                }
                is VpnSessionState.Waiting -> {
                    when (session.reason) {
                        WaitingReason.NO_SERVERS -> {
                            Text(
                                text = stringResource(
                                    R.string.vpnmode_no_server_now,
                                    displayCountry(session.countryCode, locale),
                                ),
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = stringResource(
                                    R.string.vpnmode_searching_continues,
                                    displayCountry(session.countryCode, locale),
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            val suggestions = NearestCountries.suggest(
                                session.countryCode,
                                egressState.countries,
                            )
                            if (suggestions.isNotEmpty()) {
                                Spacer(Modifier.height(10.dp))
                                Text(
                                    text = stringResource(R.string.vpnmode_suggestions_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    text = stringResource(R.string.vpnmode_suggestions_sub),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(8.dp))
                                suggestions.forEach { suggestion ->
                                    key(suggestion.country.code) {
                                        SuggestionCard(
                                            suggestion = suggestion,
                                            locale = locale,
                                            onClick = { onAcceptSuggestion(suggestion.country.code) },
                                        )
                                        Spacer(Modifier.height(6.dp))
                                    }
                                }
                            }
                        }
                        WaitingReason.ALL_COOLING_DOWN -> {
                            BusyRow(
                                text = stringResource(
                                    R.string.vpnmode_session_cooldown,
                                    displayCountry(session.countryCode, locale),
                                    (session.retryInMs / 1000).coerceAtLeast(1),
                                ),
                            )
                        }
                        WaitingReason.ROUND_BACKOFF -> {
                            BusyRow(
                                text = stringResource(
                                    R.string.vpnmode_session_backoff,
                                    (session.retryInMs / 1000).coerceAtLeast(1),
                                ),
                            )
                        }
                    }
                    LockLine(session.countryCode, locale)
                    StopVpnButton(onStopVpn)
                }
                is VpnSessionState.Failed -> {
                    // Plain wording (v2.1.4): session.message can
                    // carry raw engine/exception text — classify it.
                    Text(
                        text = stringResource(
                            when {
                                session.message.contains("No country", ignoreCase = true) ||
                                    session.message.contains("no server", ignoreCase = true) ->
                                    R.string.v214g_vpn_failed_no_country
                                session.message.contains("consent", ignoreCase = true) ||
                                    session.message.contains("permission", ignoreCase = true) ->
                                    R.string.v214g_vpn_failed_consent
                                session.message.contains("service", ignoreCase = true) ||
                                    session.message.contains("start", ignoreCase = true) ->
                                    R.string.v214g_vpn_failed_service
                                else -> R.string.v214g_vpn_failed_generic
                            },
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                    Spacer(Modifier.height(10.dp))
                    val retryInteraction = remember { MutableInteractionSource() }
                    Button(
                        onClick = onConnect,
                        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                        interactionSource = retryInteraction,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
                            .pressScale(interactionSource = retryInteraction),
                    ) {
                        Text(stringResource(R.string.vpnmode_retry), fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}

@Composable
private fun ConnectedDetails(session: VpnSessionState.Connected, locale: Locale) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(
            imageVector = Icons.Rounded.CheckCircle,
            contentDescription = null,
            tint = ScoreColors.goodText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = stringResource(
                R.string.vpnmode_connected_title,
                displayCountry(session.verifiedCountry, locale),
            ),
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
    Spacer(Modifier.height(6.dp))
    DetailLine(stringResource(R.string.vpnmode_connected_ip), session.publicIp)
    DetailLine(stringResource(R.string.vpnmode_connected_server), session.serverHost)
    session.pingMs?.let { ping ->
        DetailLine(
            stringResource(R.string.vpnmode_connected_ping),
            stringResource(R.string.vpnmode_connected_ping_fmt, ping),
        )
    }
    DetailLine(
        stringResource(R.string.vpnmode_connected_source),
        sourceLabel(session.source),
    )
    SessionElapsedDetail(sinceMs = session.sinceMs)
    DetailLine(
        stringResource(R.string.vpnmode_connected_data),
        stringResource(
            R.string.vpnmode_connected_data_value,
            formatBytes(session.rxBytes),
            formatBytes(session.txBytes),
        ),
    )
    Text(
        text = stringResource(R.string.vpnmode_connected_verified_note),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

/**
 * Session elapsed-time line (Worker M): the 1 s tick lives in
 * this small composable only, aligned to the elapsed-second
 * boundary, so the rest of ConnectedDetails never recomposes
 * per second.
 */
@Composable
private fun SessionElapsedDetail(sinceMs: Long) {
    var nowMs by remember(sinceMs) { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(sinceMs) {
        while (true) {
            val now = System.currentTimeMillis()
            nowMs = now
            val elapsedSec = (now - sinceMs).coerceAtLeast(0L) / 1_000L
            val nextBoundaryMs = sinceMs + (elapsedSec + 1L) * 1_000L
            delay((nextBoundaryMs - now).coerceIn(1L, 1_000L))
        }
    }
    DetailLine(
        stringResource(R.string.vpnmode_connected_time),
        formatSessionDuration((nowMs - sinceMs).coerceAtLeast(0L)),
    )
}

@Composable
private fun BusyRow(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        CircularProgressIndicator(
            modifier = Modifier.size(20.dp),
            strokeWidth = 2.5.dp,
            trackColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.2f),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun LockLine(countryCode: String, locale: Locale) {
    Spacer(Modifier.height(6.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(
            imageVector = Icons.Rounded.Lock,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(16.dp),
        )
        Spacer(Modifier.width(6.dp))
        Text(
            text = stringResource(
                R.string.vpnmode_country_locked,
                displayCountry(countryCode, locale),
            ),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun StopVpnButton(onStopVpn: () -> Unit) {
    Spacer(Modifier.height(12.dp))
    val stopInteraction = remember { MutableInteractionSource() }
    OutlinedButton(
        onClick = onStopVpn,
        shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
        interactionSource = stopInteraction,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
            .pressScale(interactionSource = stopInteraction),
    ) {
        Text(stringResource(R.string.vpnmode_stop_vpn), fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun DirectRow(selected: Boolean, onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    val motionScale = rememberMotionScale()
    val rowBackground by animateColorAsState(
        targetValue = if (selected) {
            MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
        } else {
            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)
        },
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "directRowBackground",
    )
    val directTitle = stringResource(R.string.vpnmode_direct_title)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .background(rowBackground)
            .semantics(mergeDescendants = true) {
                role = Role.RadioButton
                this.selected = selected
                contentDescription = directTitle
            }
            .pressScale(scale = 0.99f, interactionSource = interaction)
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = !selected,
            ) { onClick() }
            .padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Rounded.Shield,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(22.dp),
        )
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = stringResource(R.string.vpnmode_direct_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = stringResource(R.string.vpnmode_direct_sub),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (selected) {
            Icon(
                imageVector = Icons.Rounded.CheckCircle,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

@Composable
private fun CountryRow(
    country: CountryServers,
    locale: Locale,
    selected: Boolean,
    sessionActive: Boolean,
    onClick: () -> Unit,
) {
    var expanded by remember(country.code) { mutableStateOf(false) }
    val interaction = remember(country.code) { MutableInteractionSource() }
    val motionScale = rememberMotionScale()
    val rowBackground by animateColorAsState(
        targetValue = if (selected) {
            MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
        } else {
            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)
        },
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "countryRowBackground",
    )
    val countryName = remember(country.code, locale) { displayCountry(country.code, locale) }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .background(rowBackground),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 64.dp)
                .semantics {
                    role = Role.RadioButton
                    this.selected = selected
                    contentDescription = countryName
                }
                .pressScale(scale = 0.99f, interactionSource = interaction)
                .clickable(interactionSource = interaction, indication = null) { onClick() }
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = countryFlagEmoji(country.code), style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = countryName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        // Weighted (v2.1.4): the unweighted text could
                        // consume the whole row and coerce the lock
                        // icon to zero width; two lines keep long
                        // country names whole beside the Show-servers
                        // button at 320 dp.
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (selected && sessionActive) {
                        Spacer(Modifier.width(6.dp))
                        Icon(
                            imageVector = Icons.Rounded.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(15.dp),
                        )
                    }
                }
                Text(
                    text = if (country.available) {
                        androidx.compose.ui.res.pluralStringResource(
                            R.plurals.vpnmode_country_servers,
                            country.count,
                            country.count,
                        ) + (country.bestPingMs?.let { ping ->
                            " · " + stringResource(R.string.vpnmode_country_best_ping, ping)
                        } ?: "")
                    } else {
                        stringResource(R.string.vpnmode_country_zero)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (country.available) {
                val expandInteraction = remember(country.code) { MutableInteractionSource() }
                TextButton(
                    onClick = { expanded = !expanded },
                    interactionSource = expandInteraction,
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .pressScale(interactionSource = expandInteraction),
                ) {
                    Text(
                        stringResource(
                            if (expanded) R.string.vpnmode_hide_servers else R.string.vpnmode_show_servers,
                        ),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        softWrap = false,
                    )
                    Spacer(Modifier.width(2.dp))
                    Icon(
                        imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }
        AnimatedVisibility(
            visible = expanded,
            enter = fadeIn(motionTween(MotionTokens.DurationStandard, motionScale)) +
                expandVertically(motionSpringSize(motionScale)),
            exit = fadeOut(motionTween(MotionTokens.DurationFast, motionScale)) +
                shrinkVertically(motionTween(MotionTokens.DurationFast, motionScale)),
        ) {
            Column(
                modifier = Modifier.padding(start = 12.dp, end = 12.dp, bottom = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                country.servers.forEach { server ->
                    ServerRow(server)
                }
            }
        }
    }
}

@Composable
private fun ServerRow(server: VpnServerUi) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.55f))
            .padding(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = server.hostName,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
                // Two lines (v2.1.4): long hostnames wrap beside
                // the trust chip instead of truncating.
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            TrustChip(server.trust)
        }
        Spacer(Modifier.height(3.dp))
        val sourceText = sourceLabel(server.source)
        val detailText = remember(server, sourceText) {
            buildString {
                append(server.ip)
                server.pingMs?.let { append(" · ${it} ms") }
                append(" · ${server.speedLabel}")
                append(" · $sourceText")
            }
        }
        Text(
            text = detailText,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (server.operator.isNotBlank() || server.logType.isNotBlank()) {
            Text(
                text = stringResource(
                    R.string.vpnmode_server_operator_log,
                    server.operator,
                    server.logType.ifBlank { "—" },
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun SuggestionCard(
    suggestion: NearestCountries.Suggestion,
    locale: Locale,
    onClick: () -> Unit,
) {
    val country = suggestion.country
    val interaction = remember(country.code) { MutableInteractionSource() }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.65f))
            .pressScale(scale = 0.99f, interactionSource = interaction)
            .clickable(interactionSource = interaction, indication = null) { onClick() }
            .padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text = countryFlagEmoji(country.code), style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = displayCountry(country.code, locale),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = androidx.compose.ui.res.pluralStringResource(
                    R.plurals.vpnmode_country_servers, country.count, country.count,
                ) +
                    (country.bestPingMs?.let { ping ->
                        " · " + stringResource(R.string.vpnmode_country_best_ping, ping)
                    } ?: "") +
                    " · " + stringResource(R.string.vpnmode_suggestion_distance, suggestion.distanceKm),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(12.dp))
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(50))
                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f))
                .padding(horizontal = 12.dp, vertical = 7.dp),
        ) {
            Text(
                text = stringResource(R.string.vpnmode_suggestion_use),
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Live dashboard rows
// ---------------------------------------------------------------------------


@Composable
private fun PrivacyCard(egressState: EgressUiState) {
    // v2.1.3 simplicity: the volunteer-server warning stays
    // visible (it changes what the user should do); the rest is
    // one tap away under Details, collapsed by default.
    var detailsExpanded by remember { mutableStateOf(false) }
    val interaction = remember { MutableInteractionSource() }
    val expandStateDescription = stringResource(
        if (detailsExpanded) R.string.v2_collapse else R.string.v2_expand,
    )
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.WarningAmber,
                    contentDescription = null,
                    tint = ScoreColors.warningText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.vpnmode_privacy_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            Spacer(Modifier.height(10.dp))
            Text(
                text = stringResource(R.string.vpnmode_privacy_monitoring),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.vpnmode_privacy_vpngate),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (egressState.poolHttpFallback) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = stringResource(R.string.vpnmode_privacy_http_fallback),
                    style = MaterialTheme.typography.bodySmall,
                    color = ScoreColors.warningText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
                )
            }
            Spacer(Modifier.height(4.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    // 48 dp minimum touch target (v2.1.4): text +
                    // 6 dp padding measured ~32 dp tall.
                    .heightIn(min = 48.dp)
                    .semantics { stateDescription = expandStateDescription }
                    .pressScale(scale = 0.99f, interactionSource = interaction)
                    .clickable(
                        interactionSource = interaction,
                        indication = null,
                        role = Role.Button,
                    ) { detailsExpanded = !detailsExpanded }
                    .padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.v213h_details),
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    imageVector = if (detailsExpanded) {
                        Icons.Rounded.ExpandLess
                    } else {
                        Icons.Rounded.ExpandMore
                    },
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(22.dp),
                )
            }
            AnimatedVisibility(
                visible = detailsExpanded,
                enter = fadeIn() + expandVertically(),
                exit = fadeOut() + shrinkVertically(),
            ) {
                Column {
                    Text(
                        text = stringResource(R.string.vpnmode_privacy_riseup),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = stringResource(R.string.vpnmode_privacy_future),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun SourcesCard(egressState: EgressUiState) {
    val context = LocalContext.current
    // License inventory is reference material: collapsed by
    // default, one tap away (v2.1.3 simplicity).
    var licensesExpanded by remember { mutableStateOf(false) }
    val licensesInteraction = remember { MutableInteractionSource() }
    val licensesStateDescription = stringResource(
        if (licensesExpanded) R.string.v2_collapse else R.string.v2_expand,
    )
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.Dns,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.vpnmode_sources_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            Spacer(Modifier.height(10.dp))
            DetailLine(
                stringResource(R.string.vpnmode_sources_vpngate),
                egressState.vpnGateCount.toString(),
            )
            Text(
                text = stringResource(R.string.vpnmode_sources_vpngate_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            DetailLine(
                stringResource(R.string.vpnmode_sources_riseup),
                egressState.riseupCount.toString(),
            )
            Text(
                text = stringResource(R.string.vpnmode_sources_riseup_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(6.dp))
            val donateInteraction = remember { MutableInteractionSource() }
            TextButton(
                onClick = {
                    runCatching {
                        context.startActivity(
                            Intent(Intent.ACTION_VIEW, Uri.parse(RiseupClient.DONATION_URL)),
                        )
                    }
                },
                interactionSource = donateInteraction,
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .pressScale(interactionSource = donateInteraction),
            ) {
                Text(stringResource(R.string.vpnmode_sources_riseup_donate))
            }
            Spacer(Modifier.height(4.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    // 48 dp minimum touch target (v2.1.4).
                    .heightIn(min = 48.dp)
                    .semantics { stateDescription = licensesStateDescription }
                    .pressScale(scale = 0.99f, interactionSource = licensesInteraction)
                    .clickable(
                        interactionSource = licensesInteraction,
                        indication = null,
                        role = Role.Button,
                    ) { licensesExpanded = !licensesExpanded }
                    .padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.v213h_details),
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    imageVector = if (licensesExpanded) {
                        Icons.Rounded.ExpandLess
                    } else {
                        Icons.Rounded.ExpandMore
                    },
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(22.dp),
                )
            }
            AnimatedVisibility(
                visible = licensesExpanded,
                enter = fadeIn() + expandVertically(),
                exit = fadeOut() + shrinkVertically(),
            ) {
                Text(
                    text = stringResource(R.string.vpnmode_sources_licenses),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun ImportCard(
    egressState: EgressUiState,
    importedConfigs: List<Pair<String, String>>,
    onImportConfig: (String, String) -> Unit,
    onRemoveImport: (String) -> Unit,
) {
    val context = LocalContext.current
    val launcher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            val name = queryDisplayName(context, uri) ?: "Imported config"
            val text = context.contentResolver.openInputStream(uri)
                ?.bufferedReader()?.use { it.readText() }
                ?: return@runCatching
            onImportConfig(name, text)
        }
    }
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.UploadFile,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.vpnmode_import_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(R.string.vpnmode_import_sub),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            egressState.importError?.let { error ->
                Spacer(Modifier.height(6.dp))
                Text(
                    text = error,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            Spacer(Modifier.height(12.dp))
            val importInteraction = remember { MutableInteractionSource() }
            OutlinedButton(
                onClick = { launcher.launch(arrayOf("*/*")) },
                shape = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonShape(),
                interactionSource = importInteraction,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = com.appcontrol.pro.ui.v2.theme.innerGeometry().buttonHeightPrimary)
                    .pressScale(interactionSource = importInteraction),
            ) {
                Icon(
                    imageVector = Icons.Rounded.UploadFile,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(7.dp))
                Text(stringResource(R.string.vpnmode_import_button), fontWeight = FontWeight.SemiBold)
            }
            importedConfigs.forEach { (id, name) ->
                Spacer(Modifier.height(8.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
                        .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f))
                        .padding(start = 12.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.UploadFile,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = name,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    val removeInteraction = remember(id) { MutableInteractionSource() }
                    TextButton(
                        onClick = { onRemoveImport(id) },
                        interactionSource = removeInteraction,
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .pressScale(interactionSource = removeInteraction),
                    ) {
                        Text(stringResource(R.string.vpnmode_import_remove))
                    }
                }
            }
        }
    }
}

private fun queryDisplayName(context: android.content.Context, uri: Uri): String? =
    runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
    }.getOrNull()

// ---------------------------------------------------------------------------
// Small shared pieces
// ---------------------------------------------------------------------------


@Composable
private fun TrustChip(trust: TrustLabel) {
    val (labelRes, targetColor) = when (trust) {
        TrustLabel.KNOWN_OPERATOR -> R.string.vpnmode_trust_known to ScoreColors.Good
        TrustLabel.VOLUNTEER -> R.string.vpnmode_trust_volunteer to ScoreColors.Warning
        TrustLabel.USER_IMPORTED -> R.string.vpnmode_trust_imported to MaterialTheme.colorScheme.primary
    }
    // AA-safe text hue (vivid hues fail as text on light washes).
    val isDark = com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark
    val textTarget = when (trust) {
        TrustLabel.KNOWN_OPERATOR -> ScoreColors.goodText(isDark)
        TrustLabel.VOLUNTEER -> ScoreColors.warningText(isDark)
        TrustLabel.USER_IMPORTED -> MaterialTheme.colorScheme.primary
    }
    val motionScale = rememberMotionScale()
    val color by animateColorAsState(
        targetValue = textTarget,
        animationSpec = motionTween(MotionTokens.DurationStandard, motionScale),
        label = "trustChipColor",
    )
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(targetColor.copy(alpha = 0.16f))
            .padding(horizontal = 9.dp, vertical = 4.dp),
    ) {
        Text(
            text = stringResource(labelRes),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            color = color,
            maxLines = 1,
            softWrap = false,
            overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun sourceLabel(source: ServerSource): String = stringResource(
    when (source) {
        ServerSource.VPNGATE -> R.string.vpnmode_source_vpngate
        ServerSource.RISEUP -> R.string.vpnmode_source_riseup
        ServerSource.IMPORTED -> R.string.vpnmode_source_imported
    },
)


@Composable
private fun WarningBanner(text: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(com.appcontrol.pro.ui.v2.theme.innerGeometry().innerPanelShape())
            .background(ScoreColors.Warning.copy(alpha = 0.16f))
            .padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Rounded.WarningAmber,
            contentDescription = null,
            tint = ScoreColors.warningText(com.appcontrol.pro.ui.v2.theme.LocalGlassTokens.current.isDark),
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}


private fun formatSessionDuration(ms: Long): String {
    val totalSec = ms / 1000
    val h = totalSec / 3600
    val m = (totalSec % 3600) / 60
    val s = totalSec % 60
    return if (h > 0) "%d:%02d:%02d".format(h, m, s) else "%02d:%02d".format(m, s)
}

private fun formatBytes(bytes: Long): String = when {
    bytes >= 1_000_000_000 -> "%.1f GB".format(bytes / 1e9)
    bytes >= 1_000_000 -> "%.1f MB".format(bytes / 1e6)
    bytes >= 1_000 -> "%.1f KB".format(bytes / 1e3)
    else -> "$bytes B"
}

@Preview(showBackground = true, backgroundColor = 0xFF0B1210, heightDp = 1400)
@Composable
private fun GlobalVpnScreenPreview() {
    AmarV2Theme {
        GlobalVpnScreen(
            state = NetworkTrackingUiState(
                trackingEnabled = true,
                monitoringStatus = com.appcontrol.pro.v2.platform.MonitoringStatus.ON,
                serviceRunning = true,
                protectionsActive = true,
            ),
            egressState = EgressUiState(),
            importedConfigs = emptyList(),
            onBack = {},
            onSelectDirect = {},
            onSelectCountry = {},
            onAcceptSuggestion = {},
            onConnect = {},
            onStopVpn = {},
            onRefreshPool = {},
            onSearchQuery = {},
            onImportConfig = { _, _ -> },
            onRemoveImport = {},
            onToggleBypass = { _, _ -> },
            onOpenMonitoring = {},
        )
    }
}
