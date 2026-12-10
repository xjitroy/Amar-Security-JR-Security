package com.appcontrol.pro.ui.v2.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.components.GlassCard
import com.appcontrol.pro.v2.platform.DetectedProblem
import com.appcontrol.pro.v2.platform.HealthCollector
import com.appcontrol.pro.v2.platform.HealthSnapshot
import com.appcontrol.pro.v2.platform.ProblemRules
import com.appcontrol.pro.v2.platform.ProblemSeverity
import com.appcontrol.pro.v2.platform.ReportBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Settings Problem Report card (Jit, 9 Dec 2026): real
 * detected problems from real app state; "Copy report"
 * puts the structured text on the clipboard for Jit to
 * paste to Ritu. Nothing is auto-sent.
 */
@Composable
internal fun ProblemReportCard(
    onCopyReport: (String) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var snapshot by remember { mutableStateOf<HealthSnapshot?>(null) }
    var problems by remember { mutableStateOf<List<DetectedProblem>>(emptyList()) }
    var expanded by remember { mutableStateOf(false) }
    var copied by remember { mutableStateOf(false) }

    fun runCheck() {
        copied = false
        scope.launch {
            val collected = withContext(Dispatchers.IO) {
                HealthCollector.collect(context)
            }
            snapshot = collected
            problems = ProblemRules.evaluate(collected)
        }
    }

    LaunchedEffect(Unit) { runCheck() }

    GlassCard(modifier = modifier.fillMaxWidth().testTag("problem_report_card")) {
        Column(
            modifier = Modifier.padding(
                com.appcontrol.pro.ui.v2.theme.innerGeometry().cardPadding + 2.dp,
            ),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.BugReport,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                )
                Spacer(Modifier.padding(horizontal = 4.dp))
                Text(
                    text = stringResource(R.string.v216_diag_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            Spacer(Modifier.height(8.dp))
            val status = ProblemRules.overallStatus(problems)
            val statusColor = when (status) {
                "Problem" -> MaterialTheme.colorScheme.error
                "Needs attention" -> MaterialTheme.colorScheme.tertiary
                else -> MaterialTheme.colorScheme.primary
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = if (status == "OK") {
                        Icons.Rounded.CheckCircle
                    } else {
                        Icons.Rounded.Warning
                    },
                    contentDescription = null,
                    tint = statusColor,
                )
                Spacer(Modifier.padding(horizontal = 4.dp))
                Text(
                    text = stringResource(
                        R.string.v216_diag_status_fmt,
                        status,
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = statusColor,
                    modifier = Modifier.testTag("problem_report_status"),
                )
            }
            snapshot?.let { snap ->
                Text(
                    text = stringResource(
                        R.string.v216_diag_checked_fmt,
                        ProblemRules.formatTime(snap.checkedAtMs),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(8.dp))
            if (problems.isEmpty()) {
                Text(
                    text = stringResource(R.string.v216_diag_none),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                val visible = if (expanded) problems else problems.take(5)
                visible.forEach { problem ->
                    Column(modifier = Modifier.padding(vertical = 4.dp)) {
                        Text(
                            text = problem.title,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = when (problem.severity) {
                                ProblemSeverity.PROBLEM ->
                                    MaterialTheme.colorScheme.error
                                ProblemSeverity.NEEDS_ATTENTION ->
                                    MaterialTheme.colorScheme.tertiary
                                ProblemSeverity.INFO ->
                                    MaterialTheme.colorScheme.onSurface
                            },
                        )
                        Text(
                            text = problem.evidence,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            text = problem.action,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                if (problems.size > 5) {
                    TextButton(
                        onClick = { expanded = !expanded },
                        modifier = Modifier.testTag("problem_report_expand"),
                    ) {
                        Text(
                            stringResource(
                                if (expanded) {
                                    R.string.v216_diag_show_less
                                } else {
                                    R.string.v216_diag_show_more_fmt
                                },
                                problems.size - 5,
                            ),
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                OutlinedButton(
                    onClick = { runCheck() },
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("problem_report_run_check"),
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null)
                    Spacer(Modifier.padding(horizontal = 4.dp))
                    Text(stringResource(R.string.v216_diag_run_check))
                }
                Button(
                    onClick = {
                        val snap = snapshot ?: return@Button
                        val report = ReportBuilder.build(snap, problems)
                        val clipboard = context.getSystemService(
                            Context.CLIPBOARD_SERVICE,
                        ) as? ClipboardManager
                        clipboard?.setPrimaryClip(
                            ClipData.newPlainText("Amar Security Problem Report", report),
                        )
                        copied = true
                        onCopyReport(report)
                    },
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("problem_report_copy"),
                ) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = null)
                    Spacer(Modifier.padding(horizontal = 4.dp))
                    Text(stringResource(R.string.v216_diag_copy))
                }
            }
            if (copied) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.v216_diag_copied),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.testTag("problem_report_copied"),
                )
            }
        }
    }
}
