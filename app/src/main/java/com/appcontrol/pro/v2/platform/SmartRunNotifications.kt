package com.appcontrol.pro.v2.platform

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.media.AudioAttributes
import android.media.RingtoneManager
import android.net.Uri
import android.provider.Settings
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.appcontrol.pro.R
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.ScanReport
import com.appcontrol.pro.v2.engine.AppDetailsTarget
import com.appcontrol.pro.v2.engine.DangerNotificationPoster
import com.appcontrol.pro.v2.engine.DangerNotifierCore
import com.appcontrol.pro.v2.engine.DangerSource
import com.appcontrol.pro.v2.engine.ThreatDeepLink
import com.appcontrol.pro.v2.engine.ThreatNotificationContentBuilder
import com.appcontrol.pro.v2.engine.ThreatStrings

/**
 * Threat + Smart Run notifications.
 *
 * Threat layout (design ref 15, Jit 7 Dec 2026 22:14): Amar Security icon,
 * red "⚠ Threat Detected" title, bold headline ("Suspicious application
 * detected"), then App / Detection / Evidence / Action-recommended lines,
 * with "Review Threat" (opens that danger's detail sheet) and "App
 * Details" (system App info) actions. CRITICAL/HIGH post on the
 * high-importance red-accented channel; MEDIUM/LOW on the default channel.
 * Tap = Review Threat.
 *
 * Deep link: MainActivity receives [ThreatDeepLink.EXTRA_DANGER_ID],
 * [ThreatDeepLink.EXTRA_DANGER_KIND], [RemovalActions.EXTRA_PACKAGE] and
 * [RemovalActions.EXTRA_OPEN_DANGERS]; the coordinator wires it to
 * DashboardViewModel.selectDangerById (spec in the handoff report).
 *
 * Posting goes through [DangerNotifier] (dedupe + composition); this
 * object only builds and posts. If POST_NOTIFICATIONS is denied (Android
 * 13+), posting silently no-ops and dangers still show in-app — the
 * dedupe store records the attempt so the user is not spammed later if
 * permission is granted mid-incident (a severity escalation re-notifies).
 */
object SmartRunNotifications {

    /** Legacy channel kept for auto-removal records. */
    const val CHANNEL_ID = "smart_run"
    const val CHANNEL_NAME = "Smart Run"

    const val CHANNEL_THREAT_HIGH = "threat_alerts"
    const val CHANNEL_THREAT_DEFAULT = "threat_alerts_low"

    /**
     * Dedicated MALWARE-category channels (v2.1.2, Jit 8 Dec 2026):
     * high importance, alarm sound + ~10 s vibration, red lights.
     * Android freezes a channel's sound/vibration at creation, so
     * the in-app sound/vibration toggles route between variants
     * ([MalwareChannelVariant]); every variant stays
     * IMPORTANCE_HIGH so heads-up survives both toggles off. No
     * variant bypasses Do Not Disturb.
     *
     * v2.1.3: channel ids carry a _v2 suffix so upgraded installs
     * pick up the ~10 s vibration pattern (the v2.1.2 channels
     * froze a 1.8 s pattern at creation); legacy ids are deleted
     * in [ensureChannels].
     */
    const val CHANNEL_MALWARE = "malware_alerts_v2"
    const val CHANNEL_MALWARE_NO_SOUND = "malware_alerts_no_sound_v2"
    const val CHANNEL_MALWARE_NO_VIBRATION = "malware_alerts_no_vibration_v2"
    const val CHANNEL_MALWARE_SILENT = "malware_alerts_silent_v2"

    /** v2.1.2 malware channel ids (1.8 s pattern), deleted on upgrade. */
    private val LEGACY_MALWARE_CHANNELS = listOf(
        "malware_alerts",
        "malware_alerts_no_sound",
        "malware_alerts_no_vibration",
        "malware_alerts_silent",
    )

    /** ~10 s malware vibration pattern (pure definition in the core). */
    private val MALWARE_VIBRATION_PATTERN =
        com.appcontrol.pro.v2.engine.MalwareAlarmPattern.VIBRATION_PATTERN_MS

    /**
     * Calm install-check results (Worker M): Safe verdicts and
     * deduped still-needs-attention summaries. Low importance,
     * no sound/vibration — a Safe result must never alarm.
     */
    const val CHANNEL_INSTALL_CHECKS = "install_checks"

    private const val ID_REMOVAL_BASE = 4300

    /** Install-check result ids (outside threat/removal ranges). */
    private const val ID_INSTALL_BASE = 15_000
    private const val ID_SCAN_COMPLETE = 16_500
    private val DANGER_RED = Color.rgb(198, 40, 40)

    /** Green accent for Safe install results. */
    private val SAFE_GREEN = Color.rgb(46, 125, 50)

    /** Red accent for THREAT tier (design ref 15). */
    private val THREAT_RED = Color.rgb(183, 28, 28)

    /** Extreme red accent for MALWARE-category alerts. */
    private val MALWARE_RED = Color.rgb(211, 47, 47)

    /** Red/orange accent for SECURITY tier. */
    private val SECURITY_ORANGE_RED = Color.rgb(216, 67, 21)

    /** Orange accent for WARNING tier. */
    private val WARNING_ORANGE = Color.rgb(239, 108, 0)

    /** Notification group key: per-danger children + one summary header. */
    const val GROUP_KEY = "amar_threat_alerts"

    private fun tierColor(tier: com.appcontrol.pro.v2.engine.AlertTier): Int = when (tier) {
        com.appcontrol.pro.v2.engine.AlertTier.THREAT -> THREAT_RED
        com.appcontrol.pro.v2.engine.AlertTier.SECURITY -> SECURITY_ORANGE_RED
        com.appcontrol.pro.v2.engine.AlertTier.WARNING -> WARNING_ORANGE
    }

    fun ensureChannel(context: Context) = ensureChannels(context)

    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        // v2.1.3: drop the v2.1.2 malware channels (frozen 1.8 s
        // vibration) so the _v2 channels with the ~10 s pattern
        // are the only malware channels in system settings.
        LEGACY_MALWARE_CHANNELS.forEach { legacyId ->
            runCatching { manager.deleteNotificationChannel(legacyId) }
        }
        val strings = runCatching { loadThreatStrings(context) }.getOrNull()
        if (manager.getNotificationChannel(CHANNEL_THREAT_HIGH) == null) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_THREAT_HIGH,
                    strings?.channelHighName ?: "Threat alerts",
                    NotificationManager.IMPORTANCE_HIGH,
                ).apply {
                    description = strings?.channelDescription
                        ?: "Immediate alerts when Amar Security detects a threat"
                    enableLights(true)
                    lightColor = THREAT_RED
                },
            )
        }
        if (manager.getNotificationChannel(CHANNEL_THREAT_DEFAULT) == null) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_THREAT_DEFAULT,
                    strings?.channelDefaultName ?: "Security notices",
                    NotificationManager.IMPORTANCE_DEFAULT,
                ).apply {
                    description = strings?.channelDescription
                        ?: "Immediate alerts when Amar Security detects a threat"
                },
            )
        }
        if (manager.getNotificationChannel(CHANNEL_ID) == null) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    CHANNEL_NAME,
                    NotificationManager.IMPORTANCE_HIGH,
                ).apply {
                    description = "Smart Scan danger alerts and auto-removal records"
                },
            )
        }
        if (manager.getNotificationChannel(CHANNEL_INSTALL_CHECKS) == null) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_INSTALL_CHECKS,
                    runCatching {
                        context.getString(R.string.v214m_install_channel_name)
                    }.getOrDefault("App install checks"),
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = runCatching {
                        context.getString(R.string.v214m_install_channel_desc)
                    }.getOrDefault("Result of each new or updated app check")
                    setSound(null, null)
                    enableVibration(false)
                    setShowBadge(false)
                },
            )
        }
        // Default malware channel exists from first launch so it is
        // visible in system notification settings; toggle variants
        // are created lazily at post time (see ensureMalwareChannel).
        ensureMalwareChannel(
            context,
            com.appcontrol.pro.v2.engine.MalwareChannelVariant.SOUND_AND_VIBRATION,
        )
    }

    /** Channel id for a malware-alert toggle variant. */
    fun malwareChannelId(
        variant: com.appcontrol.pro.v2.engine.MalwareChannelVariant,
    ): String = when (variant) {
        com.appcontrol.pro.v2.engine.MalwareChannelVariant.SOUND_AND_VIBRATION ->
            CHANNEL_MALWARE
        com.appcontrol.pro.v2.engine.MalwareChannelVariant.SOUND_ONLY ->
            CHANNEL_MALWARE_NO_VIBRATION
        com.appcontrol.pro.v2.engine.MalwareChannelVariant.VIBRATION_ONLY ->
            CHANNEL_MALWARE_NO_SOUND
        com.appcontrol.pro.v2.engine.MalwareChannelVariant.SILENT ->
            CHANNEL_MALWARE_SILENT
    }

    /**
     * Creates the malware channel for [variant] when missing.
     * Sound: the system default alarm tone (clear alert sound; no
     * bundled tone ships in res/raw), played as a notification so
     * notification volume and Do Not Disturb still govern it —
     * DND is never bypassed (bypassDnd is never set, usage stays
     * USAGE_NOTIFICATION). Vibration: [MALWARE_VIBRATION_PATTERN]
     * (~10 s of strong pulses together with the alarm sound;
     * the system governs it under DND/ringer mode).
     */
    fun ensureMalwareChannel(
        context: Context,
        variant: com.appcontrol.pro.v2.engine.MalwareChannelVariant,
    ) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val channelId = malwareChannelId(variant)
        if (manager.getNotificationChannel(channelId) != null) return
        val strings = runCatching { loadThreatStrings(context) }.getOrNull()
        val name = when (variant) {
            com.appcontrol.pro.v2.engine.MalwareChannelVariant.SOUND_AND_VIBRATION ->
                strings?.channelMalwareName?.takeIf { it.isNotBlank() }
            com.appcontrol.pro.v2.engine.MalwareChannelVariant.SOUND_ONLY ->
                strings?.channelMalwareNoVibrationName?.takeIf { it.isNotBlank() }
            com.appcontrol.pro.v2.engine.MalwareChannelVariant.VIBRATION_ONLY ->
                strings?.channelMalwareNoSoundName?.takeIf { it.isNotBlank() }
            com.appcontrol.pro.v2.engine.MalwareChannelVariant.SILENT ->
                strings?.channelMalwareSilentName?.takeIf { it.isNotBlank() }
        } ?: "Malware alerts"
        val soundOn = variant ==
            com.appcontrol.pro.v2.engine.MalwareChannelVariant.SOUND_AND_VIBRATION ||
            variant == com.appcontrol.pro.v2.engine.MalwareChannelVariant.SOUND_ONLY
        val vibrationOn = variant ==
            com.appcontrol.pro.v2.engine.MalwareChannelVariant.SOUND_AND_VIBRATION ||
            variant == com.appcontrol.pro.v2.engine.MalwareChannelVariant.VIBRATION_ONLY
        manager.createNotificationChannel(
            NotificationChannel(
                channelId,
                name,
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = strings?.channelMalwareDescription?.takeIf { it.isNotBlank() }
                    ?: "Extreme alerts when Amar Security finds malware"
                enableLights(true)
                lightColor = MALWARE_RED
                if (soundOn) {
                    val soundUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
                        ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
                    setSound(
                        soundUri,
                        AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                            .build(),
                    )
                } else {
                    setSound(null, null)
                }
                enableVibration(vibrationOn)
                if (vibrationOn) vibrationPattern = MALWARE_VIBRATION_PATTERN
                // Do Not Disturb stays in the user's control:
                // bypassDnd is never set on malware channels.
            },
        )
    }

    /** Malware channel id for the current in-app toggles (created on demand). */
    private fun malwareChannelFor(context: Context): String {
        val variant = com.appcontrol.pro.v2.engine.MalwareAlertPolicy
            .variantFor(MalwareAlertSettings.prefs(context))
        ensureMalwareChannel(context, variant)
        return malwareChannelId(variant)
    }

    /** Localized notification templates (device locale; BN strings ship in values-bn). */
    fun loadThreatStrings(context: Context): ThreatStrings {
        fun s(id: Int) = context.getString(id)
        return ThreatStrings(
            threatDetectedTitle = s(R.string.notif_threat_detected_title),
            securityAlertTitle = s(R.string.notif_security_alert_title),
            warningTitle = s(R.string.notif_warning_title),
            malwareTitle = s(R.string.notif_malware_detected_title),
            malwareSummaryTitle = s(R.string.notif_malware_summary_title),
            channelMalwareName = s(R.string.notif_channel_malware),
            channelMalwareNoSoundName = s(R.string.notif_channel_malware_no_sound),
            channelMalwareNoVibrationName = s(R.string.notif_channel_malware_no_vibration),
            channelMalwareSilentName = s(R.string.notif_channel_malware_silent),
            channelMalwareDescription = s(R.string.notif_channel_malware_desc),
            suspiciousAppHeadline = s(R.string.notif_threat_headline_app),
            deviceIssueHeadline = s(R.string.notif_threat_headline_device),
            appLine = s(R.string.notif_threat_app_line),
            deviceLine = s(R.string.notif_threat_device_line),
            detectionLine = s(R.string.notif_threat_detection_line),
            evidenceLine = s(R.string.notif_threat_evidence_line),
            actionLine = s(R.string.notif_threat_action_line),
            reviewImmediately = s(R.string.notif_threat_action_review_now),
            reviewSoon = s(R.string.notif_threat_action_review_soon),
            checkInApp = s(R.string.notif_threat_action_check_app),
            reviewThreatAction = s(R.string.notif_threat_review_action),
            appDetailsAction = s(R.string.notif_threat_app_details_action),
            summaryTitle = s(R.string.notif_threat_summary_title),
            summaryLine = s(R.string.notif_threat_summary_line),
            channelHighName = s(R.string.notif_channel_threat_high),
            channelDefaultName = s(R.string.notif_channel_threat_default),
            channelDescription = s(R.string.notif_channel_threat_desc),
            detectionByKind = mapOf(
                DangerKind.OFFLINE_MALWARE to s(R.string.notif_detect_offline_malware),
                DangerKind.KNOWN_SPYWARE to s(R.string.notif_detect_known_spyware),
                DangerKind.KNOWN_STALKERWARE to s(R.string.notif_detect_known_stalkerware),
                DangerKind.FLAGGED_COUNTRY to s(R.string.notif_detect_flagged_country),
                DangerKind.NETWORK_THREAT_FEED to s(R.string.notif_detect_network_threat_feed),
                DangerKind.SENSITIVE_COMBO to s(R.string.notif_detect_sensitive_combo),
                DangerKind.HIDDEN_APP to s(R.string.notif_detect_hidden_app),
                DangerKind.SIDELOADED_RISK to s(R.string.notif_detect_sideloaded_risk),
                DangerKind.ACCESSIBILITY_ACTIVE to s(R.string.notif_detect_accessibility),
                DangerKind.DEVICE_ADMIN_ACTIVE to s(R.string.notif_detect_device_admin),
                DangerKind.BEHAVIOR_ANOMALY to s(R.string.notif_detect_behavior_anomaly),
                DangerKind.EXCESS_NOTIFICATIONS to s(R.string.notif_detect_excess_notifications),
                DangerKind.EXCESS_BG_DATA to s(R.string.notif_detect_excess_bg_data),
                DangerKind.EXCESS_BG_BATTERY to s(R.string.notif_detect_excess_bg_battery),
                DangerKind.DEVICE_POSTURE to s(R.string.notif_detect_device_posture),
            ),
        )
    }

    // -----------------------------------------------------------------------
    // Threat notifications (posted via DangerNotifierCore)
    // -----------------------------------------------------------------------

    /** Posts one threat notification (design ref 15). Returns its notification id. */
    fun postThreat(context: Context, danger: Danger): Int {
        ensureChannels(context)
        val strings = loadThreatStrings(context)
        val content = ThreatNotificationContentBuilder.build(danger, strings)
        val id = DangerNotifierCore.threatNotificationId(
            com.appcontrol.pro.v2.engine.DangerDedupe.keyFor(danger),
        )
        // Category routing (v2.1.2): MALWARE posts on the extreme
        // malware channel (sound + vibration per the in-app
        // toggles, heads-up, max priority, extreme red). WARNING
        // keeps the standard tier channels — calm,
        // no extreme alarm treatment.
        val isMalware = com.appcontrol.pro.v2.engine.MalwareAlertPolicy
            .usesMalwareChannel(content.category)
        val channel = when {
            isMalware -> malwareChannelFor(context)
            content.highImportance -> CHANNEL_THREAT_HIGH
            else -> CHANNEL_THREAT_DEFAULT
        }
        val reviewIntent = dangerDetailIntent(context, content.deepLink)
        val reviewPending = pendingIntent(context, id, reviewIntent)

        val color = if (isMalware) MALWARE_RED else tierColor(content.tier)
        val title = coloredTitle(content.title, color)
        val bigText = SpannableStringBuilder().apply {
            append(content.headline, StyleSpan(Typeface.BOLD), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            content.bodyLines.forEach { line -> append("\n").append(line) }
        }
        val builder = NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(content.collapsedText)
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .setBigContentTitle(title)
                    .bigText(bigText),
            )
            .setPriority(
                when {
                    isMalware -> NotificationCompat.PRIORITY_MAX
                    content.highImportance -> NotificationCompat.PRIORITY_HIGH
                    else -> NotificationCompat.PRIORITY_DEFAULT
                },
            )
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setColor(color)
            .setGroup(GROUP_KEY)
            .setAutoCancel(true)
            .setContentIntent(reviewPending)
            .addAction(0, strings.reviewThreatAction, reviewPending)
        appIconBitmap(context)?.let { builder.setLargeIcon(it) }
        content.appDetails?.let { target ->
            builder.addAction(
                0,
                strings.appDetailsAction,
                pendingIntent(context, id + 40_000, appDetailsIntent(target)),
            )
        }
        notify(context, id, builder.build())
        return id
    }

    /**
     * Posts/updates the notification-group summary header. The header
     * lists every active danger (app + detection); each danger also has
     * its own child alert underneath, tappable to its own Threat
     * Details. Tapping the header opens the most severe danger.
     */
    fun postThreatSummary(context: Context, dangers: List<Danger>): Int {
        ensureChannels(context)
        val strings = loadThreatStrings(context)
        val id = DangerNotifierCore.SUMMARY_NOTIFICATION_ID
        val worstTier = dangers.map { com.appcontrol.pro.v2.engine.DangerTierMapping.tierFor(it) }
            .minByOrNull { it.ordinal } ?: com.appcontrol.pro.v2.engine.AlertTier.WARNING
        val high = dangers.any { com.appcontrol.pro.v2.engine.DangerTierMapping.highImportanceFor(it) }
        // Category routing (v2.1.2): with malware active, the group
        // header rides the extreme malware channel with the malware
        // title/color; otherwise the standard tier channels apply.
        val hasMalware = com.appcontrol.pro.v2.engine.MalwareAlertPolicy
            .summaryUsesMalwareChannel(dangers)
        val channel = when {
            hasMalware -> malwareChannelFor(context)
            high -> CHANNEL_THREAT_HIGH
            else -> CHANNEL_THREAT_DEFAULT
        }
        val color = if (hasMalware) MALWARE_RED else tierColor(worstTier)
        val titleText = ThreatNotificationContentBuilder.summaryTitleFor(dangers, strings)
        val title = coloredTitle(titleText, color)
        val lines = ThreatNotificationContentBuilder.summaryLines(dangers, strings)
        val link = ThreatDeepLink.forSummary(dangers)
        val reviewPending = link?.let { pendingIntent(context, id, dangerDetailIntent(context, it)) }

        val inbox = NotificationCompat.InboxStyle().setBigContentTitle(title)
        lines.take(8).forEach { inbox.addLine(it) }
        if (lines.size > 8) inbox.setSummaryText("+${lines.size - 8}")

        val builder = NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(lines.firstOrNull() ?: titleText)
            .setStyle(inbox)
            .setPriority(
                when {
                    hasMalware -> NotificationCompat.PRIORITY_MAX
                    high -> NotificationCompat.PRIORITY_HIGH
                    else -> NotificationCompat.PRIORITY_DEFAULT
                },
            )
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setColor(color)
            .setGroup(GROUP_KEY)
            .setGroupSummary(true)
            .setAutoCancel(true)
        appIconBitmap(context)?.let { builder.setLargeIcon(it) }
        if (reviewPending != null) {
            builder.setContentIntent(reviewPending)
            builder.addAction(0, strings.reviewThreatAction, reviewPending)
        }
        notify(context, id, builder.build())
        return id
    }

    fun cancel(context: Context, notificationId: Int) {
        runCatching { NotificationManagerCompat.from(context).cancel(notificationId) }
    }

    /** True when the user has notifications enabled for Amar Security. */
    fun areNotificationsEnabled(context: Context): Boolean =
        runCatching { NotificationManagerCompat.from(context).areNotificationsEnabled() }
            .getOrDefault(false)

    /** [DangerNotificationPoster] backed by this object. */
    fun poster(context: Context): DangerNotificationPoster {
        val appContext = context.applicationContext
        return object : DangerNotificationPoster {
            override fun postThreat(danger: Danger): Int = postThreat(appContext, danger)
            override fun postSummary(dangers: List<Danger>): Int = postThreatSummary(appContext, dangers)
            override fun cancel(notificationId: Int) = cancel(appContext, notificationId)
        }
    }

    // -----------------------------------------------------------------------
    // Intents
    // -----------------------------------------------------------------------

    /** MainActivity intent opening the dashboard with [link]'s danger selected. */
    fun dangerDetailIntent(context: Context, link: ThreatDeepLink): Intent =
        Intent(context, com.appcontrol.pro.MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(ThreatDeepLink.EXTRA_DANGER_ID, link.dangerId)
            putExtra(ThreatDeepLink.EXTRA_DANGER_KIND, link.kind.name)
            link.packageName?.let { putExtra(RemovalActions.EXTRA_PACKAGE, it) }
            if (link.openDangers) putExtra(RemovalActions.EXTRA_OPEN_DANGERS, true)
        }

    /** System App-info page for [target] ("App Details" action). */
    fun appDetailsIntent(target: AppDetailsTarget): Intent =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse(target.dataUri))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    // -----------------------------------------------------------------------
    // Legacy entry points (delegate to DangerNotifier: dedupe + composition)
    // -----------------------------------------------------------------------

    /** Summary notification after a scheduled scan finds dangers (now deduped). */
    fun notifyDangers(context: Context, report: ScanReport) {
        DangerNotifier.onDangersAsync(
            context, report.dangers, DangerSource.SCAN_COMPLETE,
            com.appcontrol.pro.v2.engine.ResolveScope.FullReport,
        )
    }

    /**
     * v2.1.8 Problem 4: ONE scan-complete summary after a
     * full scan — Protected (quiet) or threats-need-attention.
     * Danger alerts themselves already posted via the
     * notifier pipeline; this is the single completion line
     * that replaces any per-app Safe cards.
     */
    fun notifyScanComplete(context: Context, report: ScanReport) {
        ensureChannels(context)
        val threats = report.dangers.size
        val openIntent = Intent(
            context, com.appcontrol.pro.MainActivity::class.java,
        ).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val id = ID_SCAN_COMPLETE
        val title: String
        val body: String
        if (threats == 0) {
            title = context.getString(R.string.v218_scan_complete_safe_title)
            body = context.getString(
                R.string.v218_scan_complete_safe_body_fmt, report.appsScanned,
            )
        } else {
            title = context.getString(R.string.v218_scan_complete_danger_title)
            body = context.resources.getQuantityString(
                R.plurals.v218_scan_complete_danger_body, threats, threats,
            )
        }
        val builder = NotificationCompat.Builder(context, CHANNEL_INSTALL_CHECKS)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setColor(if (threats == 0) SAFE_GREEN else DANGER_RED)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent(context, id, openIntent))
        notify(context, id, builder.build())
    }

    /** Instant alert when a newly installed app scans as dangerous (now deduped). */
    fun notifyNewAppDangers(context: Context, label: String, dangers: List<Danger>) {
        DangerNotifier.onDangersAsync(context, dangers, DangerSource.INSTALL_SCAN)
    }

    // -----------------------------------------------------------------------
    // Install-check results (Worker M): always notify, calm for Safe
    // -----------------------------------------------------------------------

    /** Stable install-result id: an update's result replaces the install's. */
    fun installNotificationId(packageName: String): Int =
        ID_INSTALL_BASE + (packageName.hashCode() and 0x3FF)

    /**
     * Calm Safe result for a completed install/update check:
     * names the app, says no threats were found, tap opens the
     * dashboard. Posted synchronously by the worker so process
     * death cannot lose it.
     */
    fun notifyInstallSafe(
        context: Context,
        packageName: String,
        appLabel: String,
        kind: com.appcontrol.pro.v2.engine.InstallKind,
    ) {
        ensureChannels(context)
        val id = installNotificationId(packageName)
        val bodyRes = when (kind) {
            com.appcontrol.pro.v2.engine.InstallKind.UPDATE ->
                R.string.v214m_install_safe_update_body
            com.appcontrol.pro.v2.engine.InstallKind.PERMISSION_CHANGE ->
                R.string.v214m_install_safe_permission_body
            else -> R.string.v214m_install_safe_new_body
        }
        val openIntent = Intent(
            context, com.appcontrol.pro.MainActivity::class.java,
        ).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(
                com.appcontrol.pro.MainActivity.EXTRA_OPEN_ROUTE,
                com.appcontrol.pro.MainActivity.ROUTE_THREAT_HISTORY,
            )
        }
        val builder = NotificationCompat.Builder(context, CHANNEL_INSTALL_CHECKS)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(
                context.getString(R.string.v214m_install_safe_title_fmt, appLabel),
            )
            .setContentText(context.getString(bodyRes))
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText(context.getString(bodyRes)),
            )
            .setColor(SAFE_GREEN)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent(context, id, openIntent))
        appIconBitmap(context, packageName)?.let { builder.setLargeIcon(it) }
        notify(context, id, builder.build())
    }

    /**
     * Clean-download report (Jit, 19:20 IST): calm, silent
     * (low-importance install-checks channel, no sound or
     * vibration), result first — everything is OK. The island
     * shows the matching brief "Safe" transient.
     */
    fun notifyDownloadSafe(
        context: Context,
        fileName: String,
        appLabel: String,
    ) {
        ensureChannels(context)
        val id = downloadNotificationId(fileName)
        val openIntent = Intent(
            context, com.appcontrol.pro.MainActivity::class.java,
        ).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(
                com.appcontrol.pro.MainActivity.EXTRA_OPEN_ROUTE,
                com.appcontrol.pro.MainActivity.ROUTE_THREAT_HISTORY,
            )
        }
        val title = context.getString(R.string.v217_download_safe_title)
        val body = context.getString(
            R.string.v217_download_safe_body_fmt, fileName,
        )
        val builder = NotificationCompat.Builder(context, CHANNEL_INSTALL_CHECKS)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setColor(SAFE_GREEN)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent(context, id, openIntent))
        notify(context, id, builder.build())
    }

    private fun downloadNotificationId(fileName: String): Int =
        62000 + (fileName.hashCode() and 0x3FF)

    /**
     * Install check found dangers that were already alerted
     * before (dedupe suppressed re-alerts): one calm summary so
     * the check is never silent. Tap opens the primary
     * finding's Threat Details.
     */
    fun notifyInstallStillNeedsAttention(
        context: Context,
        primaryDanger: Danger,
        threatsFound: Int,
    ) {
        ensureChannels(context)
        val app = primaryDanger.app ?: return
        val id = installNotificationId(app.packageName)
        val body = context.resources.getQuantityString(
            R.plurals.v214m_install_attention_body, threatsFound, threatsFound,
        )
        val builder = NotificationCompat.Builder(context, CHANNEL_INSTALL_CHECKS)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(
                context.getString(
                    R.string.v214m_install_attention_title_fmt, app.label,
                ),
            )
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setColor(WARNING_ORANGE)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setAutoCancel(true)
            .setContentIntent(
                pendingIntent(
                    context, id,
                    dangerDetailIntent(context, ThreatDeepLink.forDanger(primaryDanger)),
                ),
            )
        appIconBitmap(context, app.packageName)?.let { builder.setLargeIcon(it) }
        notify(context, id, builder.build())
    }

    // -----------------------------------------------------------------------
    // Removal notifications (unchanged behavior, legacy channel)
    // -----------------------------------------------------------------------

    /** Removal record notification with Uninstall-fully / Undo actions. */
    fun notifyRemoval(context: Context, result: RemovalActions.AutoRemovalResult) {
        val app = result.danger.app ?: return
        ensureChannels(context)
        val id = ID_REMOVAL_BASE + (app.packageName.hashCode() and 0x3FF)
        val title = when (result.outcome) {
            RemovalActions.KIND_DISABLED -> "Disabled dangerous app: ${app.label}"
            RemovalActions.KIND_CONTAINED -> "Contained dangerous app: ${app.label}"
            RemovalActions.KIND_FAILED -> "Could not remove: ${app.label}"
            RemovalActions.KIND_NEEDS_CONFIRMATION -> "Remove dangerous app? ${app.label}"
            else -> return
        }
        val openIntent = RemovalActions.mainActivityIntent(context, openDangers = true)
        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(result.detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(result.detail))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent(context, id, openIntent))
        if (result.outcome == RemovalActions.KIND_NEEDS_CONFIRMATION) {
            // Tier-0: system uninstall confirmation (user taps Uninstall).
            val uninstallIntent = com.appcontrol.pro.v2.data.Tier0Actions.uninstallIntent(app.packageName)
            builder.addAction(
                0, "Uninstall",
                pendingIntent(context, id + 30_000, uninstallIntent),
            )
        }
        if (result.outcome == RemovalActions.KIND_DISABLED || result.outcome == RemovalActions.KIND_CONTAINED) {
            val uninstallIntent = RemovalActions.mainActivityIntent(
                context,
                smartRunAction = RemovalActions.ACTION_UNINSTALL_FULLY,
                packageName = app.packageName,
            )
            builder.addAction(
                0, "Uninstall fully",
                pendingIntent(context, id + 10_000, uninstallIntent),
            )
            if (result.outcome == RemovalActions.KIND_DISABLED) {
                val undoIntent = RemovalActions.mainActivityIntent(
                    context,
                    smartRunAction = RemovalActions.ACTION_UNDO_REMOVAL,
                    packageName = app.packageName,
                )
                builder.addAction(0, "Undo", pendingIntent(context, id + 20_000, undoIntent))
            }
        }
        notify(context, id, builder.build())
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    private fun coloredTitle(text: String, color: Int): CharSequence =
        SpannableStringBuilder(text).apply {
            setSpan(ForegroundColorSpan(color), 0, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            setSpan(StyleSpan(Typeface.BOLD), 0, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }

    private fun appIconBitmap(context: Context): Bitmap? =
        appIconBitmap(context, context.packageName)

    private fun appIconBitmap(context: Context, packageName: String): Bitmap? = runCatching {
        val drawable: Drawable = context.packageManager.getApplicationIcon(packageName)
        if (drawable is BitmapDrawable) {
            drawable.bitmap
        } else {
            val size = 192
            val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bitmap)
            drawable.setBounds(0, 0, size, size)
            drawable.draw(canvas)
            bitmap
        }
    }.getOrNull()

    private fun pendingIntent(context: Context, requestCode: Int, intent: Intent): PendingIntent =
        PendingIntent.getActivity(
            context,
            requestCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

    private fun notify(context: Context, id: Int, notification: android.app.Notification) {
        runCatching {
            NotificationManagerCompat.from(context).notify(id, notification)
        }
    }
}
