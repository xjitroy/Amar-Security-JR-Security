package com.appcontrol.pro.v2.engine

/**
 * Pure install/update trigger decision (unit-tested): PACKAGE_ADDED and
 * PACKAGE_REPLACED scan the changed package; Amar's own package never
 * scans itself; removals scan nothing (the diff poll clears state).
 * During an update both ADDED (EXTRA_REPLACING) and REPLACED fire —
 * the unique-work enqueue coalesces them into one check.
 *
 * Action strings are the platform constants' literal values so this
 * file stays Android-free for JVM tests.
 */
object PackageChangeDecision {

    const val ACTION_PACKAGE_ADDED = "android.intent.action.PACKAGE_ADDED"
    const val ACTION_PACKAGE_REPLACED = "android.intent.action.PACKAGE_REPLACED"

    fun shouldScan(action: String?, packageName: String?, ownPackage: String): Boolean {
        if (packageName.isNullOrBlank() || packageName == ownPackage) return false
        return action == ACTION_PACKAGE_ADDED || action == ACTION_PACKAGE_REPLACED
    }
}
