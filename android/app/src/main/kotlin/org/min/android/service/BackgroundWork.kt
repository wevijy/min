// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.net.toUri
import timber.log.Timber

/**
 * TASK-451: Min has no push server, so a message reaches a phone in the
 * background only while `MinService` runs. Doze and firmware such as MIUI
 * put it to sleep or kill it; the battery-optimization exemption and, on
 * Xiaomi, autostart are what keep it running.
 */

/** Whether the system leaves Min out of battery optimization. */
fun isBatteryExempt(context: Context): Boolean {
    val power = context.getSystemService(PowerManager::class.java) ?: return true
    return power.isIgnoringBatteryOptimizations(context.packageName)
}

/**
 * Whether the start offers the exemption sheet: only without the exemption
 * and only once — after any answer ([declinedBefore]) the start does not
 * ask again, the settings row stays.
 */
fun shouldOfferBatteryExemption(exempt: Boolean, declinedBefore: Boolean): Boolean =
    !exempt && !declinedBefore

/**
 * The system "let Min run in the background?" for this package. Play allows
 * a messenger without FCM to ask it directly (the manifest declares
 * `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` for it).
 */
@SuppressLint("BatteryLife")
fun batteryExemptionRequest(context: Context): Intent =
    Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, packageUri(context))

/**
 * Opens [batteryExemptionRequest]; a firmware without that screen gets the
 * list of battery optimizations instead, and a firmware without either gets
 * nothing, not a crash.
 */
fun openBatteryExemptionRequest(context: Context) {
    val attempts = listOf(
        batteryExemptionRequest(context),
        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
    )
    if (attempts.none { start(context, it) }) Timber.w("no battery optimization screen")
}

/** Where the autostart row leads on a Xiaomi-family phone. */
enum class AutostartTarget {
    /** MIUI's own autostart switch list. */
    MIUI_AUTOSTART,

    /** The system app info, when the firmware has no MIUI autostart screen. */
    APP_DETAILS,
}

/** MIUI's autostart screen; not every MIUI/HyperOS build carries it. */
internal val MIUI_AUTOSTART_ACTIVITY = ComponentName(
    "com.miui.securitycenter",
    "com.miui.permcenter.autostart.AutoStartManagementActivity",
)

/** `Build.MANUFACTURER` of Xiaomi, Redmi and POCO phones, lower-cased. */
private val XIAOMI_FAMILY = setOf("xiaomi", "redmi", "poco")

/**
 * The autostart target for [manufacturer], or `null` off the Xiaomi family,
 * where the row is not shown. [miuiAutostartResolves] — the MIUI screen is
 * on this phone.
 */
fun autostartTarget(manufacturer: String, miuiAutostartResolves: Boolean): AutostartTarget? = when {
    manufacturer.lowercase() !in XIAOMI_FAMILY -> null
    miuiAutostartResolves -> AutostartTarget.MIUI_AUTOSTART
    else -> AutostartTarget.APP_DETAILS
}

/**
 * The intent of the autostart row, or `null` off the Xiaomi family. The
 * MIUI screen is looked up before it is used (`<queries>` in the manifest
 * makes its package visible); without it, the app info.
 */
fun autostartIntent(context: Context, manufacturer: String = Build.MANUFACTURER): Intent? {
    val miui = Intent().setComponent(MIUI_AUTOSTART_ACTIVITY)
    val resolves = context.packageManager.resolveActivity(miui, 0) != null
    return when (autostartTarget(manufacturer, resolves)) {
        null -> null
        AutostartTarget.MIUI_AUTOSTART -> miui
        AutostartTarget.APP_DETAILS -> appDetails(context)
    }
}

/**
 * Opens [autostartIntent]. A MIUI screen that resolves can still refuse an
 * outside caller (`SecurityException` on some builds), and then the app
 * info opens instead.
 */
fun openAutostart(context: Context) {
    val intent = autostartIntent(context) ?: return
    if (!start(context, intent) && intent.component != null) start(context, appDetails(context))
}

/** TASK-633: Min's page in the system settings, where a permission refused for good is turned back on. */
fun openAppDetails(context: Context) {
    if (!start(context, appDetails(context))) Timber.w("no app details screen")
}

private fun appDetails(context: Context): Intent =
    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri(context))

private fun packageUri(context: Context): Uri = "package:${context.packageName}".toUri()

/** Starts [intent]; `false` when no screen takes it or the caller is refused. */
private fun start(context: Context, intent: Intent): Boolean = try {
    context.startActivity(intent)
    true
} catch (e: ActivityNotFoundException) {
    Timber.w(e, "no screen for %s", intent)
    false
} catch (e: SecurityException) {
    Timber.w(e, "refused: %s", intent)
    false
}
