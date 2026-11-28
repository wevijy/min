// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import org.min.android.MainActivity
import org.min.android.R

/**
 * TASK-585: the foreground-service type for the transports that are on.
 *
 * Android 15 gives `dataSync` six hours a day, and a service that does not
 * stop when they run out is killed — also when `connectedDevice` is set next
 * to it (measured on API 35 with the limit cut to 60 s: `FGS (dataSync) timed
 * out`, `ForegroundServiceDidNotStopInTimeException` 10 s later, then
 * `Time limit already exhausted` on every restart). So a local radio (Wi-Fi
 * neighbours or Bluetooth) runs the service as `connectedDevice` alone, which
 * has no daily limit; `dataSync` is left for a node reached over the internet
 * only. `connectedDevice` needs one of its permissions at start, and the
 * manifest's `CHANGE_WIFI_MULTICAST_STATE` is granted at install, so it starts
 * also before Bluetooth is allowed.
 */
internal fun foregroundTypeFor(ble: Boolean, wifi: Boolean): Int =
    if (ble || wifi) {
        ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
    } else {
        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
    }

/** TASK-585: the notification id of [postBackgroundLimitNotice]. */
internal const val LIMIT_NOTIF_ID = 4

/**
 * TASK-585: the daily `dataSync` limit ran out and Min stopped in the
 * background; opening Min resets the limit and brings the node back.
 */
internal fun postBackgroundLimitNotice(context: Context) {
    val open = Intent(context, MainActivity::class.java).addFlags(
        Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP,
    )
    val tap = PendingIntent.getActivity(
        context,
        LIMIT_NOTIF_ID,
        open,
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
    val notice = MinNotifications.serviceBuilder(context)
        .setOngoing(false)
        .setAutoCancel(true)
        .setContentTitle(context.getString(R.string.svc_limit_title))
        .setContentText(context.getString(R.string.svc_limit_text))
        .setStyle(
            androidx.core.app.NotificationCompat.BigTextStyle()
                .bigText(context.getString(R.string.svc_limit_text)),
        )
        .setContentIntent(tap)
        .build()
    context.getSystemService(NotificationManager::class.java).notify(LIMIT_NOTIF_ID, notice)
}
