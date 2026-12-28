// SPDX-License-Identifier: Apache-2.0
package org.min.android.debug

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.min.android.MinApp
import org.min.android.node.pickWifiInterface
import org.min.android.service.MinService
import org.min.android.service.ShadeTransport
import timber.log.Timber

/**
 * TASK-821 K2: the hardware stand's switches inside Min, in the debug build
 * only (`src/debug`, merged into the debug manifest alone). Min has no
 * Bluetooth switch for a person (TASK-579), yet the service takes `ble=false`;
 * without it a scene has no "Wi-Fi only" inside Min (`plans/hardware-stand.md`
 * §2.2). The system radio is never touched.
 *
 * ```
 * adb shell am broadcast -a org.min.android.debug.STAND \
 *     -n org.min.android/.debug.StandReceiver --es cmd ble --ez on false
 * ```
 *
 * `ble` sends the service the same [MinService.ACTION_SET_TRANSPORT] the view
 * model sends for a Wi-Fi toggle, with Wi-Fi and the TCP nodes as they are,
 * and tells a live view model through [ShadeTransport], so Nearby drops the
 * Bluetooth links at once (`linksUp`, TASK-473). It holds until the next
 * restart of the service, which wants Bluetooth again (`MinApp.bleOn`).
 *
 * `history` measures a start with a long history ([StandHistory]).
 *
 * Another command (the history seeding of K6) is one more `cmd`.
 */
class StandReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION) return
        when (intent.getStringExtra(EXTRA_CMD)) {
            CMD_BLE -> {
                val on = intent.getBooleanExtra(EXTRA_ON, true)
                val app = context.applicationContext as MinApp
                val pending = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        setBle(app, on)
                    } finally {
                        pending.finish()
                    }
                }
            }
            CMD_HISTORY -> {
                val app = context.applicationContext as MinApp
                val pending = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        StandHistory.measure(app)
                    } finally {
                        pending.finish()
                    }
                }
            }
            else -> Timber.w("stand: unknown command")
        }
    }

    companion object {
        const val ACTION = "org.min.android.debug.STAND"
        const val EXTRA_CMD = "cmd"
        const val EXTRA_ON = "on"
        const val CMD_BLE = "ble"
        const val CMD_HISTORY = "history"

        /**
         * Bluetooth in Min [on] or off, the rest as it is. `false` when no
         * intent went: Wi-Fi is on with no interface to name (the view
         * model refuses the same), or the service could not be started.
         */
        internal fun setBle(
            app: MinApp,
            on: Boolean,
            wifiInterface: () -> String? = ::pickWifiInterface,
        ): Boolean {
            val wifi = app.wifiOn
            val tcpNodes = if (app.tcpOn) app.activeNodes else emptyList()
            val device = if (wifi) wifiInterface() else null
            if (wifi && device == null) {
                Timber.w("stand: ble=%b not sent, Wi-Fi has no interface", on)
                return false
            }
            val sent = runCatching {
                app.startService(
                    Intent(app, MinService::class.java)
                        .setAction(MinService.ACTION_SET_TRANSPORT)
                        .putExtra(MinService.EXTRA_WIFI, wifi)
                        .putExtra(MinService.EXTRA_BLE, on)
                        .putExtra(MinService.EXTRA_DEVICE, device)
                        .putExtra(MinService.EXTRA_TCP_NODES, tcpNodes.toTypedArray()),
                )
            }
            if (sent.isFailure) {
                Timber.w(sent.exceptionOrNull(), "stand: ble=%b not sent, service start refused", on)
                return false
            }
            ShadeTransport.applied.tryEmit(ShadeTransport.Applied(wifi, on))
            Timber.i("stand: ble=%b wifi=%b tcp=%d", on, wifi, tcpNodes.size)
            return true
        }
    }
}
