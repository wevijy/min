// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import androidx.annotation.StringRes
import kotlinx.coroutines.CancellationException
import org.min.android.R
import uniffi.min_ffi.FfiException

/** TASK-456 / TASK-471: what one tap on a transport button of the notification did. */
internal enum class ShadeOutcome {
    /** The new set is persisted and applied. */
    APPLIED,

    /**
     * Wi-Fi asked for, but no Wi-Fi interface: nothing changed. TASK-480:
     * the notification says why, as for [WIFI_FAILED].
     */
    NO_WIFI_INTERFACE,

    /**
     * TASK-471: the device key is locked and the new set needs a node start
     * (TASK-477: the node is not running, or nothing would be left on):
     * nothing is stopped, persisted or applied.
     */
    KEY_LOCKED,

    /**
     * TASK-480: Wi-Fi was turned on and did not come up (no interface name,
     * no link-local address): the buttons went back to what runs.
     */
    WIFI_FAILED,

    /** TASK-480: the apply failed otherwise: the buttons went back to what runs. */
    START_FAILED,
}

/**
 * TASK-456: one tap on a transport button of the service notification. The
 * tapped transport flips, the other stays ([shadeToggle]); the new set is
 * persisted, then applied as [MinService]'s `ACTION_SET_TRANSPORT` applies it.
 *
 * TASK-471: while the device key is locked the tap is refused, not queued:
 * a change that lands later, when Min is opened, would surprise more than
 * a refusal that says to open Min now.
 *
 * TASK-477: unless the running node takes the new set by a switch, which
 * needs no key ([hot]).
 *
 * @param persisted the persisted (Wi-Fi, Bluetooth) set.
 * @param wifiInterface the Wi-Fi interface to run on, `null` if none.
 * @param keyLocked the device key (DEK) is locked, so a node start would fail.
 * @param hot the running node takes this set without a stop and a start.
 * @param persist writes the new set where the buttons and the app read it.
 * @param apply switches the running node to [wifi]/[ble] on `device`, or
 *   stops what runs and starts the new set.
 * @param running the (Wi-Fi, Bluetooth) set the node runs now; both off
 *   when no node runs.
 */
internal class ShadeToggle(
    private val persisted: () -> Pair<Boolean, Boolean>,
    private val wifiInterface: () -> String?,
    private val keyLocked: () -> Boolean,
    private val hot: (wifi: Boolean, ble: Boolean) -> Boolean,
    private val persist: (wifi: Boolean, ble: Boolean) -> Unit,
    private val apply: suspend (wifi: Boolean, ble: Boolean, device: String?) -> Unit,
    private val running: () -> Pair<Boolean, Boolean>,
) {
    /** One tap on the Wi-Fi button ([wifiTap]) or the Bluetooth one. */
    suspend fun tap(wifiTap: Boolean): ShadeOutcome {
        val (wifiOn, bleOn) = persisted()
        val (wifi, ble) = shadeToggle(wifiTap, wifiOn, bleOn)
        val device = if (wifi) wifiInterface() else null
        if (wifi && device == null) return ShadeOutcome.NO_WIFI_INTERFACE
        // TASK-471: an apply that stops the node starts the new set again, and
        // the start reads the sealed identity. With the key locked (Min in the
        // background) it would leave nothing running — and nothing to receive
        // messages on — until Min is opened, while the buttons read the new set.
        // TASK-477: a running node switches Wi-Fi/BLE without that, so only an
        // apply that needs a start asks the key.
        if (!hot(wifi, ble) && keyLocked()) return ShadeOutcome.KEY_LOCKED
        persist(wifi, ble)
        try {
            apply(wifi, ble, device)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // TASK-480: the buttons must not read a set that does not run.
            // A failed switch left the old set; a failed start left nothing.
            val (wifiRuns, bleRuns) = running()
            persist(wifiRuns, bleRuns)
            return shadeFailureOf(e, wifiTurnedOn = wifi && !wifiOn)
        }
        return ShadeOutcome.APPLIED
    }
}

/**
 * TASK-480: what kind of failure an apply hit. A Wi-Fi just turned on that
 * did not come up (`InvalidArgument`: no interface name; `Transport`: no
 * link-local address on it) is the phone off Wi-Fi; `DekLocked` is the key
 * locked between the probe and the start.
 */
internal fun shadeFailureOf(error: Exception, wifiTurnedOn: Boolean): ShadeOutcome = when {
    error is FfiException.DekLocked -> ShadeOutcome.KEY_LOCKED
    wifiTurnedOn && (error is FfiException.InvalidArgument || error is FfiException.Transport) ->
        ShadeOutcome.WIFI_FAILED
    else -> ShadeOutcome.START_FAILED
}

/**
 * TASK-480: the notification line that says why the last tap did not take,
 * `null` when it did. The kind of failure picks the text, never the raw FFI
 * message.
 */
@StringRes
internal fun shadeRefusalText(outcome: ShadeOutcome?): Int? = when (outcome) {
    ShadeOutcome.KEY_LOCKED -> R.string.svc_shade_locked
    ShadeOutcome.NO_WIFI_INTERFACE, ShadeOutcome.WIFI_FAILED -> R.string.svc_shade_wifi_failed
    ShadeOutcome.START_FAILED -> R.string.svc_shade_start_failed
    ShadeOutcome.APPLIED, null -> null
}
