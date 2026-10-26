// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/** TASK-456 / TASK-471: what one tap on a transport button of the notification did. */
internal enum class ShadeOutcome {
    /** The new set is persisted and applied. */
    APPLIED,

    /** Wi-Fi asked for, but no Wi-Fi interface: nothing changed. */
    NO_WIFI_INTERFACE,

    /**
     * TASK-471: the device key is locked, so the node could not start again
     * once stopped: nothing is stopped, persisted or applied.
     */
    KEY_LOCKED,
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
 * @param persisted the persisted (Wi-Fi, Bluetooth) set.
 * @param wifiInterface the Wi-Fi interface to run on, `null` if none.
 * @param keyLocked the device key (DEK) is locked, so a node start would fail.
 * @param persist writes the new set where the buttons and the app read it.
 * @param apply stops what runs and starts [wifi]/[ble] on `device`.
 */
internal class ShadeToggle(
    private val persisted: () -> Pair<Boolean, Boolean>,
    private val wifiInterface: () -> String?,
    private val keyLocked: () -> Boolean,
    private val persist: (wifi: Boolean, ble: Boolean) -> Unit,
    private val apply: suspend (wifi: Boolean, ble: Boolean, device: String?) -> Unit,
) {
    /** One tap on the Wi-Fi button ([wifiTap]) or the Bluetooth one. */
    suspend fun tap(wifiTap: Boolean): ShadeOutcome {
        val (wifiOn, bleOn) = persisted()
        val (wifi, ble) = shadeToggle(wifiTap, wifiOn, bleOn)
        val device = if (wifi) wifiInterface() else null
        if (wifi && device == null) return ShadeOutcome.NO_WIFI_INTERFACE
        // TASK-471: an apply stops the node before it starts the new set, and
        // the start reads the sealed identity. With the key locked (Min in the
        // background) it would leave nothing running — and nothing to receive
        // messages on — until Min is opened, while the buttons read the new set.
        if (keyLocked()) return ShadeOutcome.KEY_LOCKED
        persist(wifi, ble)
        apply(wifi, ble, device)
        return ShadeOutcome.APPLIED
    }
}
