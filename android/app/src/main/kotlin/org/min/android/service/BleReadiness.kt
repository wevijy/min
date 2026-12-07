// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.ScanCallback
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * TASK-395: why the BLE radio would not come up, so the screen can say so.
 * [BleRadioManager.start] gave up silently on each of these while the toggle
 * kept showing "on".
 */
enum class BleBlocker {
    /** The device has no Bluetooth adapter. */
    NO_ADAPTER,

    /** Bluetooth is switched off in the system. */
    ADAPTER_OFF,

    /** A runtime permission from [blePermissions] is not granted. */
    NO_PERMISSION,

    /**
     * TASK-395 item b: the system location switch is off, and up to
     * Android 11 a BLE scan returns nothing then, every grant in place.
     */
    LOCATION_OFF,

    /**
     * TASK-521: Bluetooth is on and allowed, but the system refused the
     * radio — advertising, the scan or the GATT server did not start
     * ([BleRadioHealth]). Switching Bluetooth off and on usually clears it.
     */
    RADIO_FAILED,
}

/**
 * TASK-521: whether the system refused the BLE radio since its last start.
 * [BleRadioManager] only logged these, and the screens said "on, searching"
 * over a radio that neither advertised nor scanned. Set by the radio's
 * callbacks, cleared at each start, read by the screens
 * ([withRadioFailure]).
 */
object BleRadioHealth {
    private val failedFlow = MutableStateFlow(false)
    val failed: StateFlow<Boolean> = failedFlow.asStateFlow()

    /** A new start: whatever failed before is tried again. */
    fun started() {
        failedFlow.value = false
    }

    /** `AdvertiseCallback.onStartFailure`; advertising already running is no failure. */
    fun advertiseFailed(errorCode: Int) {
        if (errorCode != AdvertiseCallback.ADVERTISE_FAILED_ALREADY_STARTED) failedFlow.value = true
    }

    /** `ScanCallback.onScanFailed`; a scan already running is no failure. */
    fun scanFailed(errorCode: Int) {
        if (errorCode != ScanCallback.SCAN_FAILED_ALREADY_STARTED) failedFlow.value = true
    }

    /** No GATT server, no scanner, or a start step threw and was rolled back. */
    fun refused() {
        failedFlow.value = true
    }
}

/**
 * TASK-521: [blocker] from the system state, else [BleBlocker.RADIO_FAILED]
 * when the radio was refused — a system cause is named first, it is the one
 * the person can fix by its own name.
 */
fun withRadioFailure(blocker: BleBlocker?, radioFailed: Boolean): BleBlocker? =
    blocker ?: BleBlocker.RADIO_FAILED.takeIf { radioFailed }

/**
 * TASK-534: what stops the radio now, the system's causes ([bleBlocker]) and
 * then the radio's own refusal ([BleRadioHealth]). The shade and the diag
 * line read this, as the screens read [withRadioFailure], so a refused radio
 * reads "not working" everywhere and not only on Nearby and Network.
 */
fun bleBlockerNow(context: Context): BleBlocker? =
    withRadioFailure(bleBlocker(context), BleRadioHealth.failed.value)

/**
 * The runtime permissions BLE needs on [sdk]: SCAN, ADVERTISE and CONNECT on
 * Android 12+, FINE_LOCATION before it (a pre-12 scan goes through location;
 * the manifest caps that permission at API 30).
 */
fun blePermissions(sdk: Int = Build.VERSION.SDK_INT): Array<String> =
    if (sdk >= Build.VERSION_CODES.S) {
        arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_CONNECT,
        )
    } else {
        arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
    }

/**
 * TASK-579: the last answer to a BLE permission request refused a
 * permission for good — after a second refusal or "Don't ask again" the
 * system answers a new request with "no" at once and shows nothing, so the
 * Bluetooth gate sends the person to Min's page in the settings instead.
 * Set by every BLE request (the start's and the gate's), cleared once the
 * grant is in place.
 */
object BlePermissionAnswer {
    private val forGoodFlow = MutableStateFlow(false)
    val refusedForGood: StateFlow<Boolean> = forGoodFlow.asStateFlow()

    /** [answer] is the request's result; [rationale] is `shouldShowRequestPermissionRationale` after it. */
    fun record(answer: Map<String, Boolean>, rationale: (String) -> Boolean) {
        forGoodFlow.value = refusedForGood(answer, rationale)
    }

    fun clear() {
        forGoodFlow.value = false
    }
}

/**
 * A refusal the system would still ask about again has its rationale set; a
 * refusal for good has not (the pattern of TASK-633's camera). An empty
 * [answer] — the request was cancelled — refuses nothing.
 */
internal fun refusedForGood(answer: Map<String, Boolean>, rationale: (String) -> Boolean): Boolean =
    answer.any { (permission, granted) -> !granted && !rationale(permission) }

/** The [blePermissions] this app does not hold yet. */
fun missingBlePermissions(context: Context, sdk: Int = Build.VERSION.SDK_INT): List<String> =
    blePermissions(sdk).filter {
        ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
    }

/** What stops the radio now, or `null` when nothing does. */
fun bleBlocker(context: Context): BleBlocker? {
    val adapter = (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter
        ?: return BleBlocker.NO_ADAPTER
    if (missingBlePermissions(context).isNotEmpty()) return BleBlocker.NO_PERMISSION
    // isEnabled needs no permission on API 31+, and BLUETOOTH (install-time)
    // before; asked after the permission check so a missing grant is named first.
    if (!adapter.isEnabled) return BleBlocker.ADAPTER_OFF
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S && !locationEnabled(context)) return BleBlocker.LOCATION_OFF
    return null
}

/**
 * The system location switch. From Android 12 the manifest declares
 * BLUETOOTH_SCAN `neverForLocation` and a scan does not depend on it.
 */
private fun locationEnabled(context: Context): Boolean {
    val manager = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return true
    return LocationManagerCompat.isLocationEnabled(manager)
}

/**
 * TASK-450: whether the start asks the system "turn Bluetooth on?". Only
 * [BleBlocker.ADAPTER_OFF] asks: [bleBlocker] names a missing grant first,
 * so the grant — `BLUETOOTH_CONNECT` the request needs on API 31+ — is in
 * place. A "No" at an earlier start ([declinedAtStart]) is not asked again,
 * or the question would come back on every launch.
 */
fun shouldAskBluetoothEnableAtStart(
    bleTransportOn: Boolean,
    blocker: BleBlocker?,
    declinedAtStart: Boolean,
): Boolean = bleTransportOn && blocker == BleBlocker.ADAPTER_OFF && !declinedAtStart

/**
 * The system question "allow Min to turn Bluetooth on?". After "Yes"
 * `MinService`'s [BluetoothStateReceiver] brings the radio up (TASK-395).
 */
fun bluetoothEnableRequest(): Intent = Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)
