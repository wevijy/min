// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat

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
}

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
