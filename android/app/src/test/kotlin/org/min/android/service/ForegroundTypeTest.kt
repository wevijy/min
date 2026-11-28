// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.pm.ServiceInfo
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-585: Android 15 gives a `dataSync` foreground service six hours a day
 * and kills one that does not stop when they run out — `dataSync|connectedDevice`
 * included (measured on API 35, a 60 s limit: `FGS (dataSync) timed out`, then
 * `ForegroundServiceDidNotStopInTimeException` 10 s later, both types). So a
 * local radio runs the service as `connectedDevice` alone, which has no limit;
 * `dataSync` is left for a node reached over the internet only.
 */
class ForegroundTypeTest {

    @Test
    fun a_local_radio_runs_as_connected_device_alone() {
        val connected = ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        assertEquals(connected, foregroundTypeFor(ble = true, wifi = false))
        assertEquals(connected, foregroundTypeFor(ble = false, wifi = true))
        assertEquals(connected, foregroundTypeFor(ble = true, wifi = true))
    }

    @Test
    fun the_internet_alone_runs_as_data_sync() {
        assertEquals(
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            foregroundTypeFor(ble = false, wifi = false),
        )
    }
}
