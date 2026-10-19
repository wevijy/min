// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.Manifest
import android.content.pm.PackageManager
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.blePermissions
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-395 item a: the start asked for notifications and for BLE back to back.
 * Android keeps one permission request at a time and cancels the second, so
 * on Android 13+ the BLE question was never shown (field: "BLE permission was
 * not asked" on a Pixel 6a, Android 15). The BLE request now waits for the
 * notification answer.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class StartupPermissionsChainTest {

    @Test
    fun api35_start_asks_one_thing_at_a_time_and_ble_after_the_notification_answer() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        val shadow = shadowOf(activity)
        val first = shadow.lastRequestedPermission
        assertEquals(
            "the request in flight at start",
            listOf(Manifest.permission.POST_NOTIFICATIONS),
            first?.requestedPermissions?.toList(),
        )

        activity.onRequestPermissionsResult(
            first!!.requestCode,
            first.requestedPermissions,
            intArrayOf(PackageManager.PERMISSION_DENIED),
        )
        // The activity result registry hands a result over once its owner is started.
        controller.start()

        assertEquals(
            "the request after the notification answer",
            blePermissions(35).toList(),
            shadow.lastRequestedPermission?.requestedPermissions?.toList(),
        )
    }

    @Test
    fun api35_with_notifications_granted_ble_is_asked_at_once() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        shadowOf(controller.get().application).grantPermissions(Manifest.permission.POST_NOTIFICATIONS)
        val activity = controller.create().get()
        assertEquals(
            blePermissions(35).toList(),
            shadowOf(activity).lastRequestedPermission?.requestedPermissions?.toList(),
        )
    }
}
