// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.robolectric.RuntimeEnvironment
import org.min.android.MinApp
import org.junit.Before
import android.Manifest
import android.app.Activity
import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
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

    /** TASK-565: the start asks only once Min is onboarded; these are such starts. */
    @Before
    fun onboarded() {
        MinApp.from(RuntimeEnvironment.getApplication()).isOnboarded = true
    }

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

    /** TASK-450: BLE on with its grant in place, Bluetooth switched off. */
    private fun bluetoothOffWithEverythingGranted(app: Application, notifications: Boolean) {
        val shadowApp = shadowOf(app)
        if (notifications) shadowApp.grantPermissions(Manifest.permission.POST_NOTIFICATIONS)
        shadowApp.grantPermissions(*blePermissions(35))
        // TASK-579: Bluetooth is always on in Min; nothing to switch on here.
        val manager = app.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        shadowOf(manager.adapter).setEnabled(false)
    }

    /**
     * Every activity started so far, drained. A permission request is one of
     * them in Robolectric, so the enable question is looked up by action.
     */
    private fun startedActions(activity: MainActivity): List<String?> {
        val shadow = shadowOf(activity)
        return generateSequence { shadow.nextStartedActivity }.map { it.action }.toList()
    }

    @Test
    fun api35_bluetooth_off_is_asked_to_switch_on_once_the_permissions_are_answered() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        bluetoothOffWithEverythingGranted(controller.get().application, notifications = true)
        val activity = controller.create().get()
        assertEquals(listOf(BluetoothAdapter.ACTION_REQUEST_ENABLE), startedActions(activity))
    }

    @Test
    fun api35_the_enable_question_waits_for_the_notification_answer() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        bluetoothOffWithEverythingGranted(controller.get().application, notifications = false)
        val activity = controller.create().get()
        val shadow = shadowOf(activity)
        assertFalse(
            "nothing on top of the notification question",
            BluetoothAdapter.ACTION_REQUEST_ENABLE in startedActions(activity),
        )

        val first = shadow.lastRequestedPermission!!
        activity.onRequestPermissionsResult(
            first.requestCode,
            first.requestedPermissions,
            intArrayOf(PackageManager.PERMISSION_GRANTED),
        )
        controller.start()

        assertEquals(listOf(BluetoothAdapter.ACTION_REQUEST_ENABLE), startedActions(activity))
    }

    @Test
    fun api35_a_no_at_an_earlier_start_is_not_asked_again() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        val app = controller.get().application
        bluetoothOffWithEverythingGranted(app, notifications = true)
        MinApp.from(app).bluetoothEnableDeclined = true
        val activity = controller.create().get()
        assertEquals(emptyList<String?>(), startedActions(activity))
    }

    /**
     * TASK-451: the battery sheet is the last start question — after the
     * Bluetooth answer, never on top of the system question.
     */
    @Test
    fun api35_the_battery_sheet_follows_the_bluetooth_answer() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        val app = controller.get().application
        bluetoothOffWithEverythingGranted(app, notifications = true)
        MinApp.from(app).isOnboarded = true
        val activity = controller.create().get()
        val shadow = shadowOf(activity)
        val question = shadow.nextStartedActivityForResult
        assertEquals(BluetoothAdapter.ACTION_REQUEST_ENABLE, question?.intent?.action)
        assertFalse("not over the system question", activity.batterySheetShown)

        shadow.receiveResult(question!!.intent, Activity.RESULT_CANCELED, null)
        controller.start()

        assertTrue("a No is kept", MinApp.from(app).bluetoothEnableDeclined)
        assertTrue(activity.batterySheetShown)
    }

    @Test
    fun api35_with_nothing_to_ask_the_battery_sheet_comes_at_once() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        val app = controller.get().application
        shadowOf(app).grantPermissions(Manifest.permission.POST_NOTIFICATIONS, *blePermissions(35))
        // TASK-579: Bluetooth is always on in Min, so "nothing to ask" needs it on in the phone too.
        shadowOf((app.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager).adapter).setEnabled(true)
        MinApp.from(app).isOnboarded = true
        assertTrue(controller.create().get().batterySheetShown)
    }

    @Test
    fun api35_an_answered_battery_sheet_is_not_offered_again() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        val app = controller.get().application
        shadowOf(app).grantPermissions(Manifest.permission.POST_NOTIFICATIONS, *blePermissions(35))
        MinApp.from(app).isOnboarded = true
        MinApp.from(app).batteryAskDeclined = true
        assertFalse(controller.create().get().batterySheetShown)
    }

    @Test
    fun api35_before_onboarding_there_is_no_battery_sheet() {
        MinApp.from(RuntimeEnvironment.getApplication()).isOnboarded = false
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        shadowOf(controller.get().application)
            .grantPermissions(Manifest.permission.POST_NOTIFICATIONS, *blePermissions(35))
        assertFalse(controller.create().get().batterySheetShown)
    }
}
