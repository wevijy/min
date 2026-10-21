// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import android.content.ComponentName
import android.provider.Settings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-451: Min has no push server, so background delivery rests on its own
 * service alone, and Doze or MIUI put it to sleep. The start offers the
 * battery-optimization exemption once; the settings row shows it and, on
 * Xiaomi, leads to MIUI's autostart screen or, without one, to the app info.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class BackgroundWorkTest {

    private val app: Application get() = RuntimeEnvironment.getApplication()

    @Test
    fun no_exemption_and_no_earlier_answer_offers_the_sheet() {
        assertTrue(shouldOfferBatteryExemption(exempt = false, declinedBefore = false))
    }

    @Test
    fun an_exemption_in_place_does_not_offer() {
        assertFalse(shouldOfferBatteryExemption(exempt = true, declinedBefore = false))
    }

    @Test
    fun an_earlier_answer_does_not_offer_again() {
        assertFalse(shouldOfferBatteryExemption(exempt = false, declinedBefore = true))
        assertFalse(shouldOfferBatteryExemption(exempt = true, declinedBefore = true))
    }

    @Test
    fun the_system_request_names_this_package() {
        val request = batteryExemptionRequest(app)
        assertEquals(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, request.action)
        assertEquals("package:${app.packageName}", request.dataString)
    }

    @Test
    fun the_autostart_target_by_manufacturer() {
        assertEquals(AutostartTarget.MIUI_AUTOSTART, autostartTarget("Xiaomi", miuiAutostartResolves = true))
        assertEquals(AutostartTarget.APP_DETAILS, autostartTarget("Xiaomi", miuiAutostartResolves = false))
        assertEquals(AutostartTarget.MIUI_AUTOSTART, autostartTarget("Redmi", miuiAutostartResolves = true))
        assertEquals(AutostartTarget.MIUI_AUTOSTART, autostartTarget("POCO", miuiAutostartResolves = true))
        assertNull("no autostart row off Xiaomi", autostartTarget("Google", miuiAutostartResolves = true))
        assertNull(autostartTarget("samsung", miuiAutostartResolves = false))
    }

    @Test
    fun xiaomi_with_the_miui_screen_opens_it() {
        shadowOf(app.packageManager).addActivityIfNotPresent(MIUI_AUTOSTART)
        val intent = autostartIntent(app, manufacturer = "Xiaomi")
        assertEquals(MIUI_AUTOSTART, intent?.component)
    }

    @Test
    fun xiaomi_without_the_miui_screen_opens_the_app_info() {
        val intent = autostartIntent(app, manufacturer = "Xiaomi")!!
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, intent.action)
        assertEquals("package:${app.packageName}", intent.dataString)
        assertNull(intent.component)
    }

    @Test
    fun another_manufacturer_gets_no_autostart_intent() {
        shadowOf(app.packageManager).addActivityIfNotPresent(MIUI_AUTOSTART)
        assertNull(autostartIntent(app, manufacturer = "Google"))
    }

    private companion object {
        val MIUI_AUTOSTART = ComponentName(
            "com.miui.securitycenter",
            "com.miui.permcenter.autostart.AutoStartManagementActivity",
        )
    }
}
