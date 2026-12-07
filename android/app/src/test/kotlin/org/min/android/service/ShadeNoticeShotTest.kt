// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Activity
import android.app.PendingIntent
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Color
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The service notification's own rows, rendered on the JVM, for the agent's
 * eyes (`-Proborazzi.test.record=true` writes the PNGs to
 * `build/outputs/roborazzi/`). Not a golden: the system draws the frame,
 * the app icon and the background around these rows on a phone, and the
 * shade's colours here only stand in for them.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ShadeNoticeShotTest {

    /** TASK-579: Wi-Fi switched off in Settings → Network; Bluetooth has no off. */
    @Test
    @Config(qualifiers = "ru-w360dp-notnight")
    fun wifi_off_light() = shot("shade_wifi_off_light", wifiOn = false, bleBlocker = null)

    @Test
    @Config(qualifiers = "ru-w360dp-night")
    fun wifi_off_dark() = shot("shade_wifi_off_dark", wifiOn = false, bleBlocker = null)

    @Test
    @Config(qualifiers = "ru-w360dp-notnight")
    fun wifi_off_light_font_1_3() {
        RuntimeEnvironment.setFontScale(FONT_SCALE)
        shot("shade_wifi_off_light_font1.3", wifiOn = false, bleBlocker = null)
    }

    /** TASK-579: Bluetooth switched off on the phone: the indicator says "not working". */
    @Test
    @Config(qualifiers = "ru-w360dp-notnight")
    fun ble_down_light() = shot("shade_ble_down_light", wifiOn = true, bleBlocker = BleBlocker.ADAPTER_OFF)

    @Test
    @Config(qualifiers = "ru-w360dp-night")
    fun ble_down_dark() = shot("shade_ble_down_dark", wifiOn = true, bleBlocker = BleBlocker.ADAPTER_OFF)

    @Test
    @Config(qualifiers = "ru-w360dp-night")
    fun ble_down_dark_font_1_3() {
        RuntimeEnvironment.setFontScale(FONT_SCALE)
        shot("shade_ble_down_dark_font1.3", wifiOn = true, bleBlocker = BleBlocker.ADAPTER_OFF)
    }

    private fun shot(name: String, wifiOn: Boolean, bleBlocker: BleBlocker?) {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val night = activity.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK ==
            Configuration.UI_MODE_NIGHT_YES
        val notice = ServiceNotice(
            activity.getString(R.string.svc_notif_title),
            serviceNoticeLine(activity, reconnecting = false, peers = 0),
            shadeButtons(wifiOn, bleBlocker),
        )
        val tap = PendingIntent.getService(activity, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val column = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            // Stand-ins for the shade's surface, light and dark.
            setBackgroundColor(if (night) Color.rgb(0x2B, 0x2D, 0x31) else Color.rgb(0xF4, 0xF4, 0xF6))
            setPadding(PAD, PAD, PAD, PAD)
        }
        for (layout in listOf(R.layout.notif_service, R.layout.notif_service_big)) {
            val row = shadeViews(activity, layout, notice, { tap }, tap).apply(activity, column)
            column.addView(row)
            assertEquals(notice.text, row.findViewById<TextView>(R.id.notif_text).text.toString())
        }
        activity.setContentView(
            column,
            ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT),
        )
        column.captureRoboImage("build/outputs/roborazzi/$name.png")
    }

    private companion object {
        const val PAD = 32
        const val FONT_SCALE = 1.3f
    }
}
