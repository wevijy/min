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

    /** TASK-805: two people nearby, the line and "Stop" only. */
    @Test
    @Config(qualifiers = "ru-w360dp-notnight")
    fun nearby_light() = shot("shade_nearby_light", links = NEARBY, bleBlocker = null)

    @Test
    @Config(qualifiers = "ru-w360dp-night")
    fun nearby_dark() = shot("shade_nearby_dark", links = NEARBY, bleBlocker = null)

    @Test
    @Config(qualifiers = "ru-w360dp-notnight")
    fun nearby_light_font_1_3() {
        RuntimeEnvironment.setFontScale(FONT_SCALE)
        shot("shade_nearby_light_font1.3", links = NEARBY, bleBlocker = null)
    }

    /** TASK-805: Bluetooth switched off on the phone: the line names it and what a tap does. */
    @Test
    @Config(qualifiers = "ru-w360dp-notnight")
    fun ble_down_light() = shot("shade_ble_down_light", links = emptySet(), bleBlocker = BleBlocker.ADAPTER_OFF)

    @Test
    @Config(qualifiers = "ru-w360dp-night")
    fun ble_down_dark() = shot("shade_ble_down_dark", links = emptySet(), bleBlocker = BleBlocker.ADAPTER_OFF)

    @Test
    @Config(qualifiers = "ru-w360dp-night")
    fun ble_down_dark_font_1_3() {
        RuntimeEnvironment.setFontScale(FONT_SCALE)
        shot("shade_ble_down_dark_font1.3", links = emptySet(), bleBlocker = BleBlocker.ADAPTER_OFF)
    }

    private fun shot(name: String, links: Set<String>, bleBlocker: BleBlocker?) {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val night = activity.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK ==
            Configuration.UI_MODE_NIGHT_YES
        val notice = ServiceNotice(
            activity.getString(R.string.svc_notif_title),
            serviceNoticeLine(activity, reconnecting = false, links = links, bleBlocker = bleBlocker),
            shadeTap(bleBlocker),
        )
        val stop = PendingIntent.getService(activity, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val column = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            // Stand-ins for the shade's surface, light and dark.
            setBackgroundColor(if (night) Color.rgb(0x2B, 0x2D, 0x31) else Color.rgb(0xF4, 0xF4, 0xF6))
            setPadding(PAD, PAD, PAD, PAD)
        }
        for (layout in listOf(R.layout.notif_service, R.layout.notif_service_big)) {
            val row = shadeViews(activity, layout, notice, stop).apply(activity, column)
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
        val NEARBY = setOf("ble://0a1b2c", "udp://[fe80::1%wlan0]:4242")
        const val PAD = 32
        const val FONT_SCALE = 1.3f
    }
}
