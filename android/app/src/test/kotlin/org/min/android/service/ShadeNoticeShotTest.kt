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

    /** TASK-480 AC#3: a hot Wi-Fi start that failed: BLE runs, Wi-Fi reads off, the line says why. */
    @Test
    @Config(qualifiers = "ru-w360dp-notnight")
    fun wifi_failed_light() = shot("shade_wifi_failed_light", wifiOn = false, bleOn = true, ShadeOutcome.WIFI_FAILED)

    @Test
    @Config(qualifiers = "ru-w360dp-night")
    fun wifi_failed_dark() = shot("shade_wifi_failed_dark", wifiOn = false, bleOn = true, ShadeOutcome.WIFI_FAILED)

    @Test
    @Config(qualifiers = "ru-w360dp-notnight")
    fun wifi_failed_light_font_1_3() {
        RuntimeEnvironment.setFontScale(FONT_SCALE)
        shot("shade_wifi_failed_light_font1.3", wifiOn = false, bleOn = true, ShadeOutcome.WIFI_FAILED)
    }

    /** TASK-479 AC#3: the node runs with nothing on: not connected, and how to connect. */
    @Test
    @Config(qualifiers = "ru-w360dp-notnight")
    fun nothing_on_light() = shot("shade_nothing_on_light", wifiOn = false, bleOn = false, refusal = null)

    @Test
    @Config(qualifiers = "ru-w360dp-night")
    fun nothing_on_dark() = shot("shade_nothing_on_dark", wifiOn = false, bleOn = false, refusal = null)

    @Test
    @Config(qualifiers = "ru-w360dp-night")
    fun nothing_on_dark_font_1_3() {
        RuntimeEnvironment.setFontScale(FONT_SCALE)
        shot("shade_nothing_on_dark_font1.3", wifiOn = false, bleOn = false, refusal = null)
    }

    private fun shot(name: String, wifiOn: Boolean, bleOn: Boolean, refusal: ShadeOutcome?) {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val night = activity.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK ==
            Configuration.UI_MODE_NIGHT_YES
        val anyOn = wifiOn || bleOn
        val notice = ServiceNotice(
            serviceNoticeTitle(activity, anyOn),
            serviceNoticeLine(activity, anyOn, refusal, reconnecting = false, peers = 0),
            shadeButtons(wifiOn, bleOn, bleBlocker = null),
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
