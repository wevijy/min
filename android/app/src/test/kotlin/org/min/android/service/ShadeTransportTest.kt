// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.PendingIntent
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.TextView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.Locale

/**
 * TASK-456: the Wi-Fi and Bluetooth buttons of the service notification
 * read and act as the Nearby pills do (TASK-454): name and state, and
 * Bluetooth that is blocked says "not working" and a tap removes the
 * blocker. TASK-579: the buttons are indicators — a tap opens Min, it
 * switches nothing.
 */
@RunWith(RobolectricTestRunner::class)
class ShadeTransportTest {

    private val context get() = RuntimeEnvironment.getApplication()

    @Test
    fun wifi_off_reads_off_and_a_tap_opens_min() {
        val (wifi, ble) = shadeButtons(wifiOn = false, bleBlocker = null)
        assertEquals(
            ShadeButton(R.string.nearby_link_wifi, R.string.nearby_pill_off, R.drawable.ic_shade_wifi_off, ShadeTap.OpenMin),
            wifi,
        )
        assertEquals(
            ShadeButton(R.string.nearby_link_ble, R.string.nearby_pill_on, R.drawable.ic_shade_ble_on, ShadeTap.OpenMin),
            ble,
        )
    }

    @Test
    fun both_on_read_on() {
        val (wifi, ble) = shadeButtons(wifiOn = true, bleBlocker = null)
        assertEquals(R.string.nearby_pill_on, wifi.state)
        assertEquals(R.string.nearby_pill_on, ble.state)
        assertEquals(R.drawable.ic_shade_wifi_on, wifi.icon)
        assertEquals(R.drawable.ic_shade_ble_on, ble.icon)
        assertEquals(ShadeTap.OpenMin, wifi.tap)
        assertEquals(ShadeTap.OpenMin, ble.tap)
    }

    /** TASK-579: an indicator's tap opens Min itself, nothing in the background. */
    @Test
    fun an_indicator_tap_opens_min() {
        val intent = shadeOpenIntent(context)
        assertEquals(org.min.android.MainActivity::class.java.name, intent.component?.className)
        assertTrue(intent.flags and Intent.FLAG_ACTIVITY_NEW_TASK != 0)
    }

    @Test
    fun blocked_bluetooth_reads_not_working_and_a_tap_fixes() {
        for (blocker in listOf(BleBlocker.ADAPTER_OFF, BleBlocker.NO_PERMISSION, BleBlocker.LOCATION_OFF)) {
            val ble = shadeButtons(wifiOn = true, bleBlocker = blocker)[1]
            assertEquals(blocker.name, R.string.nearby_pill_down, ble.state)
            assertEquals(blocker.name, R.drawable.ic_shade_ble_down, ble.icon)
            assertEquals(blocker.name, ShadeTap.FixBle(blocker), ble.tap)
        }
    }

    @Test
    fun no_adapter_has_nothing_to_fix_so_a_tap_opens_min() {
        val ble = shadeButtons(wifiOn = false, bleBlocker = BleBlocker.NO_ADAPTER)[1]
        assertEquals(R.string.nearby_pill_down, ble.state)
        assertEquals(R.drawable.ic_shade_ble_down, ble.icon)
        assertEquals(ShadeTap.OpenMin, ble.tap)
    }

    // `nearby_pill_separator` ends in a no-break space.
    @Test
    fun the_label_is_name_and_state() {
        val (wifi, ble) = shadeButtons(wifiOn = true, bleBlocker = BleBlocker.ADAPTER_OFF)
        assertEquals("Wi-Fi ·\u00A0on", shadeLabel(context, wifi))
        assertEquals("Bluetooth ·\u00A0not working", shadeLabel(context, ble))
    }

    @Test
    @Config(qualifiers = "ru")
    fun the_russian_label_is_name_and_state() {
        val (wifi, ble) = shadeButtons(wifiOn = false, bleBlocker = null)
        assertEquals("Wi-Fi ·\u00A0выкл", shadeLabel(context, wifi))
        assertEquals("Bluetooth ·\u00A0вкл", shadeLabel(context, ble))
    }

    @Test
    fun both_notification_layouts_show_the_states_as_icons_and_say_them() {
        val notice = ServiceNotice("Min is running", "Waiting for connection", shadeButtons(wifiOn = true, bleBlocker = BleBlocker.ADAPTER_OFF))
        val tap = PendingIntent.getService(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        for (layout in listOf(R.layout.notif_service, R.layout.notif_service_big)) {
            val root = shadeViews(context, layout, notice, { tap }, tap).apply(context, FrameLayout(context))
            val wifi = root.findViewById<ImageButton>(R.id.notif_wifi)
            val ble = root.findViewById<ImageButton>(R.id.notif_ble)
            val stop = root.findViewById<ImageButton>(R.id.notif_stop)
            assertEquals("Waiting for connection", root.findViewById<TextView>(R.id.notif_text).text.toString())
            assertEquals("Wi-Fi ·\u00A0on", wifi.contentDescription)
            assertEquals("Bluetooth ·\u00A0not working", ble.contentDescription)
            assertEquals("Stop", stop.contentDescription)
            assertEquals(R.drawable.ic_shade_wifi_on, shadowOf(wifi.drawable).createdFromResId)
            assertEquals(R.drawable.ic_shade_ble_down, shadowOf(ble.drawable).createdFromResId)
            for (button in listOf(wifi, ble, stop)) assertTrue(button.hasOnClickListeners())
        }
    }

    // The system inflates the row in its own locale; Min's per-app one
    // reaches it only through texts set from code.
    @Test
    fun the_notification_speaks_mins_language_not_the_systems() {
        val ru = context.createConfigurationContext(
            Configuration(context.resources.configuration).apply { setLocale(Locale.forLanguageTag("ru")) },
        )
        val notice = ServiceNotice(
            ru.getString(R.string.svc_notif_title),
            "Ожидание подключения",
            shadeButtons(wifiOn = false, bleBlocker = null),
        )
        val tap = PendingIntent.getService(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val root = shadeViews(ru, R.layout.notif_service_big, notice, { tap }, tap).apply(context, FrameLayout(context))
        assertEquals("Min работает", root.findViewById<TextView>(R.id.notif_title).text.toString())
        assertEquals("Bluetooth ·\u00A0вкл", root.findViewById<ImageButton>(R.id.notif_ble).contentDescription)
        assertEquals("Остановить", root.findViewById<ImageButton>(R.id.notif_stop).contentDescription)
    }

    /** The notification line is the link state; nothing in it asks to switch a transport on. */
    @Test
    @Config(qualifiers = "ru")
    fun the_line_is_the_link_state() {
        assertEquals("Рядом: 2", serviceNoticeLine(context, reconnecting = false, peers = 2))
        assertEquals("Ожидание подключения", serviceNoticeLine(context, reconnecting = false, peers = 0))
    }

    /**
     * TASK-534: a radio the system refused ([BleRadioHealth]) reads "not
     * working" in the shade and in the diag line, as it does on Nearby and
     * Network. Both read [bleBlockerNow]; the service redraws the shade when
     * the flag moves. The service half is source text: [MinService.notice]
     * and the diag state are private and need a running node.
     */
    @Test
    @Config(sdk = [35])
    fun a_failed_ble_radio_is_shown_in_the_shade() {
        val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        shadowOf(manager.adapter).setEnabled(true)
        shadowOf(context).grantPermissions(*blePermissions(35))
        try {
            assertEquals("control: a healthy radio is not blocked", null, bleBlockerNow(context))
            BleRadioHealth.refused()
            val ble = shadeButtons(wifiOn = true, bleBlocker = bleBlockerNow(context))[1]
            assertEquals(R.string.nearby_pill_down, ble.state)
            assertEquals(R.drawable.ic_shade_ble_down, ble.icon)
            assertEquals(ShadeTap.FixBle(BleBlocker.RADIO_FAILED), ble.tap)

            val service = MainSourceTree.file("service/MinService.kt").readText()
            val sites = mapOf(
                "shade" to Regex("""shadeButtons\([^\n]*bleBlockerNow\(this\)"""),
                "diag" to Regex("""blocker = bleBlockerNow\(this\)"""),
                "redraw" to Regex("""BleRadioHealth\.failed\.collect \{ updateNotification\(\) \}"""),
                "system-only reads (must be none)" to Regex("""\bbleBlocker\(this\)"""),
            )
            val counts = sites.mapValues { (_, re) -> re.findAll(service).count() }
            assertEquals(
                mapOf("shade" to 1, "diag" to 1, "redraw" to 1, "system-only reads (must be none)" to 0),
                counts,
            )
        } finally {
            BleRadioHealth.started()
        }
    }
}
