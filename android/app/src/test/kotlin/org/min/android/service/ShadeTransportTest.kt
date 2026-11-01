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
 * read and act as the Nearby pills do (TASK-454): name and state, a tap
 * switches that one transport, and Bluetooth that is on but blocked says
 * "not working" and a tap removes the blocker instead of pretending.
 */
@RunWith(RobolectricTestRunner::class)
class ShadeTransportTest {

    private val context get() = RuntimeEnvironment.getApplication()

    @Test
    fun both_off_read_off_and_switch() {
        val (wifi, ble) = shadeButtons(wifiOn = false, bleOn = false, bleBlocker = null)
        assertEquals(
            ShadeButton(R.string.nearby_link_wifi, R.string.nearby_pill_off, R.drawable.ic_shade_wifi_off, ShadeTap.ToggleWifi),
            wifi,
        )
        assertEquals(
            ShadeButton(R.string.nearby_link_ble, R.string.nearby_pill_off, R.drawable.ic_shade_ble_off, ShadeTap.ToggleBle),
            ble,
        )
    }

    @Test
    fun both_on_read_on() {
        val (wifi, ble) = shadeButtons(wifiOn = true, bleOn = true, bleBlocker = null)
        assertEquals(R.string.nearby_pill_on, wifi.state)
        assertEquals(R.string.nearby_pill_on, ble.state)
        assertEquals(R.drawable.ic_shade_wifi_on, wifi.icon)
        assertEquals(R.drawable.ic_shade_ble_on, ble.icon)
        assertEquals(ShadeTap.ToggleBle, ble.tap)
    }

    @Test
    fun blocked_bluetooth_reads_not_working_and_a_tap_fixes() {
        for (blocker in listOf(BleBlocker.ADAPTER_OFF, BleBlocker.NO_PERMISSION, BleBlocker.LOCATION_OFF)) {
            val ble = shadeButtons(wifiOn = true, bleOn = true, bleBlocker = blocker)[1]
            assertEquals(blocker.name, R.string.nearby_pill_down, ble.state)
            assertEquals(blocker.name, R.drawable.ic_shade_ble_down, ble.icon)
            assertEquals(blocker.name, ShadeTap.FixBle(blocker), ble.tap)
        }
    }

    @Test
    fun no_adapter_has_nothing_to_fix_so_a_tap_switches() {
        val ble = shadeButtons(wifiOn = false, bleOn = true, bleBlocker = BleBlocker.NO_ADAPTER)[1]
        assertEquals(R.string.nearby_pill_down, ble.state)
        assertEquals(R.drawable.ic_shade_ble_down, ble.icon)
        assertEquals(ShadeTap.ToggleBle, ble.tap)
    }

    @Test
    fun a_blocker_while_bluetooth_is_off_in_min_does_not_show() {
        // As the pill: off in Min reads "off", and a tap turns it on in Min.
        val ble = shadeButtons(wifiOn = false, bleOn = false, bleBlocker = BleBlocker.ADAPTER_OFF)[1]
        assertEquals(R.string.nearby_pill_off, ble.state)
        assertEquals(ShadeTap.ToggleBle, ble.tap)
    }

    @Test
    fun a_toggle_switches_only_its_own_transport() {
        assertEquals(true to true, shadeToggle(wifi = true, wifiOn = false, bleOn = true))
        assertEquals(false to true, shadeToggle(wifi = true, wifiOn = true, bleOn = true))
        assertEquals(true to false, shadeToggle(wifi = false, wifiOn = true, bleOn = true))
        assertEquals(false to true, shadeToggle(wifi = false, wifiOn = false, bleOn = false))
    }

    // `nearby_pill_separator` ends in a no-break space.
    @Test
    fun the_label_is_name_and_state() {
        val (wifi, ble) = shadeButtons(wifiOn = true, bleOn = true, bleBlocker = BleBlocker.ADAPTER_OFF)
        assertEquals("Wi-Fi ·\u00A0on", shadeLabel(context, wifi))
        assertEquals("Bluetooth ·\u00A0not working", shadeLabel(context, ble))
    }

    @Test
    @Config(qualifiers = "ru")
    fun the_russian_label_is_name_and_state() {
        val (wifi, ble) = shadeButtons(wifiOn = false, bleOn = true, bleBlocker = null)
        assertEquals("Wi-Fi ·\u00A0выкл", shadeLabel(context, wifi))
        assertEquals("Bluetooth ·\u00A0вкл", shadeLabel(context, ble))
    }

    @Test
    fun both_notification_layouts_show_the_states_as_icons_and_say_them() {
        val notice = ServiceNotice("Min is running", "Waiting for connection", shadeButtons(wifiOn = true, bleOn = true, bleBlocker = BleBlocker.ADAPTER_OFF))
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
            serviceNoticeTitle(ru, anyOn = true),
            "Ожидание подключения",
            shadeButtons(wifiOn = false, bleOn = true, bleBlocker = null),
        )
        val tap = PendingIntent.getService(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val root = shadeViews(ru, R.layout.notif_service_big, notice, { tap }, tap).apply(context, FrameLayout(context))
        assertEquals("Min работает", root.findViewById<TextView>(R.id.notif_title).text.toString())
        assertEquals("Bluetooth ·\u00A0вкл", root.findViewById<ImageButton>(R.id.notif_ble).contentDescription)
        assertEquals("Остановить", root.findViewById<ImageButton>(R.id.notif_stop).contentDescription)
    }

    /**
     * TASK-480: after a failed tap the notification line says why in plain
     * words, not the FFI message, until a tap applies.
     */
    @Test
    @Config(qualifiers = "ru")
    fun a_failed_tap_puts_its_reason_in_the_notification() {
        assertEquals(
            "Wi-Fi не включился: телефон не подключён к сети Wi-Fi",
            serviceNoticeLine(context, anyOn = true, ShadeOutcome.WIFI_FAILED, reconnecting = false, peers = 2),
        )
        assertEquals(
            "Не включилось. Откройте Min и попробуйте ещё раз",
            serviceNoticeLine(context, anyOn = true, ShadeOutcome.START_FAILED, reconnecting = false, peers = 2),
        )
        assertEquals("Рядом: 2", serviceNoticeLine(context, anyOn = true, null, reconnecting = false, peers = 2))
        assertEquals("Рядом: 2", serviceNoticeLine(context, anyOn = true, ShadeOutcome.APPLIED, reconnecting = false, peers = 2))
    }

    /**
     * TASK-479 AC#3: with Wi-Fi, Bluetooth and the TCP nodes all off, the node
     * may run but is connected to nothing, and the notification says that
     * instead of "running"; a failed tap still says why.
     */
    @Test
    @Config(qualifiers = "ru")
    fun nothing_on_reads_not_connected_not_running() {
        assertEquals("Min ни к чему не подключён", serviceNoticeTitle(context, anyOn = false))
        assertEquals("Не подключён — включите Wi-Fi или Bluetooth", serviceNoticeLine(context, anyOn = false, null, reconnecting = false, peers = 0))
        assertEquals(
            "Wi-Fi не включился: телефон не подключён к сети Wi-Fi",
            serviceNoticeLine(context, anyOn = false, ShadeOutcome.WIFI_FAILED, reconnecting = false, peers = 0),
        )
        assertEquals("Min работает", serviceNoticeTitle(context, anyOn = true))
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
            val ble = shadeButtons(wifiOn = true, bleOn = true, bleBlocker = bleBlockerNow(context))[1]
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
