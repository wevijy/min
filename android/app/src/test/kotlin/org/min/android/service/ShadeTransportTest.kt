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
 * The service notification after TASK-805 (decided 2026-12-16): one status
 * line and "Stop"; no Wi-Fi or Bluetooth button. The line names a Bluetooth
 * blocker a person can remove, and then the tap removes it, as the Nearby
 * pill does (TASK-454, TASK-456); otherwise the line says who is in reach
 * and the tap opens Min (TASK-579).
 */
@RunWith(RobolectricTestRunner::class)
class ShadeTransportTest {

    private val context get() = RuntimeEnvironment.getApplication()

    private val ble = "ble://0a1b2c"
    private val wifi = "udp://[fe80::1%wlan0]:4242"
    private val node = "tcp://node.example:4242"

    @Test
    fun a_tap_opens_min() {
        assertEquals(ShadeTap.OpenMin, shadeTap(null))
        val intent = shadeOpenIntent(context)
        assertEquals(org.min.android.MainActivity::class.java.name, intent.component?.className)
        assertTrue(intent.flags and Intent.FLAG_ACTIVITY_NEW_TASK != 0)
    }

    @Test
    fun a_blocker_takes_the_tap_and_the_line() {
        for (blocker in listOf(BleBlocker.ADAPTER_OFF, BleBlocker.NO_PERMISSION, BleBlocker.LOCATION_OFF, BleBlocker.RADIO_FAILED)) {
            assertEquals(blocker.name, ShadeTap.FixBle(blocker), shadeTap(blocker))
            // Named even with people nearby: it is what a tap does something about.
            assertEquals(
                blocker.name,
                context.getString(org.min.android.ui.components.bleBlockerText(blocker)),
                serviceNoticeLine(context, reconnecting = false, links = setOf(wifi), bleBlocker = blocker),
            )
        }
    }

    @Test
    fun no_adapter_has_nothing_to_fix_so_a_tap_opens_min() {
        assertEquals(ShadeTap.OpenMin, shadeTap(BleBlocker.NO_ADAPTER))
        assertEquals("No connection", serviceNoticeLine(context, reconnecting = false, links = emptySet(), bleBlocker = BleBlocker.NO_ADAPTER))
    }

    /** The line is who is in reach: people nearby over Bluetooth and the local Wi-Fi, a node, or nobody. */
    @Test
    fun the_line_is_who_is_in_reach() {
        assertEquals("No connection", serviceNoticeLine(context, false, emptySet(), null))
        assertEquals("1 person nearby", serviceNoticeLine(context, false, setOf(ble), null))
        assertEquals("2 people nearby", serviceNoticeLine(context, false, setOf(ble, wifi, node), null))
        assertEquals("Connected through an internet node", serviceNoticeLine(context, false, setOf(node), null))
        assertEquals("Reconnecting…", serviceNoticeLine(context, true, setOf(node), null))
    }

    @Test
    @Config(qualifiers = "ru")
    fun the_russian_line() {
        assertEquals("Нет связи", serviceNoticeLine(context, false, emptySet(), null))
        assertEquals("Рядом 1 человек", serviceNoticeLine(context, false, setOf(ble), null))
        assertEquals("Рядом 2 человека", serviceNoticeLine(context, false, setOf(ble, wifi), null))
        assertEquals("Связь через интернет-узел", serviceNoticeLine(context, false, setOf(node), null))
    }

    @Test
    fun both_notification_layouts_show_the_line_and_stop() {
        val notice = ServiceNotice("Min is running", "2 people nearby", ShadeTap.OpenMin)
        val stop = PendingIntent.getService(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        for (layout in listOf(R.layout.notif_service, R.layout.notif_service_big)) {
            val root = shadeViews(context, layout, notice, stop).apply(context, FrameLayout(context))
            assertEquals("2 people nearby", root.findViewById<TextView>(R.id.notif_text).text.toString())
            val button = root.findViewById<ImageButton>(R.id.notif_stop)
            assertEquals("Stop", button.contentDescription)
            assertTrue(button.hasOnClickListeners())
        }
    }

    // The system inflates the row in its own locale; Min's per-app one
    // reaches it only through texts set from code.
    @Test
    fun the_notification_speaks_mins_language_not_the_systems() {
        val ru = context.createConfigurationContext(
            Configuration(context.resources.configuration).apply { setLocale(Locale.forLanguageTag("ru")) },
        )
        val notice = ServiceNotice(ru.getString(R.string.svc_notif_title), ru.getString(R.string.svc_notif_idle), ShadeTap.OpenMin)
        val stop = PendingIntent.getService(context, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val root = shadeViews(ru, R.layout.notif_service_big, notice, stop).apply(context, FrameLayout(context))
        assertEquals("Min работает", root.findViewById<TextView>(R.id.notif_title).text.toString())
        assertEquals("Нет связи", root.findViewById<TextView>(R.id.notif_text).text.toString())
        assertEquals("Остановить", root.findViewById<ImageButton>(R.id.notif_stop).contentDescription)
    }

    /**
     * TASK-534: a radio the system refused ([BleRadioHealth]) is named in the
     * shade and in the diag line, as on Nearby and Network. Both read
     * [bleBlockerNow]; the service redraws the shade when the flag moves.
     * The service half is source text: [MinService.notice] and the diag state
     * are private and need a running node.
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
            val blocker = bleBlockerNow(context)
            assertEquals(ShadeTap.FixBle(BleBlocker.RADIO_FAILED), shadeTap(blocker))
            assertEquals(
                context.getString(R.string.ble_blocker_radio_failed),
                serviceNoticeLine(context, reconnecting = false, links = emptySet(), bleBlocker = blocker),
            )

            val service = MainSourceTree.file("service/MinService.kt").readText()
            val sites = mapOf(
                "shade" to Regex("""val blocker = bleBlockerNow\(this\)\n[\s\S]{0,200}serviceNoticeLine\([^\n]*blocker\)"""),
                "diag" to Regex("""\n\s+blocker = bleBlockerNow\(this\),"""),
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
