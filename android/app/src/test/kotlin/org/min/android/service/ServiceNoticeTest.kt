// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageButton
import android.widget.TextView
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-805 (decided 2026-12-16): the service notification has no Wi-Fi and no
 * Bluetooth button. Each layout holds one status line and one button,
 * "Stop"; a tap on the notification opens Min, or fixes the Bluetooth
 * blocker its line names. The layouts are read as the system inflates them.
 */
@RunWith(RobolectricTestRunner::class)
class ServiceNoticeTest {

    private val context get() = RuntimeEnvironment.getApplication()

    private fun View.all(): List<View> =
        listOf(this) + ((this as? ViewGroup)?.let { g -> (0 until g.childCount).flatMap { g.getChildAt(it).all() } } ?: emptyList())

    @Test
    fun service_notice_has_no_bluetooth_button() {
        for (layout in listOf(R.layout.notif_service, R.layout.notif_service_big)) {
            val views = LayoutInflater.from(context).inflate(layout, null).all()
            val buttons = views.filterIsInstance<ImageButton>()
            assertEquals("one button, Stop", listOf(R.id.notif_stop), buttons.map { it.id })
            // Control: the probe reads the layout — the status line is found in it.
            assertEquals("one status line", 1, views.count { it is TextView && it.id == R.id.notif_text })
        }
        // The tap on the notification itself carries what a button's tap did.
        val service = MainSourceTree.masked(MainSourceTree.file("service/MinService.kt").readText())
        assertEquals(
            "the notification's tap is the notice's",
            1,
            Regex("""\.setContentIntent\(shadeTapIntent\(notice\.tap\)\)""").findAll(service).count(),
        )
    }
}
