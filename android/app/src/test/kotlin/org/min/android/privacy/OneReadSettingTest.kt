// SPDX-License-Identifier: Apache-2.0
package org.min.android.privacy

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-834 (decided 2026-12-18): one read setting, as in Telegram — off, you
 * send no receipts and see nobody's. It was two: "Read receipts" (sending)
 * and "Show read receipts" (the ticks in your chats). Whichever of them the
 * person had turned off, the one left starts off: they had asked not to
 * take part, and turning a receipt back on behind their back would send
 * what they chose to keep.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class OneReadSettingTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()

    /**
     * A prefs file as an update finds it, [send] under "Read receipts" and
     * [show] under "Show read receipts" (`null` = never touched): the one
     * setting after the update, and whether the retired key is left.
     */
    private fun merged(send: Boolean?, show: Boolean?): Pair<Boolean, Boolean> {
        val prefs = app.getSharedPreferences("t834-$send-$show", Context.MODE_PRIVATE)
        prefs.edit().apply {
            send?.let { putBoolean(MinApp.KEY_SEND_READ_RECEIPTS, it) }
            show?.let { putBoolean(MinApp.KEY_SHOW_READ_RETIRED, it) }
        }.commit()
        MinApp.migrateRenamedKeys(prefs)
        return prefs.getBoolean(MinApp.KEY_SEND_READ_RECEIPTS, true) to prefs.contains(MinApp.KEY_SHOW_READ_RETIRED)
    }

    @Test
    fun one_read_setting_keeps_what_the_person_chose() {
        val cases = listOf(null to null, true to true, true to null, null to true, false to true, false to null, true to false, null to false, false to false)
        assertEquals(
            "(read setting, retired key left) for (send, show) = $cases",
            listOf(true, true, true, true, false, false, false, false, false).map { it to false },
            cases.map { (send, show) -> merged(send, show) },
        )
    }
}
