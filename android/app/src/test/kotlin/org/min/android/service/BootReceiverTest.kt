// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import android.app.ForegroundServiceStartNotAllowedException
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** TASK-895: messages come after a reboot or an update without Min being opened. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class BootReceiverTest {
    private val app: Application = ApplicationProvider.getApplicationContext()

    private fun heardBy(action: String) = app.packageManager
        .queryBroadcastReceivers(Intent(action).setPackage(app.packageName), 0)
        .map { it.activityInfo }

    @Test
    fun a_reboot_and_an_update_wake_min() {
        for (action in listOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED)) {
            val heard = heardBy(action)
            assertEquals(action, listOf(BootReceiver::class.java.name), heard.map { it.name })
            assertFalse("other apps cannot call it", heard.single().exported)
        }
        assertTrue("control: nobody asked for this one", heardBy(Intent.ACTION_TIMEZONE_CHANGED).isEmpty())
    }

    /** Woken by the broadcast, the process was refused in `MinApp.onCreate` and crashed there. */
    @Test
    fun a_refused_start_is_not_a_crash() {
        assertFalse(startedUnlessRefused { throw ForegroundServiceStartNotAllowedException("background") })
        assertTrue("control", startedUnlessRefused { })
        assertThrows("another fault is not hidden", SecurityException::class.java) {
            startedUnlessRefused { throw SecurityException() }
        }
        val onCreate = MainSourceTree.file("MinApp.kt").readText()
        assertTrue(onCreate.contains("!nodeStoppedByUser) startedUnlessRefused(::startNodeService)"))
    }

    @Test
    fun it_starts_the_node_only_for_an_account_that_was_not_stopped() {
        for (action in listOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED)) {
            assertTrue(startsAfter(action, canRunNode = true, stoppedByUser = false))
            assertFalse("Stop holds until Min is opened", startsAfter(action, canRunNode = true, stoppedByUser = true))
            assertFalse("no account yet", startsAfter(action, canRunNode = false, stoppedByUser = false))
        }
        assertFalse("another action", startsAfter(Intent.ACTION_MAIN, canRunNode = true, stoppedByUser = false))
        assertFalse(startsAfter(null, canRunNode = true, stoppedByUser = false))
    }
}
