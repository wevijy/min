// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import android.app.PendingIntent
import android.content.Intent
import android.content.IntentSender
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-464 bug 1: the journal rotated as soon as the share sheet opened, so
 * a share the user cancelled still lost the journal and its secret. The
 * rotation now waits for the sheet's answer that a target was chosen: the
 * chooser carries an [IntentSender] to [RECEIVER], and every rotation goes
 * through [ReportRotation] (its paths: `ReportRotationTest`).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ReportShareTest {

    @Test
    fun the_chooser_answers_a_chosen_target_to_the_receiver() {
        val ctx = RuntimeEnvironment.getApplication()
        val send = Intent(Intent.ACTION_SEND).setType("text/plain")
        val chooser = reportChooser(ctx, send, "share")
        @Suppress("DEPRECATION")
        val sender = chooser.getParcelableExtra<IntentSender>(Intent.EXTRA_CHOSEN_COMPONENT_INTENT_SENDER)
        assertNotNull("the chooser reports the chosen target", sender)
        val pending = PendingIntent.getBroadcast(
            ctx,
            0,
            Intent().setClassName(ctx, RECEIVER),
            PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE,
        )
        assertNotNull("the answer is a broadcast to $RECEIVER", pending)
    }

    /** Instrument: [MainSourceTree]; the count of files read is the proof it ran. */
    @Test
    fun every_rotation_goes_through_report_rotation() {
        val files = MainSourceTree.files()
        val callers = files
            .filter { MainSourceTree.masked(it.readText()).contains("DiagJournal.rotate(") }
            .map { MainSourceTree.relative(it) }
        assertTrue("files read: ${files.size}", files.size > 100)
        assertEquals(listOf("ui/about/ReportRotation.kt"), callers)
    }

    private companion object {
        const val RECEIVER = "org.min.android.ui.about.ReportSharedReceiver"
    }
}
