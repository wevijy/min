// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowActivityManager.ApplicationExitInfoBuilder
import timber.log.Timber

/**
 * TASK-464: the previous exits reach the journal once each, as numbers.
 * Two starts over the same record: the second writes nothing. The record's
 * description holds text, so its absence from the lines is not vacuous.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DiagExitsTest {

    @Test
    fun each_exit_is_written_once_with_numbers_only() {
        val app = RuntimeEnvironment.getApplication()
        val am = app.getSystemService(ActivityManager::class.java)
        val now = System.currentTimeMillis()
        for ((ago, reason) in listOf(5_000L to ApplicationExitInfo.REASON_LOW_MEMORY, 9_000L to ApplicationExitInfo.REASON_CRASH)) {
            shadowOf(am).addApplicationExitInfo(
                ApplicationExitInfoBuilder.newBuilder()
                    .setProcessName(app.packageName)
                    .setTimestamp(now - ago)
                    .setReason(reason)
                    .setDescription("secret text")
                    .build(),
            )
        }
        val prefs = app.getSharedPreferences("diag-exits-test", Context.MODE_PRIVATE)
        // MinApp starts the journal and notes the exits on its own thread
        // meanwhile; only this thread's lines are the test's.
        val self = Thread.currentThread()
        val lines = mutableListOf<String>()
        val tree = DiagTree { _, _, text -> if (Thread.currentThread() === self) lines += text }
        Timber.plant(tree)
        try {
            DiagExits.note(app, prefs)
            DiagExits.note(app, prefs)
        } finally {
            Timber.uproot(tree)
        }
        assertEquals(lines.toString(), 2, lines.size)
        assertEquals(
            listOf(ApplicationExitInfo.REASON_CRASH, ApplicationExitInfo.REASON_LOW_MEMORY).map { "reason=$it " },
            lines.map { Regex("reason=\\d+ ").find(it)!!.value },
        )
        for (line in lines) {
            assertFalse(line, line.contains("secret"))
        }
    }

    @Test
    fun unseen_keeps_newer_exits_oldest_first() {
        val exits = listOf(DiagExits.Exit(30, 1, 0, 0), DiagExits.Exit(10, 2, 0, 0), DiagExits.Exit(20, 3, 0, 0))
        assertEquals(listOf(20L, 30L), DiagExits.unseen(exits, 10).map { it.timestampMs })
    }
}
