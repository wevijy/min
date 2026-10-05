// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-213 (AUDIT-3, LOW): "Share diagnostics" handed the crash log to the
 * system chooser without showing it. A stack trace can carry what the user
 * would not send, so the log and the counters are now shown first, exactly
 * as they will leave, and go out only on an explicit Share. With nothing to
 * send the button used to do nothing; now it says so.
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "en")
class DiagnosticsPreviewTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun tempLog(text: String?): File {
        val dir = Files.createTempDirectory("diag").toFile()
        return File(dir, "crash.log").also { if (text != null) it.writeText(text) }
    }

    @Test
    fun the_report_carries_the_log_text_and_the_summary() {
        val report = readDiagnostics(tempLog("=== ts=1 thread=main ===\nboom"), "rx=1 tx=2")
        assertEquals("=== ts=1 thread=main ===\nboom", report.logText)
        assertEquals("rx=1 tx=2", report.summary)
        assertTrue(!report.isEmpty)
    }

    @Test
    fun a_missing_or_empty_log_and_no_counters_is_an_empty_report() {
        assertTrue(readDiagnostics(tempLog(null), null).isEmpty)
        val empty = readDiagnostics(tempLog(""), null)
        assertNull(empty.logText)
        assertTrue(empty.isEmpty)
    }

    @Test
    fun the_preview_shows_what_leaves_and_shares_only_on_tap() {
        var shared = 0
        compose.setContent {
            MinTheme {
                DiagnosticsPreviewDialog(
                    report = Diagnostics(summary = "rx=1 tx=2", logText = "boom-trace"),
                    onShare = { shared++ },
                    onDismiss = {},
                )
            }
        }
        compose.onNodeWithText("boom-trace", substring = true).assertExists()
        compose.onNodeWithText("rx=1 tx=2", substring = true).assertExists()
        assertEquals("nothing leaves before the tap", 0, shared)
        compose.onNodeWithText(str(R.string.about_diag_share)).performClick()
        compose.waitForIdle()
        assertEquals(1, shared)
    }

    @Test
    fun an_empty_report_says_so_and_offers_no_share() {
        compose.setContent {
            MinTheme {
                DiagnosticsPreviewDialog(
                    report = Diagnostics(summary = null, logText = null),
                    onShare = { error("must not share an empty report") },
                    onDismiss = {},
                )
            }
        }
        compose.onNodeWithText(str(R.string.about_diag_empty)).assertExists()
        compose.onAllNodesWithText(str(R.string.about_diag_share)).assertCountEquals(0)
    }
}
