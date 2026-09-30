// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.test.junit4.v2.createComposeRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.min.android.ui.theme.minColors
import org.robolectric.RobolectricTestRunner

/**
 * TASK-190: no peers is a normal state of a mesh messenger, so the chip
 * says it in a quiet tone, not in the error colour.
 */
@RunWith(RobolectricTestRunner::class)
class StatusChipToneTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun offline_is_quiet_in_both_themes() {
        val seen = mutableListOf<Triple<Color, Color, Color>>()
        compose.setContent {
            for (dark in listOf(false, true)) {
                MinTheme(useDarkTheme = dark) {
                    seen += Triple(
                        netStateColor(NetState.Offline),
                        MaterialTheme.colorScheme.error,
                        MaterialTheme.minColors.text2,
                    )
                }
            }
        }
        compose.waitForIdle()
        assertEquals(2, seen.size)
        for ((tone, error, quiet) in seen) {
            assertNotEquals(error, tone)
            assertEquals(quiet, tone)
        }
    }
}
