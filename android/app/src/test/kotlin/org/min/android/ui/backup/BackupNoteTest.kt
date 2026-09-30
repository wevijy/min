// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner

/**
 * TASK-190: the outcome of a backup action appeared silently for TalkBack.
 * Both a success and a failure are announced when they appear.
 */
@RunWith(RobolectricTestRunner::class)
class BackupNoteTest {

    @get:Rule
    val compose = createComposeRule()

    private val announced =
        SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite)

    @Test
    fun success_and_failure_are_announced() {
        compose.setContent {
            MinTheme {
                androidx.compose.foundation.layout.Column {
                    BackupNoteText(BackupNote("saved", failed = false))
                    BackupNoteText(BackupNote("failed", failed = true))
                }
            }
        }
        compose.onNodeWithText("saved").assert(announced)
        compose.onNodeWithText("failed").assert(announced)
    }
}
