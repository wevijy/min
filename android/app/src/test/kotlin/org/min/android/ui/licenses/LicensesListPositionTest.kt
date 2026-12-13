// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.licenses

import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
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
 * TASK-719 (design audit №19): Back from a licence text put the list back
 * at its top; whoever read the list down to an entry lost the place.
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "w360dp-h740dp")
class LicensesListPositionTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    @OptIn(ExperimentalTestApi::class)
    @Test
    fun design_audit_back_from_a_licence_keeps_the_list_where_it_was() {
        // The list ends with the last group; its last entry is far below the top.
        val deep = LicenseCatalog.load(app).last { it.kind == LicenseKind.entries.last() }.name
        compose.setContent { MinTheme { LicensesScreen(onBack = {}) } }
        compose.waitUntil(LOAD_MS) { compose.onAllNodes(hasScrollAction()).fetchSemanticsNodes().isNotEmpty() }
        compose.onAllNodes(hasScrollAction()).onFirst().performScrollToNode(hasText(deep))
        compose.onAllNodesWithText(deep).onFirst().performClick()
        compose.waitForIdle()
        compose.onNodeWithContentDescription(app.getString(R.string.nav_back)).performClick()
        compose.waitForIdle()
        assertTrue(
            "back at the entry that was opened, not at the top",
            compose.onAllNodesWithText(deep).fetchSemanticsNodes().isNotEmpty(),
        )
    }

    private companion object {
        const val LOAD_MS = 5_000L
    }
}
