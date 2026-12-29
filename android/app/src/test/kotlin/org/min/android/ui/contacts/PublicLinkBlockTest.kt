// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.components.rememberCopyFeedback
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-595 AC#3: a public link is created only past a warning of what its
 * holders can do, in Russian and in English; once out it is copied without
 * asking again and revoked past a question of its own.
 */
@RunWith(RobolectricTestRunner::class)
class PublicLinkBlockTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private var links = 0
    private var revocations = 0
    private var sent = 0

    private fun show(active: Boolean) {
        compose.setContent {
            MinTheme {
                Column {
                    PublicLinkBlock(
                        active = active,
                        copied = rememberCopyFeedback(),
                        revokeFailed = false,
                        onLink = { links++ },
                        onRevoke = { revocations++ },
                        onSend = { sent++ },
                    )
                }
            }
        }
    }

    private fun tap(id: Int) = compose.onNodeWithText(app.getString(id)).performClick()

    private fun creationIsWarned() {
        show(active = false)
        compose.onAllNodesWithText(app.getString(R.string.card_public_warn)).assertCountEquals(0)
        tap(R.string.card_public)
        compose.onNodeWithText(app.getString(R.string.card_public_warn)).assertIsDisplayed()
        assertEquals("a link was made before the warning was answered", 0, links)

        tap(R.string.cancel)
        assertEquals(0, links)
        compose.onAllNodesWithText(app.getString(R.string.card_public_warn)).assertCountEquals(0)

        tap(R.string.card_public)
        tap(R.string.card_public_create)
        assertEquals(1, links)
    }

    @Test
    fun aPublicLinkIsCreatedOnlyPastTheWarning() {
        creationIsWarned()
        assertTrue(app.getString(R.string.card_public_warn).startsWith("A public link"))
    }

    @Test
    @Config(qualifiers = "ru")
    fun theWarningIsShownInRussian() {
        creationIsWarned()
        assertTrue(app.getString(R.string.card_public_warn).startsWith("Публичная ссылка"))
    }

    @Test
    fun aLinkThatIsOutIsCopiedAtOnceAndRevokedPastAQuestion() {
        show(active = true)
        tap(R.string.card_public_copy)
        assertEquals(1, links)
        compose.onAllNodesWithText(app.getString(R.string.card_public_warn)).assertCountEquals(0)
        // TASK-928: and sent as a file at once.
        tap(R.string.card_public_send)
        assertEquals(1, sent)

        tap(R.string.card_public_revoke)
        compose.onNodeWithText(app.getString(R.string.card_public_revoke_warn)).assertIsDisplayed()
        assertEquals(0, revocations)
        tap(R.string.card_public_revoke_confirm)
        assertEquals(1, revocations)
    }
}
