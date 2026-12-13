// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.heardAfterCard
import org.min.android.store.ContactPrefs
import org.min.android.store.ContactStore
import org.min.android.ui.theme.AccentChoicesDark
import org.min.android.ui.theme.MinTheme
import org.min.android.ui.theme.minColorScheme
import org.min.android.ui.theme.minPalette
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-691: the decisions of 2026-12-12 and 2026-12-13 on the chat
 * screen, each as a check that would turn red if the code fell back.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class ChatRedesignTest {

    @get:Rule
    val compose = createComposeRule()

    private class MemPrefs : ContactPrefs {
        val map = HashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
        override fun remove(key: String) {
            map.remove(key)
        }
    }

    private val tag = "chat:${ChatElement.TRUST_BANNER.name}"
    private val closeTag = "chat:${ChatElement.TRUST_BANNER_CLOSE.name}"

    private fun shown(t: String) = compose.onAllNodesWithTag(t).fetchSemanticsNodes().isNotEmpty()

    /** The strip closes with ✕, and the mark outlives the screen: a new store over the same prefs reads it. */
    @Test
    fun trust_banner_closing_hides_it_and_the_state_persists() {
        val prefs = MemPrefs()
        val store = ContactStore(prefs)
        compose.setContent {
            MinTheme {
                ChatTrustBanner(
                    collision = false,
                    closedAtFirst = { store.isTrustBannerClosed(PEER) },
                    onClose = { store.closeTrustBanner(PEER) },
                    onVerify = {},
                    key = PEER,
                )
            }
        }
        assertTrue("the strip shows before it is closed", shown(tag))
        compose.onNodeWithTag(closeTag).performClick()
        compose.waitForIdle()
        assertFalse("the strip is gone once closed", shown(tag))

        val reopened = ContactStore(prefs)
        assertTrue("the closed mark persists", reopened.isTrustBannerClosed(PEER))
        assertFalse("another contact's strip is not closed", reopened.isTrustBannerClosed(OTHER))
        assertFalse(trustBannerShown(verified = false, collision = false, closed = true))
        reopened.forget(PEER)
        assertFalse("forgetting the contact drops the mark", reopened.isTrustBannerClosed(PEER))
    }

    /** A name shared with another contact brings the strip back, loud and without ✕. */
    @Test
    fun trust_banner_name_collision_shows_it_even_after_it_was_closed() {
        val store = ContactStore(MemPrefs()).apply { closeTrustBanner(PEER) }
        compose.setContent {
            MinTheme {
                ChatTrustBanner(
                    collision = true,
                    closedAtFirst = { store.isTrustBannerClosed(PEER) },
                    onClose = { store.closeTrustBanner(PEER) },
                    onVerify = {},
                    key = PEER,
                )
            }
        }
        assertTrue("the collision strip shows though the plain one was closed", shown(tag))
        assertFalse("the collision strip cannot be closed", shown(closeTag))
        assertTrue(trustBannerShown(verified = false, collision = true, closed = true))
        assertFalse("a verified contact has no strip", trustBannerShown(verified = true, collision = true, closed = false))
    }

    /**
     * "Delivered" takes the accent the person picked (decision
     * 2026-12-12); "read" must still be told from it — by colour, not only
     * by the second check — in both themes and with every accent swatch.
     * The light theme's old pair (green ✓, teal ✓✓) read 1.02:1.
     */
    @Test
    fun delivered_and_read_marks_differ_in_every_theme_and_accent() {
        for (dark in listOf(false, true)) {
            for (index in AccentChoicesDark.indices) {
                val scheme = minColorScheme(dark, index)
                val palette = minPalette(dark, index)
                val delivered = deliveredInk(scheme)
                val read = readInk(palette)
                assertEquals("delivered is the picked accent", scheme.primary, delivered)
                val where = "dark=$dark accent=$index"
                assertTrue("$where: delivered vs read ${contrast(delivered, read)}", contrast(delivered, read) >= MIN_APART)
                assertTrue("$where: delivered on the bubble", contrast(delivered, palette.bubbleMe) >= MIN_GLYPH)
                assertTrue("$where: read on the bubble", contrast(read, palette.bubbleMe) >= MIN_GLYPH)
            }
        }
    }

    /**
     * Found on the emulator: right after a card import the header read
     * "на связи 1 мин назад" of a peer never heard — the import stamps the
     * peer's row. A time at or before the import is the card's.
     */
    @Test
    fun a_card_import_is_not_a_sign_of_the_peer() {
        val imported = 1_000_000L
        assertNull(heardAfterCard(heardMs = imported - 5, cardImportedAtMs = imported))
        assertNull(heardAfterCard(heardMs = imported, cardImportedAtMs = imported))
        assertEquals(imported + 1, heardAfterCard(heardMs = imported + 1, cardImportedAtMs = imported))
        assertEquals(42L, heardAfterCard(heardMs = 42L, cardImportedAtMs = null))
        assertNull(heardAfterCard(heardMs = null, cardImportedAtMs = imported))

        val store = ContactStore(MemPrefs()).apply { markCardImported(PEER, imported) }
        assertEquals(imported, store.cardImportedAt(PEER))
        store.forget(PEER)
        assertNull("forgetting the contact drops the stamp", store.cardImportedAt(PEER))
    }

    @Test
    fun only_the_last_waiting_message_says_how_long() {
        val messages = listOf(
            ChatMsg("a", mine = true, text = "1", timeMs = 1L, status = MsgStatus.WAITING),
            ChatMsg("b", mine = true, text = "2", timeMs = 2L, status = MsgStatus.STORED_ON_NODE),
            ChatMsg("c", mine = false, text = "3", timeMs = 3L),
            ChatMsg("d", mine = true, text = "4", timeMs = 4L, status = MsgStatus.DELIVERED),
            ChatMsg("e", mine = true, text = "5", timeMs = 5L, status = MsgStatus.FAILED),
        )
        assertEquals("b", lastWaitingId(messages))
        // A read receipt makes a waiting one delivered (TASK-515): it no longer waits.
        val read = messages.map { if (it.id == "b") it.copy(readAtMs = 9L) else it }
        assertEquals("a", lastWaitingId(read))
        assertNull(lastWaitingId(messages.filter { !it.mine || it.status == MsgStatus.DELIVERED }))
    }

    @Test
    fun the_original_costs_its_packets_over_the_shrunk_ones_rounded_up() {
        assertEquals(44, originalCostRatio(originalBytes = 3_100_000, shrunkBytes = 70_500))
        assertEquals(2, originalCostRatio(originalBytes = 415, shrunkBytes = 414))
        assertEquals(1, originalCostRatio(originalBytes = 400, shrunkBytes = 414))
    }

    private fun contrast(a: Color, b: Color): Double {
        val hi = maxOf(a.luminance(), b.luminance()) + 0.05
        val lo = minOf(a.luminance(), b.luminance()) + 0.05
        return hi.toDouble() / lo
    }

    private companion object {
        const val PEER = "a3f91c278e40aa01a3f91c278e40aa01"
        const val OTHER = "c99781df2ad95eedc99781df2ad95eed"

        /** Two marks this far apart in lightness read as two colours at 13 dp (measured pairs: 1.74..3.12). */
        const val MIN_APART = 1.7

        /** WCAG non-text contrast for a glyph. */
        const val MIN_GLYPH = 3.0
    }
}
