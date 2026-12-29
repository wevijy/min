// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.media.VoiceNow
import org.min.android.recovery.RecoverySession
import org.min.android.security.AppLockVault
import org.min.android.security.ByteSealer
import org.min.android.security.LockStore
import org.min.android.ui.components.MenuCheck
import org.min.android.ui.components.NowPlayingContent
import org.min.android.ui.recovery.RecoveryGateScreen
import org.min.android.ui.settings.MailNodeRow
import org.min.android.ui.settings.MailOnlyNode
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** TASK-555: state a screen reader hears, and text a large font does not cut. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class A11yStateTest {

    @get:Rule
    val compose = createComposeRule()

    private fun s(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun show(fontScale: Float = 1f, content: @Composable () -> Unit) {
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                val base = LocalDensity.current
                CompositionLocalProvider(LocalDensity provides Density(base.density, fontScale)) { content() }
            }
        }
    }

    @Test
    fun menuCheckExposesState() {
        show {
            Column {
                DropdownMenuItem(text = { Text(MUTE) }, trailingIcon = { MenuCheck() }, onClick = {})
                DropdownMenuItem(text = { Text(PIN) }, onClick = {})
            }
        }
        val checked = s(R.string.menu_item_checked)
        assertTrue(
            "the checked item names its state",
            compose.onAllNodes(hasText(MUTE) and hasContentDescription(checked)).fetchSemanticsNodes().size == 1,
        )
        assertTrue(
            "control: an unchecked item does not",
            compose.onAllNodes(hasText(PIN) and hasContentDescription(checked)).fetchSemanticsNodes().isEmpty(),
        )
    }

    @Test
    fun nowPlayingBarFitsLargeFont() {
        val now = VoiceNow("k", "Konstantin Konstantinopolsky", chat = null, positionMs = 61_000, durationMs = 125_000, playing = true)
        show(fontScale = LARGEST) {
            Column(Modifier.width(360.dp)) { NowPlayingContent(now = now, speed = 1.5f, onToggle = {}, onSpeed = {}, onStop = {}, onOpen = {}) }
        }
        val cut = mutableListOf<String>()
        var texts = 0
        for (node in compose.onAllNodes(hasText("", substring = true), useUnmergedTree = true).fetchSemanticsNodes()) {
            if (SemanticsActions.GetTextLayoutResult !in node.config) continue
            val layouts = mutableListOf<TextLayoutResult>()
            node.config[SemanticsActions.GetTextLayoutResult].action?.invoke(layouts)
            for (layout in layouts) {
                texts++
                // Cut by its box, not ellipsized: the laid-out lines are taller
                // than the height the text was given.
                if (layout.multiParagraph.height > layout.size.height + 0.5f) cut += layout.layoutInput.text.text
            }
        }
        assertTrue("texts examined: $texts", texts >= 2)
        assertTrue("cut at font $LARGEST: $cut", cut.isEmpty())
    }

    @Test
    fun the_recovery_gate_button_is_reachable_at_the_largest_font() {
        val store = MemoryStore()
        show(fontScale = LARGEST) {
            RecoveryGateScreen(session = RecoverySession(store, AppLockVault(store, NoPin), opens = { _, _ -> false }), onReauthed = {})
        }
        compose.onAllNodesWithText(s(R.string.recovery_gate_title)).fetchSemanticsNodes().let { assertTrue(it.isNotEmpty()) }
        compose.onNodeWithText(s(R.string.recovery_sign_in)).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun mailNodeSelectionIsSemantic() {
        // TASK-720: the choice is the switch under each mail node, its state heard as on/off.
        val node = MailOnlyNode("ab".repeat(16), "Library node", takesMail = true, lastSeenMs = 0L)
        show {
            Column {
                MailNodeRow(node = node, mailHere = true, seen = null, onMailHere = {}, onRemove = {})
                MailNodeRow(node = node.copy(name = "Other node"), mailHere = false, seen = null, onMailHere = {}, onRemove = {})
            }
        }
        val switches = compose.onAllNodesWithText(s(R.string.nodes_mail_here))
        switches.assertCountEquals(2)
        switches[0].assertIsOn()
        switches[1].assertIsOff()
    }

    private class MemoryStore : LockStore {
        val strings = mutableMapOf<String, String>()
        val bools = mutableMapOf<String, Boolean>()
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun int(key: String): Int = 0
        override fun write(strings: Map<String, String?>, bools: Map<String, Boolean>, ints: Map<String, Int>): Boolean {
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            this.bools.putAll(bools)
            return true
        }
    }

    private object NoPin : ByteSealer {
        override fun seal(plaintext: ByteArray): String = ""
        override fun unseal(blob: String): ByteArray? = null
    }

    private companion object {
        const val MUTE = "Mute notifications"
        const val PIN = "Pin chat"
        const val LARGEST = 2f
    }
}
