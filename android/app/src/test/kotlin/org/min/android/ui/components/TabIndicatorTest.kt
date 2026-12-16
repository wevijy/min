// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.test.click
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.navigation.MainTabs
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner

/**
 * TASK-808 (decided 2026-12-16): the bottom bar's light moves with the pager —
 * while a finger drags between tabs it stands between them, not on one or
 * the other — and a tap lights no ripple over the whole tab.
 */
@RunWith(RobolectricTestRunner::class)
class TabIndicatorTest {

    @get:Rule
    val compose = createComposeRule()

    private val bar = 300f
    private val pill = 60f

    private fun center(span: TabIndicatorSpan) = span.start + span.width / 2

    @Test
    fun the_span_sits_on_the_tab_at_a_whole_position() {
        val first = tabIndicatorSpan(0f, 3, bar, pill, stretch = 0.4f, rtl = false)
        assertEquals(50f, center(first), 0.01f)
        assertEquals(pill, first.width, 0.01f)
        val last = tabIndicatorSpan(2f, 3, bar, pill, stretch = 0.4f, rtl = false)
        assertEquals(250f, center(last), 0.01f)
        assertEquals(pill, last.width, 0.01f)
    }

    @Test
    fun between_tabs_the_span_stands_between_them_and_stretches() {
        val mid = tabIndicatorSpan(0.5f, 3, bar, pill, stretch = 0.4f, rtl = false)
        assertEquals(100f, center(mid), 0.01f)
        assertEquals(pill + 0.4f * 100f, mid.width, 0.01f)
        val flat = tabIndicatorSpan(0.5f, 3, bar, pill, stretch = 0f, rtl = false)
        assertEquals("no stretch when motion is reduced", pill, flat.width, 0.01f)
    }

    @Test
    fun the_span_mirrors_in_rtl_and_stays_on_the_bar() {
        val rtl = tabIndicatorSpan(0f, 3, bar, pill, stretch = 0.4f, rtl = true)
        assertEquals(250f, center(rtl), 0.01f)
        val over = tabIndicatorSpan(5f, 3, bar, pill, stretch = 0.4f, rtl = false)
        assertEquals("clamped to the last tab", 250f, center(over), 0.01f)
    }

    @Test
    fun tab_active_share_falls_off_with_distance() {
        assertEquals(1f, tabActiveShare(1f, 1), 0.001f)
        assertEquals(0.75f, tabActiveShare(1.25f, 1), 0.001f)
        assertEquals(0f, tabActiveShare(2f, 0), 0.001f)
    }

    /**
     * AC #1: the indicator follows the pager's offset. A finger held halfway
     * through a drag from Chats toward Contacts leaves the pager between its
     * pages; the indicator must stand between the two tabs. With the bar fed
     * the selected index (the old wiring) it stays on Chats.
     */
    @Test
    fun tab_indicator_follows_pager_offset() {
        var tab by mutableStateOf(MinTab.Chats.route)
        compose.setContent {
            MinTheme {
                Box(Modifier.size(360.dp, 640.dp)) {
                    MainTabs(tab = tab, onTab = { tab = it }) { _, _ -> Box(Modifier.fillMaxSize()) }
                }
            }
        }
        val indicator = compose.onNodeWithTag(TAB_INDICATOR_TAG)
        val bar = compose.onNodeWithTag(TAB_BAR_TAG).getBoundsInRoot()
        val slot = (bar.right - bar.left) / MinTab.entries.size
        fun indicatorCenter(): Float {
            val b = indicator.getBoundsInRoot()
            return ((b.left + b.right) / 2).value
        }
        val chats = (bar.left + slot / 2).value
        val contacts = (bar.left + slot * 1.5f).value
        assertEquals("rests on Chats", chats, indicatorCenter(), 1f)

        compose.onRoot().performTouchInput {
            down(Offset(width * 0.8f, height * 0.4f))
            // Small steps past the touch slop, then about 40 % of the page.
            repeat(20) { moveBy(Offset(-width * 0.02f, 0f)) }
        }
        compose.waitForIdle()
        val held = indicatorCenter()
        assertTrue(
            "mid-drag the indicator stands between Chats ($chats) and Contacts ($contacts): $held",
            held > chats + 0.15f * (contacts - chats) && held < contacts - 0.15f * (contacts - chats),
        )

        compose.onRoot().performTouchInput { repeat(10) { moveBy(Offset(-width * 0.02f, 0f)) }; up() }
        compose.waitForIdle()
        assertEquals("settled on Contacts", contacts, indicatorCenter(), 1f)
        assertEquals(MinTab.Nearby.route, tab)
    }

    /** AC #2: a tap moves the indicator to the tab (the ripple itself is checked on the emulator). */
    @Test
    fun a_tapped_tab_moves_the_indicator() {
        var current by mutableStateOf(MinTab.Chats.route)
        compose.setContent {
            MinTheme {
                Box(Modifier.size(360.dp, 120.dp)) {
                    var position by remember { mutableStateOf(0f) }
                    BottomTabBar(
                        current = current,
                        onTab = { route ->
                            current = route
                            position = MinTab.entries.indexOfFirst { it.route == route }.toFloat()
                        },
                        position = { position },
                        contactsBadge = 0,
                    )
                }
            }
        }
        val bar = compose.onNodeWithTag(TAB_BAR_TAG).getBoundsInRoot()
        val slot = (bar.right - bar.left) / MinTab.entries.size
        compose.onNodeWithTag(TAB_BAR_TAG).performTouchInput {
            click(Offset((slot * 2.5f).toPx(), height / 2f))
        }
        compose.waitForIdle()
        val b = compose.onNodeWithTag(TAB_INDICATOR_TAG).getBoundsInRoot()
        assertEquals((bar.left + slot * 2.5f).value, ((b.left + b.right) / 2).value, 1f)
        assertEquals(MinTab.Settings.route, current)
    }
}
