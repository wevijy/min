// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.compose.ui.test.swipeLeft
import androidx.compose.ui.test.swipeRight
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * TASK-676 (decided 2026-12-09: "the gestures don't work here"; maintainer on the
 * emulator: 0 of 2 sideways swipes switched the card sheet's tab): a swipe
 * toward the start edge goes from "Show" to "Scan", the other way back; a
 * drag down is the sheet's and switches nothing.
 */
@RunWith(RobolectricTestRunner::class)
class CardSheetSwipeTest {

    @get:Rule
    val compose = createComposeRule()

    private fun sheet(start: CardSheetMode, seen: MutableList<CardSheetMode>) {
        compose.setContent {
            var tab by remember { mutableStateOf(start) }
            Box(
                Modifier
                    .size(360.dp, 480.dp)
                    .testTag("sheet")
                    .swipeBetweenTabs(tab, rtl = false) {
                        seen += it
                        tab = it
                    },
            )
        }
    }

    @Test
    fun a_sideways_swipe_switches_show_and_scan() {
        val seen = mutableListOf<CardSheetMode>()
        sheet(CardSheetMode.SHOW, seen)
        compose.onNodeWithTag("sheet").performTouchInput { swipeLeft() }
        compose.waitForIdle()
        compose.onNodeWithTag("sheet").performTouchInput { swipeRight() }
        compose.waitForIdle()
        assertEquals(listOf(CardSheetMode.SCAN, CardSheetMode.SHOW), seen)
    }

    /** Control arm: the same box takes a drag down without switching — the sheet keeps its close gesture. */
    @Test
    fun a_drag_down_switches_nothing() {
        val seen = mutableListOf<CardSheetMode>()
        sheet(CardSheetMode.SHOW, seen)
        compose.onNodeWithTag("sheet").performTouchInput { swipeDown() }
        compose.waitForIdle()
        assertEquals(emptyList<CardSheetMode>(), seen)
    }

    @Test
    fun the_target_of_a_drag() {
        val t = 100f
        assertEquals(CardSheetMode.SCAN, swipeTarget(CardSheetMode.SHOW, -150f, t, rtl = false))
        assertEquals(null, swipeTarget(CardSheetMode.SCAN, -150f, t, rtl = false))
        assertEquals(CardSheetMode.SHOW, swipeTarget(CardSheetMode.SCAN, 150f, t, rtl = false))
        assertEquals("too short", null, swipeTarget(CardSheetMode.SHOW, -50f, t, rtl = false))
        assertEquals("mirrored", CardSheetMode.SCAN, swipeTarget(CardSheetMode.SHOW, 150f, t, rtl = true))
    }
}
