// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import kotlin.math.abs

/**
 * TASK-806 item 1 (decided 2026-12-16): pulled down a little and let go, the
 * add-contact sheet springs back once — it must not swing on and on.
 *
 * Mechanism (Material 3 1.4 `ModalBottomSheet`): the sheet's content was
 * padded by the part of the status bar the sheet covered, worked out from
 * the sheet's offset, and the "expanded" anchor is the window height minus
 * the sheet's height. A sheet tall enough to reach the status bar changed
 * height with every pixel it moved, so its anchor moved with it: a drag slid
 * the sheet behind its own content, and the settle chased a moving target.
 * Measured on the emulator (`screenrecord`, 2026-12-16): the sheet's edge
 * went down 133 px, the QR under the finger 6 px.
 *
 * The instrument here is the same: while the finger holds the sheet down,
 * the segment ("Show" / "Scan") must move as far as the sheet does, and
 * after the release it must come back to where it was and stop. The window gets a status
 * bar inset (Robolectric gives none), dispatched to the sheet's own window.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w392dp-h850dp-xxhdpi")
class CardSheetSettleTest {

    @get:Rule
    val compose = createComposeRule()

    private val segment get() = compose.onNodeWithTag("place:${ChatsPlace.CARD_TABS.name}")
    private fun top(): Float = segment.getBoundsInRoot().top.value

    /** The sheet's surface: the one node shaped as a sheet. */
    private fun sheetTop(): Float =
        compose.onNode(SemanticsMatcher.expectValue(SemanticsProperties.Shape, MinShapes.sheet), useUnmergedTree = true)
            .getBoundsInRoot().top.value

    private fun open(mode: CardSheetMode) {
        compose.setContent {
            MinTheme {
                ContactCardSheet(
                    initial = CardSheetState(mode),
                    onDismiss = {},
                    onOpenChat = { _, _ -> },
                    onCardImported = { _, _ -> },
                    onAddContact = {},
                    knownAs = { null },
                )
            }
        }
        compose.waitForIdle()
        val shown = ShadowDialog.getShownDialogs().filter { it.isShowing }
        assertEquals("sheet windows on screen", 1, shown.size)
        val decor = shown.single().window!!.decorView
        val px = (STATUS_BAR_DP * decor.resources.displayMetrics.density).toInt()
        val insets = WindowInsetsCompat.Builder()
            .setInsets(WindowInsetsCompat.Type.statusBars(), Insets.of(0, px, 0, 0))
            .build()
        compose.runOnUiThread { ViewCompat.dispatchApplyWindowInsets(decor, insets) }
        compose.waitForIdle()
    }

    /** How far the sheet and its content went while the finger held the sheet down. */
    private data class Held(val sheet: Float, val content: Float)

    /**
     * Holds the sheet [pull] dp down from the segment and measures how far
     * the sheet and its content went, then lets go slowly (no fling) and
     * returns the trace of the content's offset from rest, frame by frame.
     */
    private fun pullAndRelease(pull: Float, frames: Int): Pair<Held, List<Float>> {
        val rest = top()
        val sheetRest = sheetTop()
        compose.mainClock.autoAdvance = false
        segment.performTouchInput {
            down(center)
            // Past the touch slop first, then the pull itself, in small steps.
            moveBy(Offset(0f, SLOP_DP.dp.toPx()), delayMillis = 40)
            repeat(STEPS) { moveBy(Offset(0f, (pull / STEPS).dp.toPx()), delayMillis = 40) }
        }
        repeat(10) { compose.mainClock.advanceTimeByFrame() }
        val held = Held(sheet = sheetTop() - sheetRest, content = top() - rest)
        segment.performTouchInput {
            advanceEventTime(300)
            up()
        }
        val trace = List(frames) {
            compose.mainClock.advanceTimeByFrame()
            top() - rest
        }
        println("CardSheetSettleTest: rest=$rest held=$held trace=${trace.map { "%.1f".format(it) }}")
        return held to trace
    }

    /** How many times the motion turns back, ignoring sub-[eps] jitter. */
    private fun reversals(trace: List<Float>, eps: Float = 0.5f): Int {
        var turns = 0
        var dir = 0
        for (i in 1 until trace.size) {
            val d = trace[i] - trace[i - 1]
            if (abs(d) < eps) continue
            val s = if (d > 0) 1 else -1
            if (dir != 0 && s != dir) turns++
            dir = s
        }
        return turns
    }

    private fun assertSettles(mode: CardSheetMode) {
        open(mode)
        val (held, trace) = pullAndRelease(PULL_DP, frames = 90)
        assertTrue("the pull moved the sheet (${held.sheet} dp) — the scene is live", held.sheet > 4f)
        assertEquals(
            "the content moves with the sheet, not behind it (sheet ${held.sheet} dp, content ${held.content} dp)",
            held.sheet,
            held.content,
            1f,
        )
        val tail = trace.takeLast(30)
        assertTrue("the sheet still moves half a second after the release: $tail", tail.maxOf { abs(it) } < 0.5f)
        assertTrue("the sheet swings (${reversals(trace)} turns) instead of one return", reversals(trace) <= 1)
    }

    @Test
    fun card_sheet_settles_after_a_small_drag() = assertSettles(CardSheetMode.SHOW)

    @Test
    fun scan_sheet_settles_after_a_small_drag() = assertSettles(CardSheetMode.SCAN)

    private companion object {
        /** A phone's status bar. */
        const val STATUS_BAR_DP = 32f

        /** How far the finger pulls the sheet: a slight pull, far from closing it. */
        const val PULL_DP = 48f

        /** The touch slop before a drag starts, rounded up. */
        const val SLOP_DP = 10

        const val STEPS = 12
    }
}
