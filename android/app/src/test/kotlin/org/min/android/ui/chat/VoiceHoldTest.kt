// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.activity.OnBackPressedDispatcher
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.MinHapticPlayer
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-670 (decided 2026-12-07, «как в телеграмме»): the mic of the input bar
 * records while it is held. Letting go sends, sliding toward the start edge
 * throws the note away, sliding up locks it to record hands-free until «Send»
 * or «Delete», and a tap too short to be a recording says how to record.
 *
 * Driven through the real bar and real touches: the gesture is the feature.
 */
@RunWith(RobolectricTestRunner::class)
class VoiceHoldTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private class FakeCapture : VoiceCapture {
        var starts = 0
        var stops = 0
        var cancels = 0
        override fun start(): Result<Unit> {
            starts++
            return Result.success(Unit)
        }
        override fun stop(): Pair<String, ByteArray>? {
            stops++
            return "voice_$stops.ogg" to byteArrayOf(1, 2, 3)
        }
        override fun cancel() {
            cancels++
        }
        override fun level(): Float = 0.5f
    }

    private var now = 10_000L
    private val capture = FakeCapture()
    private val sent = mutableListOf<String>()
    private val felt = mutableListOf<MinHaptic>()
    private val hold = VoiceHold(
        capture = capture,
        nowMs = { now },
        hasMic = { true },
        haptics = MinHapticPlayer { felt += it },
        onSend = { name, _ -> sent += name },
    )

    private fun bar() {
        compose.setContent {
            // Room above the bar, as in a chat, for the lock and the tip drawn over it.
            back = LocalOnBackPressedDispatcherOwner.current!!.onBackPressedDispatcher
            MinTheme {
                Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.Bottom) {
                ChatInputBar(
                    draft = "",
                    onDraftChange = {},
                    attachMenu = false,
                    onAttachMenu = {},
                    onPickImage = {},
                    onPickFile = {},
                    voice = hold,
                    onSend = {},
                    hint = "",
                )
                }
            }
        }
    }

    private lateinit var back: OnBackPressedDispatcher

    private fun pressBack() {
        compose.runOnUiThread { back.onBackPressed() }
        compose.waitForIdle()
    }

    private fun px(dp: androidx.compose.ui.unit.Dp) = with(compose.density) { dp.toPx() }

    private val mic get() = compose.onNodeWithContentDescription(str(R.string.chat_voice_cd))

    /** The same button once a slide up locked the note: it reads «Send» then. */
    private val micOrSend
        get() = compose.onNode(
            hasContentDescription(str(R.string.chat_voice_cd)) or hasContentDescription(str(R.string.voice_record_send)),
        )

    /** Press the mic, move by [by] while holding [heldMs], let go. */
    private fun pressFor(heldMs: Long, by: Offset = Offset.Zero) {
        mic.performTouchInput {
            down(center)
            if (by != Offset.Zero) moveBy(by)
        }
        now += heldMs
        micOrSend.performTouchInput { up() }
        compose.waitForIdle()
    }

    @Test
    fun releasing_the_mic_sends_and_sliding_left_cancels() {
        bar()
        val cancelPx = px(VOICE_CANCEL_DRAG)
        val lockPx = px(VOICE_LOCK_DRAG)

        // Hold and let go: the note goes out.
        pressFor(heldMs = 2_000L)
        assertEquals("the hold started the microphone", 1, capture.starts)
        assertEquals("letting go sent the note", listOf("voice_1.ogg"), sent)
        assertEquals(VoiceHoldPhase.Idle, hold.phase)

        // Live control of the threshold: a slide short of it still sends.
        pressFor(heldMs = 2_000L, by = Offset(-cancelPx * 0.5f, 0f))
        assertEquals("half the way left is not a cancel", listOf("voice_1.ogg", "voice_2.ogg"), sent)
        assertEquals(0, capture.cancels)

        // Slide left past the threshold: thrown away, nothing goes out on letting go.
        pressFor(heldMs = 2_000L, by = Offset(-cancelPx * 1.2f, 0f))
        assertEquals("sliding left sent nothing", 2, sent.size)
        assertEquals("sliding left dropped the clip", 1, capture.cancels)
        assertEquals(VoiceHoldPhase.Idle, hold.phase)

        // Slide up: locked, the finger leaves and the note keeps recording.
        pressFor(heldMs = 2_000L, by = Offset(0f, -lockPx * 1.2f))
        assertEquals("letting go of a locked note records on", VoiceHoldPhase.Locked, hold.phase)
        assertEquals(2, sent.size)
        compose.onNodeWithContentDescription(str(R.string.voice_record_delete)).assertIsDisplayed()
        compose.onNodeWithContentDescription(str(R.string.voice_record_send)).assertIsDisplayed().performClick()
        compose.waitForIdle()
        assertEquals("«Send» sent the locked note", 3, sent.size)
        assertEquals(VoiceHoldPhase.Idle, hold.phase)

        // Locked again, then «Delete»: dropped.
        pressFor(heldMs = 2_000L, by = Offset(0f, -lockPx * 1.2f))
        compose.onNodeWithContentDescription(str(R.string.voice_record_delete)).performClick()
        compose.waitForIdle()
        assertEquals("«Delete» sent nothing", 3, sent.size)
        assertEquals(2, capture.cancels)
        assertEquals(VoiceHoldPhase.Idle, hold.phase)

        assertEquals(5, capture.starts)
        assertEquals(
            listOf(
                MinHaptic.RecordStart, MinHaptic.RecordStop,
                MinHaptic.RecordStart, MinHaptic.RecordStop,
                MinHaptic.RecordStart, MinHaptic.RecordCancel,
                MinHaptic.RecordStart, MinHaptic.RecordLock, MinHaptic.RecordStop,
                MinHaptic.RecordStart, MinHaptic.RecordLock, MinHaptic.RecordCancel,
            ),
            felt,
        )
    }

    /**
     * Found on the emulator with the edge exclusion switched off: the system
     * took the swipe for Back, cancelled the touch, and the note went out as
     * if the finger had lifted. A touch taken away drops the note.
     */
    @Test
    fun a_touch_the_system_takes_away_drops_the_note() {
        bar()
        mic.performTouchInput {
            down(center)
            moveBy(Offset(-px(VOICE_CANCEL_DRAG) * 0.3f, 0f))
        }
        now += 2_000L
        micOrSend.performTouchInput { cancel() }
        compose.waitForIdle()
        assertTrue("a cancelled touch sent nothing", sent.isEmpty())
        assertEquals(1, capture.cancels)
        assertEquals(VoiceHoldPhase.Idle, hold.phase)

        // Control: the same hold lifted by the finger sends.
        pressFor(heldMs = 2_000L, by = Offset(-px(VOICE_CANCEL_DRAG) * 0.3f, 0f))
        assertEquals(1, sent.size)
    }

    /**
     * Back works during a locked note and loses nothing unasked: it asks to
     * delete the recording (Telegram's way); «Keep recording» goes on.
     */
    @Test
    fun back_on_a_locked_note_asks_before_deleting_it() {
        bar()
        val up = Offset(0f, -px(VOICE_LOCK_DRAG) * 1.2f)
        pressFor(heldMs = 2_000L, by = up)
        assertEquals(VoiceHoldPhase.Locked, hold.phase)

        pressBack()
        assertEquals("Back alone dropped nothing", VoiceHoldPhase.Locked, hold.phase)
        compose.onNodeWithText(str(R.string.voice_keep_recording)).performClick()
        compose.waitForIdle()
        assertEquals("«Keep recording» records on", VoiceHoldPhase.Locked, hold.phase)
        assertEquals(0, capture.cancels)

        pressBack()
        compose.onNodeWithText(str(R.string.voice_drop_title)).assertIsDisplayed()
        compose.onNodeWithText(str(R.string.voice_record_delete)).performClick()
        compose.waitForIdle()
        assertEquals(VoiceHoldPhase.Idle, hold.phase)
        assertEquals(1, capture.cancels)
        assertTrue(sent.isEmpty())
        assertFalse("with no note, Back is the screen's again", back.hasEnabledCallbacks())
    }

    @Test
    fun a_short_tap_says_how_to_record_and_sends_nothing() {
        bar()
        pressFor(heldMs = 200L)
        assertTrue("a tap sent nothing", sent.isEmpty())
        assertEquals("the tap's clip was dropped", 1, capture.cancels)
        assertEquals(VoiceHoldPhase.Idle, hold.phase)
        compose.onNodeWithText(str(R.string.voice_hold_tip)).assertIsDisplayed()

        // Control: the same press held past the floor sends.
        pressFor(heldMs = SHORT_HOLD_MS + 100L)
        assertEquals(1, sent.size)
    }
}
