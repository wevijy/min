// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.Snapshot
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.ui.chat.PlayerPanels.Companion.AUTO_HIDE_MS

/**
 * TASK-444, phone round 2026-10-21: the player's panels could not be hidden.
 * The model on virtual time; state writes reach [PlayerPanels.follow] the
 * way Compose delivers them, by an apply notification ([settle]).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PlayerPanelsTest {

    private var playing by mutableStateOf(false)
    private val panels = PlayerPanels()

    private fun TestScope.settle() {
        Snapshot.sendApplyNotifications()
        runCurrent()
    }

    private fun TestScope.advance(ms: Long) {
        advanceTimeBy(ms)
        settle()
    }

    private fun TestScope.start(playingNow: Boolean) {
        playing = playingNow
        backgroundScope.launch { panels.follow { playing } }
        settle()
    }

    @Test
    fun a_tap_hides_the_panels_and_the_next_shows_them() = runTest {
        start(playingNow = false)
        assertEquals(true, panels.shown)
        panels.tap()
        settle()
        assertEquals(false, panels.shown)
        panels.tap()
        settle()
        assertEquals(true, panels.shown)
    }

    @Test
    fun while_playing_the_panels_go_by_themselves() = runTest {
        start(playingNow = true)
        advance(AUTO_HIDE_MS - 1)
        assertEquals("still shown just before the limit", true, panels.shown)
        advance(1)
        assertEquals("gone at the limit", false, panels.shown)
    }

    @Test
    fun paused_the_panels_stay() = runTest {
        start(playingNow = false)
        advance(10 * AUTO_HIDE_MS)
        assertEquals(true, panels.shown)
    }

    @Test
    fun a_pause_brings_the_panels_back() = runTest {
        start(playingNow = true)
        advance(AUTO_HIDE_MS)
        assertEquals(false, panels.shown)
        playing = false
        settle()
        assertEquals(true, panels.shown)
        advance(10 * AUTO_HIDE_MS)
        assertEquals("and they stay while paused", true, panels.shown)
    }

    @Test
    fun panels_a_tap_shows_while_playing_go_again() = runTest {
        start(playingNow = true)
        advance(AUTO_HIDE_MS)
        panels.tap()
        settle()
        assertEquals(true, panels.shown)
        advance(AUTO_HIDE_MS)
        assertEquals(false, panels.shown)
    }

    @Test
    fun using_a_control_starts_the_count_again() = runTest {
        start(playingNow = true)
        advance(AUTO_HIDE_MS - 1_000)
        panels.touched()
        settle()
        advance(AUTO_HIDE_MS - 1)
        assertEquals("the count runs from the last touch", true, panels.shown)
        advance(1)
        assertEquals(false, panels.shown)
    }

    @Test
    fun play_after_a_pause_hides_them_again() = runTest {
        start(playingNow = false)
        playing = true
        settle()
        advance(AUTO_HIDE_MS)
        assertEquals(false, panels.shown)
    }
}
