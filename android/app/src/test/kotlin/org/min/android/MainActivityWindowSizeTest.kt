// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.res.Configuration
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-664, emulator 2026-12-09: going to the picture-in-picture window and
 * closing it with its ✕ each destroyed and recreated MainActivity, because
 * the window changes the screen size, layout and orientation. The new
 * activity never heard the window's mode change, so the ✕ left the video
 * open. The window's own size change must reach the same activity.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [30])
class MainActivityWindowSizeTest {

    @Before
    fun onboarded() {
        MinApp.from(RuntimeEnvironment.getApplication()).isOnboarded = true
    }

    @Test
    fun the_window_size_change_keeps_the_same_activity() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val before = controller.get()
        val window = Configuration(before.resources.configuration).apply {
            screenWidthDp = 240
            screenHeightDp = 135
            smallestScreenWidthDp = 135
            orientation = Configuration.ORIENTATION_LANDSCAPE
            screenLayout = Configuration.SCREENLAYOUT_SIZE_SMALL or Configuration.SCREENLAYOUT_LONG_YES
        }
        controller.configurationChange(window)
        assertSame("the window's size change recreated MainActivity", before, controller.get())
    }
}
