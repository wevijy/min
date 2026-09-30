// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-190: sizes were written with units fixed in code — "МБ/КБ" in the
 * image dialog whatever the language, "KB" on file and voice chips even in
 * Russian. A size now reads in the language of the device.
 */
@RunWith(RobolectricTestRunner::class)
class HumanSizeTest {

    private val cyrillic = Regex("[А-Яа-яЁё]")
    private val latin = Regex("[A-Za-z]")

    @Test
    @Config(qualifiers = "en")
    fun sizes_read_in_english() {
        val ctx = RuntimeEnvironment.getApplication()
        for (bytes in listOf(512L, 2_048L, 4L * 1024 * 1024)) {
            val text = humanSize(ctx, bytes)
            assertTrue("'$text' has a unit", latin.containsMatchIn(text))
            assertFalse("'$text' has no Russian unit", cyrillic.containsMatchIn(text))
        }
    }

    @Test
    @Config(qualifiers = "ru")
    fun sizes_read_in_russian() {
        val ctx = RuntimeEnvironment.getApplication()
        for (bytes in listOf(512L, 2_048L, 4L * 1024 * 1024)) {
            val text = humanSize(ctx, bytes)
            assertTrue("'$text' has a unit", cyrillic.containsMatchIn(text))
            assertFalse("'$text' has no English unit", latin.containsMatchIn(text))
        }
    }
}
