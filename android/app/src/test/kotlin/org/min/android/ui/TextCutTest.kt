// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Test

class TextCutTest {

    private val emoji = "😀"

    @Test
    fun an_emoji_across_the_cap_is_dropped_whole() {
        val text = "a".repeat(3) + emoji
        assertEquals("aaa", text.takeWithoutSplitting(4))
    }

    @Test
    fun an_emoji_inside_the_cap_is_kept() {
        val text = "a".repeat(2) + emoji + "b"
        assertEquals("aa$emoji", text.takeWithoutSplitting(4))
        assertEquals(text, text.takeWithoutSplitting(100))
    }
}
