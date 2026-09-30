// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.provider.Settings
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-190: the radar ring and the chip dot pulsed forever, even with
 * "Remove animations" on. That setting is an animator duration scale of 0.
 */
@RunWith(RobolectricTestRunner::class)
class ReduceMotionTest {

    private val context = RuntimeEnvironment.getApplication()

    @Test
    fun removed_animations_reduce_motion() {
        Settings.Global.putFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 0f)
        assertTrue(reduceMotion(context))
    }

    @Test
    fun normal_animations_keep_motion() {
        Settings.Global.putFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        assertFalse(reduceMotion(context))
    }
}
