// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.os.Looper
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowLooper

/**
 * TASK-554 AC#1: a group change the call refused was only logged, and the
 * member sheet looked as if it was made. On the JVM the node cannot be built
 * (no native library, no `AndroidKeyStore`), so every call is refused — the
 * refusal this test needs.
 */
@RunWith(RobolectricTestRunner::class)
class GroupMemberActionFailureTest {

    private fun refusedWith(action: (GroupActions) -> Unit): Int? {
        val vm = NodeViewModel(RuntimeEnvironment.getApplication() as MinApp)
        ShadowLooper.idleMainLooper()
        action(vm.groups)
        val deadline = System.currentTimeMillis() + 5_000
        while (vm.state.value.error == null && System.currentTimeMillis() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(10)
        }
        return vm.state.value.error
    }

    @Test
    fun groupMemberActionFailureIsShown() {
        assertEquals(R.string.err_group_action, refusedWith { it.addGroupMember(GROUP, MEMBER) })
        assertEquals(R.string.err_group_member_remove, refusedWith { it.removeGroupMember(GROUP, MEMBER) })
        assertEquals(R.string.err_group_leave, refusedWith { it.leaveGroup(GROUP) })
        assertEquals(R.string.err_group_action, refusedWith { it.blockGroupMember(GROUP, MEMBER) })
    }

    private companion object {
        const val GROUP = "aa"
        const val MEMBER = "bb"
    }
}
