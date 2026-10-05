// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.groups

import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.groupCreateErrorFor
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import uniffi.min_ffi.FfiException

/**
 * TASK-190, minor items found on the emulator: the group row said
 * "1 members", and creating a group with every transport off closed the
 * dialog with nothing but a log line (`NotRunning: node is not running`).
 */
@RunWith(RobolectricTestRunner::class)
class GroupsCopyTest {

    private val res get() = RuntimeEnvironment.getApplication().resources

    private fun row(count: Int, role: String) =
        res.getQuantityString(R.plurals.groups_row_sub, count, count, role)

    @Test
    @Config(qualifiers = "en")
    fun member_count_agrees_with_the_number_in_english() {
        assertEquals("1 member · Owner", row(1, "Owner"))
        assertEquals("2 members · Owner", row(2, "Owner"))
    }

    @Test
    @Config(qualifiers = "ru")
    fun member_count_agrees_with_the_number_in_russian() {
        assertEquals("1 участник · Владелец", row(1, "Владелец"))
        assertEquals("3 участника · Владелец", row(3, "Владелец"))
        assertEquals("5 участников · Владелец", row(5, "Владелец"))
        assertEquals("21 участник · Владелец", row(21, "Владелец"))
    }

    @Test
    fun a_stopped_node_is_named_as_such_and_other_failures_are_not() {
        assertEquals(
            R.string.groups_create_err_offline,
            groupCreateErrorFor(FfiException.NotRunning("node is not running")),
        )
        assertEquals(
            R.string.groups_create_err,
            groupCreateErrorFor(FfiException.InvalidArgument("bad member")),
        )
    }
}
