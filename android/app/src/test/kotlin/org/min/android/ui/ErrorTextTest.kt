// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.identity.IdentityUi
import org.min.android.ui.identity.IdentityViewModel
import org.min.android.ui.verify.VerifyUi
import org.min.android.ui.verify.VerifyViewModel
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-190: the profile and verification screens showed "no active
 * identity" or a raw exception message. The error state now carries a
 * string resource, so the words come from `strings.xml` in the user's
 * language; the compiler keeps raw text out of that state.
 */
@RunWith(RobolectricTestRunner::class)
class ErrorTextTest {

    private val app = RuntimeEnvironment.getApplication() as MinApp

    @Test
    fun profile_without_identity_says_so_in_resources() {
        assertNull("premise: no active identity", app.activeIdentity)
        val state = IdentityViewModel(app).state.value
        assertEquals(IdentityUi.Error(R.string.id_err_no_profile), state)
    }

    @Test
    fun verify_without_identity_says_so_in_resources() {
        assertNull("premise: no active identity", app.activeIdentity)
        val state = VerifyViewModel(app).state.value
        assertEquals(VerifyUi.Error(R.string.id_err_no_profile), state)
    }
}
