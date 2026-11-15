// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.min_ffi.FfiException

/**
 * TASK-190: a contact that could not be saved on this phone must not read as
 * "the card's keys do not match". The core now sends that case as `Store`
 * (min-ffi `intro_card_error_to_ffi`); this pins the screen's side.
 */
class ImportFailureNoticeTest {

    @Test
    fun local_store_failure_is_not_a_rejected_card() {
        assertEquals(NfcNotice.ImportFailed, importFailureNotice(FfiException.Store("disk")))
    }

    @Test
    fun card_rejection_stays_rejected() {
        assertTrue(importFailureNotice(FfiException.InvalidArgument("bad")) is NfcNotice.Rejected)
    }

    @Test
    fun own_card_is_named_as_own() {
        assertEquals(NfcNotice.OwnCard, importFailureNotice(FfiException.IntroCardOwn("own")))
    }

    @Test
    fun expired_card_asks_for_a_fresh_one() {
        assertEquals(NfcNotice.Expired, importFailureNotice(FfiException.IntroCardExpired("old")))
    }
}
