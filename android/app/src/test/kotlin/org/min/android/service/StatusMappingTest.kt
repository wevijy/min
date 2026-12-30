// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.ui.chat.MsgStatus
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * Regression net: FFI [FfiMsgStatus] → UI [MsgStatus] (see [mapStatus]).
 * Catches a desync when the variants change on the Rust side.
 */
class StatusMappingTest {

    @Test
    fun sending_maps_to_sending() {
        assertEquals(MsgStatus.SENDING, mapStatus(FfiMsgStatus.SENDING))
    }

    @Test
    fun delivered_maps_to_delivered() {
        assertEquals(MsgStatus.DELIVERED, mapStatus(FfiMsgStatus.DELIVERED))
    }

    @Test
    fun failed_maps_to_failed() {
        assertEquals(MsgStatus.FAILED, mapStatus(FfiMsgStatus.FAILED))
    }

    /** Unit 12: the "Favourites" note — its own value, not DELIVERED. */
    @Test
    fun local_maps_to_local() {
        assertEquals(MsgStatus.LOCAL, mapStatus(FfiMsgStatus.LOCAL))
    }

    /**
     * SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: a letter written while
     * the transports were off — its own value, not SENDING: nothing goes anywhere,
     * there is no node at all.
     */
    @Test
    fun awaiting_transport_maps_to_its_own_value() {
        assertEquals(
            MsgStatus.AWAITING_TRANSPORT,
            mapStatus(FfiMsgStatus.AWAITING_TRANSPORT),
        )
    }

    /**
     * OFFLINE-WAIT-NOT-DURABLE: "waiting for the addressee", raised FROM THE DATABASE.
     *
     * The value is the same as for the live `SendStatus.WaitingForPeer`, and this is
     * checked deliberately: the bubble after a restart must look exactly the same as before it. If
     * these two paths diverged, the defect would come back as "after a restart the badge is
     * different", which reads as a new error,
     * rather than as the same one.
     */
    @Test
    fun waiting_for_peer_from_the_database_maps_to_the_live_value() {
        assertEquals(
            MsgStatus.WAITING,
            mapStatus(FfiMsgStatus.WAITING_FOR_PEER),
        )
    }

    @Test
    fun every_ffi_variant_is_covered() {
        // when() in mapStatus is exhaustive — it fails to compile on a new
        // FFI variant; this test records the intent that "the mapping is total".
        FfiMsgStatus.entries.forEach { mapStatus(it) }
        // The fourth variant — `StoredOnNode` (the envelope accepted by a propagation node
        // for storage, the commit of 2026-08-12); the UI shows it as SENDING, there is no badge of its own
        // yet. The literal stood as `3` and had been red since that very commit:
        // the unit gate ran only assemble+lint, and nobody ran the Kotlin unit tests.
        // The mismatch was found when the gate was widened to
        // `testDebugUnitTest` (unit 10).
        // The fifth variant — `Local` (a "Favourites" note, unit 12).
        // The sixth — `AwaitingTransport` (written while the transports were off,
        // `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`).
        // The seventh — `WaitingForPeer` (the addressee is unreachable, there is no one
        // to hand the letter to; `OFFLINE-WAIT-NOT-DURABLE`). The literal below is a tripwire, not
        // a
        // count: it fired on this variant exactly as designed.
        assertEquals(7, FfiMsgStatus.entries.size)
    }
}
