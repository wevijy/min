// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.fail
import org.junit.Test
import uniffi.min_ffi.FfiException

/**
 * TASK-500: a process the system restarts in the background (`START_STICKY`, or
 * the NFC card service binding) never sees `ON_START`, so it never sees the
 * `ON_STOP` that locks the device key. The node start still needs the key — it
 * unseals the identity — so the key locks once the start is over.
 *
 * The store here stands in for `NodeApi`: `rollbackAnchor` opens the store and
 * is refused with `DekLocked` once the key is locked, as the core does
 * (`dek_lock_gate.rs`).
 */
class BackgroundStartLockTest {

    private class Store {
        var locked = false
        fun rollbackAnchor(): Long = if (locked) throw FfiException.DekLocked("device DEK is locked") else 7L
    }

    @Test
    fun a_background_restart_keeps_the_store_locked() = runTest {
        val store = Store()
        val hold = DekHold(backgroundScope) { store.locked = true }
        val anchor = lockedAfterBackgroundStart(foreground = { false }, hold = hold) { store.rollbackAnchor() }
        assertEquals("execution proof: the start read the store with the key", 7L, anchor)
        assertThrows(FfiException.DekLocked::class.java) { store.rollbackAnchor() }
    }

    @Test
    fun a_failed_background_start_locks_too() = runTest {
        val store = Store()
        val hold = DekHold(backgroundScope) { store.locked = true }
        try {
            lockedAfterBackgroundStart(foreground = { false }, hold = hold) {
                throw FfiException.Transport("link-local on wlan0")
            }
            fail("the start's error must reach the caller")
        } catch (e: FfiException.Transport) {
            // expected
        }
        assertThrows(FfiException.DekLocked::class.java) { store.rollbackAnchor() }
    }

    @Test
    fun a_start_with_min_on_screen_keeps_the_key() = runTest {
        val store = Store()
        val hold = DekHold(backgroundScope) { store.locked = true }
        lockedAfterBackgroundStart(foreground = { true }, hold = hold) { store.rollbackAnchor() }
        assertEquals("control: Min on screen, the key stays open", 7L, store.rollbackAnchor())
    }
}
