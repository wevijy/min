// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `RECOVERY-GATE-DEK-NOT-ZEROED` closure test.
 *
 * Source-text instrument (see [MainSourceTree], precedent
 * [SealedPrefsDisciplineTest]) because the real path runs a coroutine over a
 * JNI-backed `NodeApi` — not reachable from a plain-JVM unit test without
 * loading the native `.so`.
 *
 * The backlog entry's original premise ("RecoveryGateScreen never zeroes the
 * DEK it gets from `recoveryUnwrapDek`") was checked against the current
 * tree and found stale: `unlockNodeDekAsync`'s `finally { dek.fill(0) }`
 * (added by `88a85665`, on a branch parallel to the one that wired
 * `RecoveryGateScreen` through it) already zeroes the exact same array
 * reference `RecoveryGateScreen` passes in, once merged (`60d1bc17`). No
 * production code change was needed; these two assertions lock the fact in
 * so a future edit can't silently reopen it.
 */
class RecoveryGateDekZeroingTest {

    @Test
    fun unlockNodeDekAsync_zeroes_dek_in_a_finally_inside_its_own_coroutine() {
        val text = MainSourceTree.file("MinApp.kt").readText()
        val masked = MainSourceTree.masked(text)

        val signature = Regex("""fun\s+unlockNodeDekAsync\s*\(\s*dek\s*:\s*ByteArray\s*\)""")
        val sig = signature.find(masked)
        assertTrue("unlockNodeDekAsync(dek: ByteArray) signature not found — instrument is looking at the wrong shape", sig != null)

        val braceStart = masked.indexOf('{', sig!!.range.last)
        assertTrue("no opening brace found after the signature", braceStart >= 0)
        val braceEnd = MainSourceTree.matching(masked, braceStart)
        assertTrue("unclosed body for unlockNodeDekAsync", braceEnd > braceStart)
        val body = masked.substring(braceStart, braceEnd + 1)

        assertTrue(
            "unlockNodeDekAsync no longer launches its own coroutine (sec9Scope.launch) — the whole race-free design relies on that",
            body.contains("sec9Scope.launch"),
        )
        assertTrue(
            "no finally { ... dek.fill(0) ... } inside unlockNodeDekAsync's body — the DEK would leak until GC",
            Regex("""finally\s*\{[^}]*dek\.fill\(0\)""").containsMatchIn(body),
        )
    }

    @Test
    fun recovery_gate_defers_to_the_shared_async_unlock_instead_of_a_racy_local_zero() {
        val text = MainSourceTree.file("ui/recovery/RecoveryGateScreen.kt").readText()
        val masked = MainSourceTree.masked(text)

        val call = Regex("""unlockNodeDekAsync\(dek\)""").find(masked)
        assertTrue("RecoveryGateScreen no longer calls unlockNodeDekAsync(dek) — instrument is looking at the wrong shape", call != null)

        // A synchronous `dek.fill(0)` right after this call would race with
        // the background read inside unlockNodeDekAsync's own coroutine,
        // since both hold the same array by reference. Zeroing belongs
        // inside that coroutine's `finally` (covered by the test above),
        // not here.
        val after = masked.substring(call!!.range.last + 1, minOf(masked.length, call.range.last + 1 + 80))
        assertTrue(
            "a synchronous dek.fill(0) right after unlockNodeDekAsync(dek) would race with its coroutine: $after",
            !after.contains("dek.fill(0)"),
        )
    }
}
