// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.net.Uri
import org.min.android.security.DekHold

/**
 * TASK-443: a sealed file handed to another app by "Open". ("Share" hands
 * out a plain copy in `Download/Min` instead since the decision of
 * 2026-11-03: [plainShareIntent].) The
 * app reads it through `FileProxyProvider` when it gets to it — after the
 * user picks where to send it, by which time Min is in the background and
 * SEC-9 has locked the key. Every read then failed `DekLocked` and the
 * receiver dropped the file (Telegram: "unavailable attachment").
 *
 * The key is held for the reads, not for the hand-out ([Grant]): a short
 * [DekHold] lease ([START_MS]) lets the receiver get to the file, and each
 * open descriptor holds the key until it is closed; the last close waits
 * [REOPEN_MS] for the receiver to open it again (a probe, then the copy).
 * A cancelled share, or a receiver that never reads, keeps the key open in
 * the background for [START_MS] at most. Every hold of one URI ends by [HOLD_MS] after the
 * hand-out, the APK install's bound (TASK-420 (b)); a return to the
 * foreground unlocks as usual. What the other app copies is its own
 * business — nothing decrypted is written by Min.
 */
class SealedFileHandOut(
    private val hold: DekHold,
    private val now: () -> Long,
    private val mint: (ExportItem, Grant) -> Uri,
) {
    /** A URI another app may read [item] by, with the key held for its reads. */
    fun uriFor(item: ExportItem): Uri = mint(item, Grant())

    /** The key's hold for one handed-out URI, told of its descriptors by the provider. */
    inner class Grant internal constructor() {
        private val until = now() + HOLD_MS
        private var waiting: DekHold.Lease? = hold.acquire(START_MS)
        private val reading = mutableSetOf<DekHold.Lease>()
        private var forgotten = false

        /**
         * A descriptor was opened: it holds the key until [closed], or until
         * [HOLD_MS] after the hand-out. `null` past that bound: nothing is held.
         */
        @Synchronized
        fun opened(): DekHold.Lease? {
            val left = until - now()
            // The read's lease is taken before the wait's ends, so the count never touches zero between.
            val lease = if (left > 0) hold.acquire(left).also(reading::add) else null
            waiting?.release()
            waiting = null
            return lease
        }

        /**
         * The descriptor [opened] gave [lease] for is closed. The last one
         * open leaves a wait of [REOPEN_MS] for the next open, within the bound.
         */
        @Synchronized
        fun closed(lease: DekHold.Lease?) {
            lease ?: return
            reading.remove(lease)
            // The wait is taken before the read's lease ends, so the count never touches zero between.
            if (reading.isEmpty() && waiting == null && !forgotten) {
                val left = until - now()
                if (left > 0) waiting = hold.acquire(minOf(REOPEN_MS, left))
            }
            lease.release()
        }

        /**
         * TASK-492 (2): past [HOLD_MS] after the hand-out the URI is revoked:
         * a descriptor still open reads on, a new one is refused.
         */
        fun expired(): Boolean = now() >= until

        /** The URI no longer serves anything: every hold it took ends. */
        @Synchronized
        fun forget() {
            forgotten = true
            waiting?.release()
            waiting = null
            reading.forEach(DekHold.Lease::release)
            reading.clear()
        }
    }

    companion object {
        /**
         * How long the key waits for the receiver to open the file. Messaging
         * opened it 32 s after the tap on the emulator (2026-10-21), the
         * recipient picked by scripted taps; a person scrolling for a contact
         * is slower, so three times that. Not the whole [HOLD_MS]: a share
         * cancelled in the chooser holds the key for nobody.
         */
        const val START_MS = 90_000L

        /**
         * How long the key waits for the receiver to open the file again after
         * it closed it: a receiver may read a preview first and copy the file
         * only when the person taps "send" (UNCONFIRMED for Telegram), so the
         * person's pace again, as for [START_MS].
         */
        const val REOPEN_MS = START_MS

        /**
         * The bound on every hold of one file, from the hand-out: the APK
         * install's (`ApkInstall.HOLD_LIMIT_MS`). The read itself takes about
         * 27 s per 100 MB on the emulator (TASK-420).
         */
        const val HOLD_MS = 5L * 60 * 1000
    }
}
