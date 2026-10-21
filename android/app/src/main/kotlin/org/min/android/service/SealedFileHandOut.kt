// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.net.Uri
import org.min.android.security.DekHold

/**
 * TASK-443: a sealed file handed to another app by "Share" or "Open". The
 * app reads it through `FileProxyProvider` when it gets to it — after the
 * user picks where to send it, by which time Min is in the background and
 * SEC-9 has locked the key. Every read then failed `DekLocked` and the
 * receiver dropped the file (Telegram: "unavailable attachment").
 *
 * Handing out takes a [DekHold] lease of [HOLD_MS]: the backgrounding lock
 * waits until it runs out, as for the APK install (TASK-420 (b)). It is
 * taken only by an explicit tap on one file, and the key never stays open
 * in the background longer than the limit; a return to the foreground
 * unlocks as usual. What the other app copies is its own business — the
 * same as before; nothing decrypted is written by Min.
 */
class SealedFileHandOut(
    private val hold: DekHold,
    private val mint: (ExportItem) -> Uri,
) {
    /** A URI another app may read [item] by, with the key held for it. */
    fun uriFor(item: ExportItem): Uri {
        hold.acquire(HOLD_MS)
        return mint(item)
    }

    companion object {
        /**
         * How long the key waits for the receiver. Messaging read 32 s after
         * the tap on the emulator (2026-10-21), the read itself takes about
         * 27 s per 100 MB there (TASK-420); five minutes, the install's own
         * bound (`ApkInstall.HOLD_LIMIT_MS`), covers both several times.
         */
        const val HOLD_MS = 5L * 60 * 1000
    }
}
