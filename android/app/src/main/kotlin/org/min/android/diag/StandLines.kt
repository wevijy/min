// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.min.android.BuildConfig
import timber.log.Timber
import uniffi.min_ffi.PeerLink

/** TASK-821 K4: why a neighbour on Nearby lost a link, as the journal names it. */
enum class LeaveReason {
    /** The link went down (`PeerDisconnected`). */
    DISCONNECT,

    /** No card came over it for the lifetime ([org.min.android.service.NEARBY_LIFETIME_MS]). */
    LIFETIME,

    /** Min switched that transport off (TASK-473). */
    TRANSPORT_OFF,

    /** The neighbour no longer shows the pair with the contact (TASK-854). */
    UNPAIRED,
}

/**
 * TASK-821 K4: the journal lines the hardware stand reads
 * (`plans/hardware-stand.md` §2.2, `scripts/stand/scenes/`). Journal only:
 * nothing here goes on the wire. A peer is named by its hash, which the
 * journal turns into a pseudonym (`@…`), the way it names peers elsewhere.
 */
object StandLines {

    /**
     * A neighbour listed on Nearby lost the [link] it was heard on, [afterMs]
     * after its last card over it; [linksLeft] `0` means it left the list.
     */
    fun nearbyLeft(hash: String, link: PeerLink, reason: LeaveReason, afterMs: Long, linksLeft: Int) {
        Timber.i(
            "nearby left %s link=%s reason=%s after_ms=%d links=%d",
            PseudonymHex.ofHash(hash),
            link,
            reason,
            afterMs,
            linksLeft,
        )
    }

    /**
     * The transports Nearby lists links of now changed (TASK-473
     * `linksUp`): a switch in Min, the stand's Bluetooth switch (K2) or
     * the node going down.
     */
    fun linksUp(up: Set<PeerLink>) {
        Timber.i(
            "nearby links wifi=%b ble=%b tcp=%b",
            PeerLink.WIFI in up,
            PeerLink.BLE in up,
            PeerLink.TCP in up,
        )
    }

    /**
     * The chat history was loaded: [items] rows, [ms] from the start of the
     * read to the chats on screen, [ffiMs] of it in the store read.
     */
    fun history(items: Int, ms: Long, ffiMs: Long) {
        Timber.i("history items=%d ms=%d ffi_ms=%d", items, ms, ffiMs)
    }

    /** The app process started: which build runs, so a report names it. */
    fun appStart() {
        Timber.i("app ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) build ${buildWord(BuildConfig.GIT_SHA)}")
    }

    /**
     * A git hash as git's own `describe` writes it, `g` first. The journal's
     * scrub takes a bare hex run of 8 digits with a letter for an identifier
     * and writes a pseudonym in its place (`min-ffi` `diag/scrub.rs`), which
     * would hide the build; the `g` keeps the word from being all hex.
     */
    internal fun buildWord(sha: String): String =
        if (sha.isNotEmpty() && sha.all { it in '0'..'9' || it in 'a'..'f' }) "g$sha" else sha
}
