// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

/**
 * ONBOARD-1-NFC: what exactly the HCE service hands out right now.
 *
 * The HCE service is started by the SYSTEM, not by us: `HostApduService` lives in our
 * process, but the NFC stack instantiates it at the moment of a tap. There is no way to
 * pass it an argument — hence a per-process holder.
 *
 * **Default — hand nothing out.** The service is registered in the manifest permanently, and
 * without this flag the phone would hand the card to any reader while the screen is
 * on and unlocked. An empty holder = `6985` in response to SELECT.
 *
 * The card bytes are not secret (the same public material goes out on a bundle request),
 * so the concern is not a key leak but that the card ties the address to PHYSICAL
 * presence: silent handing-out would turn a pocket into
 * a beacon.
 */
object MinCardHolder {

    @Volatile
    private var card: ByteArray? = null

    /** Enable "show" mode: from this moment SELECT gets the card. */
    fun arm(card: ByteArray) {
        this.card = card
    }

    /**
     * Build the card via [build] and arm the holder, only if the process
     * is still in the foreground (TASK-213). The build runs on IO and may
     * outlive ON_STOP: that clears the empty holder, and arming after it would
     * hand the card out in the background. Call from the main thread — ON_STOP
     * also arrives there, so the [inForeground] check and `arm` run in one
     * step. `true` — armed.
     */
    suspend fun armAfter(build: suspend () -> ByteArray?, inForeground: () -> Boolean): Boolean {
        val built = build() ?: return false
        if (!inForeground()) return false
        arm(built)
        return true
    }

    /** Disable "show" mode. Call when leaving the screen. */
    fun disarm() {
        card = null
    }

    /** The card, if "show" mode is on; otherwise `null`. */
    fun armedCard(): ByteArray? = card

    /** Whether "show" mode is on — for the UI indicator. */
    val isArmed: Boolean get() = card != null

    /** TASK-398: what the exchange screen hears from the card side. */
    interface Listener {
        fun onStep(step: NfcStep)
        fun onReceived(card: ByteArray)
        fun onEnded(end: SessionEnd)
    }

    /** The exchange screen while it is open; `null` — nobody listens. */
    @Volatile
    var listener: Listener? = null

    /**
     * TASK-398: the card side of the tap. The system calls the HCE service on
     * the main thread only, so one session object is enough.
     */
    val session = MinCardSession(
        card = ::armedCard,
        onStep = { listener?.onStep(it) },
        onReceived = { listener?.onReceived(it) },
    )

    /** The field is gone ([MinCardApduService.onDeactivated]). */
    fun deactivated() {
        session.deactivated()?.let { end -> listener?.onEnded(end) }
    }
}
