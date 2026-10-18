// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import org.min.android.qr.IntroQr
import org.min.android.uri.ContactUri
import org.min.android.uri.InviteUri

/** What the new-chat scanner saw, in the order it is checked. */
sealed interface ScannedCode {
    /** A group invite: the host accepts it instead of opening a chat. */
    data class Invite(val invite: InviteUri) : ScannedCode

    /** An invite of the old format, without the inviter's key: refused. */
    data object StaleInvite : ScannedCode

    /** TASK-396: a frame of a contact card — the card scanner collects the rest. */
    data object CardFrame : ScannedCode

    /** The old `min://contact` QR: still read, no longer written (AC#4). */
    data class Contact(val uri: ContactUri) : ScannedCode

    /** Anything else goes into the address field as typed text. */
    data class Raw(val text: String) : ScannedCode
}

/** Sorts one decoded QR (see [ScannedCode] for the order). */
fun classifyScanned(text: String): ScannedCode {
    InviteUri.parse(text)?.let { return ScannedCode.Invite(it) }
    if (InviteUri.looksLikeInvite(text)) return ScannedCode.StaleInvite
    if (IntroQr.parse(text) != null) return ScannedCode.CardFrame
    ContactUri.parse(text)?.let { return ScannedCode.Contact(it) }
    return ScannedCode.Raw(text)
}
