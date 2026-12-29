// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import org.min.android.ui.nfc.CardSource
import org.min.android.ui.nfc.NfcNotice
import org.min.android.uri.IntroUri

/**
 * TASK-414: what the link field on the scan page holds. [text] is what the
 * field shows; the pasted card reaches the contact list only through
 * [Confirm] (a link can come from anyone, TASK-396).
 */
internal sealed interface CardLink {
    val text: String

    data object Empty : CardLink {
        override val text = ""
    }

    /** Not a Min card link: nothing was imported. */
    data class Bad(override val text: String) : CardLink

    /** A card link; `intro_card_peek` is checking it, writing nothing (TASK-584). */
    data class Reading(override val text: String) : CardLink

    /** The card failed the import; [reason] says why. */
    data class Refused(override val text: String, val reason: NfcNotice) : CardLink

    /** The card is good; "Add [name]?" waits for the user. */
    data class Confirm(override val text: String, val name: String, val hash: String) : CardLink

    /**
     * The user confirmed, or added this person before; the import runs, and the
     * contact joins the list once it is in. [write] — they pressed "Write", so
     * the chat opens after it (TASK-927).
     */
    data class Added(
        override val text: String,
        val name: String,
        val hash: String,
        val write: Boolean = false,
    ) : CardLink
}

/**
 * TASK-414 (artboards `Show2`, `Scan2`, `Tap2`): where the card sheet is.
 * [tab] is the segment, [tap] the "Tap" page laid over it, so Back from the
 * page returns to the tab it was opened from.
 */
internal data class CardSheetState(
    val tab: CardSheetMode,
    val tap: Boolean = false,
    val link: CardLink = CardLink.Empty,
) {
    companion object {
        /** "+" on Nearby opens straight on "Show", no menu (decision 2026-10-20). */
        val ADD_CONTACT = CardSheetState(CardSheetMode.SHOW)
    }
}

internal sealed interface CardSheetEvent {
    data class Select(val tab: CardSheetMode) : CardSheetEvent
    data object OpenTap : CardSheetEvent
    data object Back : CardSheetEvent
    data class Paste(val raw: String) : CardSheetEvent
    /** The card of [link] is good; [known] — its owner is a saved contact already. */
    data class LinkRead(
        val link: String,
        val name: String,
        val hash: String,
        val known: Boolean = false,
    ) : CardSheetEvent
    data class LinkRefused(val reason: NfcNotice) : CardSheetEvent
    data object ClearLink : CardSheetEvent
    data object ConfirmLink : CardSheetEvent

    /** TASK-927: "Write" on a card not taken in yet — it is taken in first. */
    data object WriteLink : CardSheetEvent

    /** `intro_card_import` took a card in, by any carrier. */
    data class CardImported(val hash: String, val source: CardSource) : CardSheetEvent
}

/** What the host does after a step; the model itself touches nothing. */
internal sealed interface CardSheetEffect {
    data object Close : CardSheetEffect
    /** TASK-584: check a pasted link's card; nothing is written. */
    data class PeekLink(val raw: String) : CardSheetEffect

    /** TASK-584: the user confirmed, or its owner is a contact already — take the link's card in. */
    data class ImportLink(val raw: String) : CardSheetEffect

    /** The contact joins the list; [writeTo] is the name of the chat to open then, `null` — none. */
    data class AddContact(val hash: String, val writeTo: String? = null) : CardSheetEffect

    /** The imported card's chat row goes into the feed now. */
    data class SeedChat(val hash: String, val source: CardSource) : CardSheetEffect
}

internal data class CardSheetStep(val state: CardSheetState, val effect: CardSheetEffect? = null)

/**
 * One step of the card sheet. A tab switch drops the page and the link; Back
 * leaves the "Tap" page for its tab and closes the sheet from a tab. An
 * import result only lands on the link that is still being read, so a link
 * cleared meanwhile stays cleared.
 */
internal fun reduce(state: CardSheetState, event: CardSheetEvent): CardSheetStep {
    val link = state.link
    return when (event) {
        is CardSheetEvent.Select -> CardSheetStep(CardSheetState(event.tab))
        CardSheetEvent.OpenTap -> CardSheetStep(state.copy(tap = true))
        CardSheetEvent.Back ->
            if (state.tap) CardSheetStep(state.copy(tap = false)) else CardSheetStep(state, CardSheetEffect.Close)
        is CardSheetEvent.Paste ->
            if (IntroUri.parse(event.raw) == null) {
                CardSheetStep(state.copy(link = CardLink.Bad(event.raw)))
            } else {
                CardSheetStep(state.copy(link = CardLink.Reading(event.raw)), CardSheetEffect.PeekLink(event.raw))
            }
        is CardSheetEvent.LinkRead ->
            // The answer about a link pasted before this one says nothing of this one.
            if (link is CardLink.Reading && link.text == event.link) {
                if (event.known) {
                    // TASK-863: the user added this person before, so nothing is
                    // asked — but the card is taken in: a pair whose one-time link
                    // somebody else used works again only with the new card. The
                    // core leaves a working pair as it is.
                    val added = CardLink.Added(link.text, event.name, event.hash)
                    CardSheetStep(state.copy(link = added), CardSheetEffect.ImportLink(link.text))
                } else {
                    CardSheetStep(state.copy(link = CardLink.Confirm(link.text, event.name, event.hash)))
                }
            } else {
                CardSheetStep(state)
            }
        // TASK-584: the import after "Add" can still be refused.
        is CardSheetEvent.LinkRefused ->
            if (link is CardLink.Reading || link is CardLink.Added) {
                CardSheetStep(state.copy(link = CardLink.Refused(link.text, event.reason)))
            } else {
                CardSheetStep(state)
            }
        CardSheetEvent.ClearLink -> CardSheetStep(state.copy(link = CardLink.Empty))
        // TASK-584: only "Add" or "Write" takes a stranger's card in; the contact follows the import.
        CardSheetEvent.ConfirmLink, CardSheetEvent.WriteLink ->
            if (link is CardLink.Confirm) {
                val write = event == CardSheetEvent.WriteLink
                CardSheetStep(
                    state.copy(link = CardLink.Added(link.text, link.name, link.hash, write)),
                    CardSheetEffect.ImportLink(link.text),
                )
            } else {
                CardSheetStep(state)
            }
        // A link can come from anyone: its chat row waits for "Add …?" and the
        // import it starts (AddContact).
        is CardSheetEvent.CardImported ->
            if (event.source == CardSource.LINK) {
                if (link is CardLink.Added && link.hash == event.hash) {
                    CardSheetStep(state, CardSheetEffect.AddContact(event.hash, link.name.takeIf { link.write }))
                } else {
                    CardSheetStep(state)
                }
            } else {
                CardSheetStep(state, CardSheetEffect.SeedChat(event.hash, event.source))
            }
    }
}
