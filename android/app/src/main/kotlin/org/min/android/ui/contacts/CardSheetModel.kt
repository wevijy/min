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

    /** A card link; `intro_card_import` is checking it. */
    data class Reading(override val text: String) : CardLink

    /** The card failed the import; [reason] says why. */
    data class Refused(override val text: String, val reason: NfcNotice) : CardLink

    /** The card is good; "Add [name]?" waits for the user. */
    data class Confirm(override val text: String, val name: String, val hash: String) : CardLink

    /** The user confirmed; the contact is in the list. */
    data class Added(override val text: String, val name: String, val hash: String) : CardLink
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
    /** The link's card is good; [known] — its owner is a saved contact already. */
    data class LinkRead(val name: String, val hash: String, val known: Boolean = false) : CardSheetEvent
    data class LinkRefused(val reason: NfcNotice) : CardSheetEvent
    data object ClearLink : CardSheetEvent
    data object ConfirmLink : CardSheetEvent

    /** `intro_card_import` took a card in, by any carrier. */
    data class CardImported(val hash: String, val source: CardSource) : CardSheetEvent
}

/** What the host does after a step; the model itself touches nothing. */
internal sealed interface CardSheetEffect {
    data object Close : CardSheetEffect
    data class ImportLink(val raw: String) : CardSheetEffect
    data class AddContact(val hash: String) : CardSheetEffect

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
                CardSheetStep(state.copy(link = CardLink.Reading(event.raw)), CardSheetEffect.ImportLink(event.raw))
            }
        is CardSheetEvent.LinkRead ->
            if (link is CardLink.Reading) {
                val read = if (event.known) {
                    CardLink.Added(link.text, event.name, event.hash)
                } else {
                    CardLink.Confirm(link.text, event.name, event.hash)
                }
                CardSheetStep(state.copy(link = read))
            } else {
                CardSheetStep(state)
            }
        is CardSheetEvent.LinkRefused ->
            if (link is CardLink.Reading) {
                CardSheetStep(state.copy(link = CardLink.Refused(link.text, event.reason)))
            } else {
                CardSheetStep(state)
            }
        CardSheetEvent.ClearLink -> CardSheetStep(state.copy(link = CardLink.Empty))
        CardSheetEvent.ConfirmLink ->
            if (link is CardLink.Confirm) {
                CardSheetStep(
                    state.copy(link = CardLink.Added(link.text, link.name, link.hash)),
                    CardSheetEffect.AddContact(link.hash),
                )
            } else {
                CardSheetStep(state)
            }
        // A link can come from anyone: its chat row waits for "Add …?" (AddContact).
        is CardSheetEvent.CardImported ->
            if (event.source == CardSource.LINK) {
                CardSheetStep(state)
            } else {
                CardSheetStep(state, CardSheetEffect.SeedChat(event.hash, event.source))
            }
    }
}
