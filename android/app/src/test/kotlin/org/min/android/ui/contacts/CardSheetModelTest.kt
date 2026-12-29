// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.ui.nfc.CardSource
import org.min.android.ui.nfc.NfcNotice
import org.min.android.uri.IntroUri

/**
 * TASK-414 AC#2: the navigation of the card sheet as a pure model. "+" opens
 * "Show"; the "Tap" page returns to the tab it came from; a pasted link adds
 * nobody before the confirm, and a link that is not a card is an error.
 */
class CardSheetModelTest {

    private val bob = "b0".repeat(16)
    private val link = IntroUri.build(ByteArray(64) { it.toByte() })

    /** Runs [events] from [start]; returns the end state and every effect on the way. */
    private fun run(start: CardSheetState, vararg events: CardSheetEvent): Pair<CardSheetState, List<CardSheetEffect>> {
        val effects = mutableListOf<CardSheetEffect>()
        var state = start
        for (event in events) {
            val step = reduce(state, event)
            state = step.state
            step.effect?.let { effects += it }
        }
        return state to effects
    }

    @Test
    fun plus_opens_the_sheet_on_show() {
        assertEquals(CardSheetMode.SHOW, CardSheetState.ADD_CONTACT.tab)
        assertFalse("the tap page is not open on entry", CardSheetState.ADD_CONTACT.tap)
    }

    @Test
    fun tap_from_show_comes_back_to_show() {
        val (opened, _) = run(CardSheetState.ADD_CONTACT, CardSheetEvent.OpenTap)
        assertTrue("the tap page opened", opened.tap)

        val (back, effects) = run(opened, CardSheetEvent.Back)
        assertEquals(CardSheetState(CardSheetMode.SHOW), back)
        assertEquals("Back from the page does not close the sheet", emptyList<CardSheetEffect>(), effects)
    }

    @Test
    fun tap_from_scan_comes_back_to_scan() {
        val (back, effects) = run(
            CardSheetState.ADD_CONTACT,
            CardSheetEvent.Select(CardSheetMode.SCAN),
            CardSheetEvent.OpenTap,
            CardSheetEvent.Back,
        )
        assertEquals(CardSheetState(CardSheetMode.SCAN), back)
        assertEquals(emptyList<CardSheetEffect>(), effects)
    }

    @Test
    fun back_on_a_tab_closes_the_sheet() {
        val (_, effects) = run(CardSheetState(CardSheetMode.SCAN), CardSheetEvent.Back)
        assertEquals(listOf(CardSheetEffect.Close), effects)
    }

    /**
     * TASK-584: a pasted link is only checked — the peek writes nothing —
     * and "Add" takes its card in; the contact follows the import.
     */
    @Test
    fun a_pasted_link_is_only_checked_before_the_confirm() {
        val (asking, effects) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRead(link, "Bob", bob),
        )
        assertEquals(CardLink.Confirm(link, "Bob", bob), asking.link)
        assertEquals("the link is checked, nothing written", listOf(CardSheetEffect.PeekLink(link)), effects)

        val (added, confirmed) = run(asking, CardSheetEvent.ConfirmLink, CardSheetEvent.ConfirmLink)
        assertEquals(CardLink.Added(link, "Bob", bob), added.link)
        assertEquals("imported once, on the confirm", listOf(CardSheetEffect.ImportLink(link)), confirmed)

        val (_, imported) = run(added, CardSheetEvent.CardImported(bob, CardSource.LINK))
        assertEquals("the contact follows the import", listOf(CardSheetEffect.AddContact(bob)), imported)
    }

    /** TASK-584: an import refused after "Add" says so; nobody is added. */
    /**
     * TASK-927: "Write" on a card not taken in yet is an answer too. The chat
     * opened over nothing: the name was gone after the first message and
     * nothing sent there could arrive.
     */
    @Test
    fun write_takes_the_card_in_before_the_chat_opens() {
        val (asking, _) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRead(link, "Bob", bob),
        )
        val (added, pressed) = run(asking, CardSheetEvent.WriteLink)
        assertEquals("only the import starts", listOf(CardSheetEffect.ImportLink(link)), pressed)
        val (_, imported) = run(added, CardSheetEvent.CardImported(bob, CardSource.LINK))
        assertEquals(listOf(CardSheetEffect.AddContact(bob, writeTo = "Bob")), imported)
    }

    @Test
    fun write_on_a_card_the_import_refuses_opens_no_chat() {
        val (end, effects) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRead(link, "Bob", bob),
            CardSheetEvent.WriteLink,
            CardSheetEvent.LinkRefused(NfcNotice.NotOurCard),
        )
        assertEquals(CardLink.Refused(link, NfcNotice.NotOurCard), end.link)
        assertNull(effects.filterIsInstance<CardSheetEffect.AddContact>().firstOrNull())
    }

    @Test
    fun an_import_refused_after_the_confirm_is_an_error() {
        val (state, effects) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRead(link, "Bob", bob),
            CardSheetEvent.ConfirmLink,
            CardSheetEvent.LinkRefused(NfcNotice.Expired),
        )
        assertEquals(CardLink.Refused(link, NfcNotice.Expired), state.link)
        assertNull(effects.filterIsInstance<CardSheetEffect.AddContact>().firstOrNull())
    }

    /**
     * TASK-612: the link of a saved contact asked "Add …?" again, as if the
     * person were a stranger.
     */
    @Test
    fun a_link_of_a_saved_contact_asks_nothing() {
        val (state, effects) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRead(link, "Bob", bob, known = true),
        )
        assertEquals(CardLink.Added(link, "Bob", bob), state.link)
        assertNull(effects.filterIsInstance<CardSheetEffect.AddContact>().firstOrNull())
    }

    /**
     * TASK-863: a saved contact whose one-time link somebody else used is
     * told to send a new one; that link was only checked, never taken in, so
     * the chat stayed dead. Asking nothing must not mean importing nothing.
     */
    @Test
    fun a_new_link_of_a_saved_contact_is_taken_in() {
        val (_, effects) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRead(link, "Bob", bob, known = true),
        )
        assertEquals(listOf(CardSheetEffect.PeekLink(link), CardSheetEffect.ImportLink(link)), effects)
    }

    @Test
    fun a_pasted_link_gets_no_chat_row_before_the_confirm() {
        val (asking, imported) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRead(link, "Bob", bob),
            CardSheetEvent.CardImported(bob, CardSource.LINK),
        )
        assertEquals("the check seeds nothing", listOf(CardSheetEffect.PeekLink(link)), imported)

        val (_, confirmed) = run(asking, CardSheetEvent.ConfirmLink, CardSheetEvent.CardImported(bob, CardSource.LINK))
        assertEquals(listOf(CardSheetEffect.ImportLink(link), CardSheetEffect.AddContact(bob)), confirmed)
    }

    @Test
    fun a_card_by_camera_or_tap_gets_its_chat_row_on_import() {
        for (source in listOf(CardSource.CAMERA, CardSource.NFC)) {
            val (_, effects) = run(CardSheetState(CardSheetMode.SCAN), CardSheetEvent.CardImported(bob, source))
            assertEquals(source.name, listOf(CardSheetEffect.SeedChat(bob, source)), effects)
        }
    }

    @Test
    fun leaving_the_confirm_unanswered_adds_nobody() {
        val (state, effects) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRead(link, "Bob", bob),
            CardSheetEvent.ClearLink,
            CardSheetEvent.Back,
        )
        assertEquals(CardLink.Empty, state.link)
        assertEquals(listOf(CardSheetEffect.PeekLink(link), CardSheetEffect.Close), effects)
    }

    @Test
    fun a_link_that_is_not_a_card_is_an_error_and_imports_nothing() {
        val (state, effects) = run(CardSheetState(CardSheetMode.SCAN), CardSheetEvent.Paste("https://example.org/hello"))
        assertEquals(CardLink.Bad("https://example.org/hello"), state.link)
        assertEquals(emptyList<CardSheetEffect>(), effects)
    }

    @Test
    fun a_card_the_import_refuses_is_an_error_too() {
        val (state, _) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRefused(NfcNotice.Expired),
        )
        assertEquals(CardLink.Refused(link, NfcNotice.Expired), state.link)
    }

    @Test
    fun a_late_import_result_does_not_resurrect_a_cleared_link() {
        val (state, effects) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.ClearLink,
            CardSheetEvent.LinkRead(link, "Bob", bob),
            CardSheetEvent.ConfirmLink,
        )
        assertEquals(CardLink.Empty, state.link)
        assertNull(effects.filterIsInstance<CardSheetEffect.AddContact>().firstOrNull())
    }

    @Test
    fun switching_tabs_drops_the_link() {
        val (state, _) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.Select(CardSheetMode.SHOW),
            CardSheetEvent.Select(CardSheetMode.SCAN),
        )
        assertEquals(CardSheetState(CardSheetMode.SCAN), state)
    }

    /**
     * TASK-863: blocking erases the pair's secret, and the next card would
     * bring it back. A blocked contact's link writes nothing; the same link
     * of a contact not blocked does (live control).
     */
    @Test
    fun a_link_of_a_blocked_contact_is_not_taken_in() {
        fun effectsOf(blocked: Boolean): Pair<CardLink, List<CardSheetEffect>> {
            val answer = linkAnswer(NfcNotice.LinkPeeked(link, "Bob", bob, blocked)) { "Bob" }!!
            val (state, effects) = run(CardSheetState(CardSheetMode.SCAN), CardSheetEvent.Paste(link), answer)
            return state.link to effects
        }
        val (shown, effects) = effectsOf(blocked = true)
        assertEquals(CardLink.Refused(link, NfcNotice.BlockedContact), shown)
        assertEquals(listOf<CardSheetEffect>(CardSheetEffect.PeekLink(link)), effects)
        assertEquals(CardSheetEffect.ImportLink(link), effectsOf(blocked = false).second.last())
    }

    /** TASK-865: nor is the link of somebody blocked who never was a contact offered for adding. */
    @Test
    fun a_link_of_a_blocked_stranger_is_refused_too() {
        fun answer(blocked: Boolean) = linkAnswer(NfcNotice.LinkPeeked(link, "Bob", bob, blocked)) { null }
        assertEquals(CardSheetEvent.LinkRefused(NfcNotice.BlockedContact), answer(blocked = true))
        assertEquals(CardSheetEvent.LinkRead(link, "Bob", bob, known = false), answer(blocked = false))
    }

    /**
     * TASK-863: a saved contact's card is taken in without asking, so the
     * answer about a link pasted before must not let this one in.
     */
    @Test
    fun the_answer_about_another_link_takes_nothing_in() {
        val (state, effects) = run(
            CardSheetState(CardSheetMode.SCAN),
            CardSheetEvent.Paste(link),
            CardSheetEvent.LinkRead("min://intro/other", "Bob", bob, known = true),
        )
        assertEquals(CardLink.Reading(link), state.link)
        assertEquals(listOf<CardSheetEffect>(CardSheetEffect.PeekLink(link)), effects)
    }

    /**
     * TASK-632: the link of a saved contact said «Other is in your contacts»
     * — the name its card carried — while the contact is saved as «Peer». The
     * sheet names a saved contact by the name it is shown by; a stranger and
     * a contact saved without a name keep the card's name (live controls).
     */
    @Test
    fun the_link_of_a_saved_contact_names_its_saved_name() {
        val peeked = NfcNotice.LinkPeeked(link, "Other", bob)
        assertEquals(
            CardSheetEvent.LinkRead(link, "Peer", bob, known = true),
            linkAnswer(peeked) { "Peer" },
        )
        assertEquals(
            "a contact saved without a name",
            CardSheetEvent.LinkRead(link, "Other", bob, known = true),
            linkAnswer(peeked) { "" },
        )
        assertEquals(
            "a stranger",
            CardSheetEvent.LinkRead(link, "Other", bob, known = false),
            linkAnswer(peeked) { null },
        )
    }
}
