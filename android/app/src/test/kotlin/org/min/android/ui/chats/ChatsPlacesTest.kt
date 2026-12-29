// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-676 AC#2: the redesign of Chats, Contacts and the contact card moved
 * their elements; none may be lost on the way. [BEFORE] is the table «where
 * each element went» (§6 of the agreed design page,
 * `target/design-review/chats-v1`, `MAP` in its `build.py`): one line per
 * element the screens had, hidden and conditional ones included, in the
 * table's order, with the page it lives on now. A kept element must be a
 * [ChatsPlace] on that page, and a file that draws the page must place it
 * ([placeTag], or its [ChatsPlace.anchor]). A row the table marks removed or
 * hidden names the decision (§7 of the page, answered 2026-12-09).
 */
class ChatsPlacesTest {

    /** One element of the old screens: where it was, what it was, where it goes. */
    private class Old(
        val where: String,
        val what: String,
        val place: String?,
        val page: ChatsPage?,
        val decision: String? = null,
    )

    private fun kept(where: String, what: String, place: String, page: ChatsPage) = Old(where, what, place, page)

    private companion object {
        val C = ChatsPage.CHATS
        val P = ChatsPage.PEEK
        val N = ChatsPage.NEW_CONVERSATION
        val K = ChatsPage.CONTACTS
        val S = ChatsPage.CARD
        val V = ChatsPage.PEER_CARD
    }

    private val BEFORE = listOf(
        kept("ChatListScreen", "title «Chats»", "CHATS_TITLE", C),
        kept("ChatListScreen", "search button", "SEARCH_BUTTON", C),
        kept("ChatListScreen", "search field with Clear", "SEARCH_FIELD", C),
        kept("ChatListScreen", "search result: avatar, name, date, text, «You:»", "SEARCH_RESULT", C),
        kept("SearchState", "«Search further»", "SEARCH_MORE", C),
        kept("SearchState", "«Nothing found» / search error", "SEARCH_NOTHING", C),
        kept("ChatListScreen", "Saved button (bookmark)", "SAVED_BUTTON", C),
        kept("ConfigIgnoredBanner", "«Node settings not applied» · Details · Hide", "CONFIG_CARD", C),
        Old("ChatFolderTabs", "tabs «All / Personal»", "FOLDER_TABS", C, decision = "1: hidden while there is no group or channel"),
        kept("ChatFolderTabs", "tabs «Groups / Channels» (hidden by the flag)", "FOLDER_TABS", C),
        kept("ChatFolderTabs", "unread count on a tab", "FOLDER_COUNT", C),
        kept("DirectRow", "avatar or the peer's photo", "ROW_AVATAR", C),
        kept("DirectRow", "name", "ROW_NAME", C),
        kept("DirectRow", "last message", "ROW_PREVIEW", C),
        kept("DirectRow", "«Draft:» in the accent", "ROW_PREVIEW", C),
        kept("DirectRow", "time / date", "ROW_TIME", C),
        kept("DirectRow (PinMark)", "«pinned» mark", "ROW_PIN", C),
        kept("DirectRow", "unread count (up to 99+)", "ROW_UNREAD", C),
        kept("DirectRow", "Saved as a feed row", "ROW_SAVED_AVATAR", C),
        kept("RowSwipe", "swipe: Pin / Unpin", "SWIPE_PIN", C),
        kept("RowSwipe", "swipe: Delete (confirmed)", "SWIPE_DELETE", C),
        kept("FeedRow", "group row (tile)", "GROUP_ROW", C),
        kept("FeedRow", "channel row (tile)", "CHANNEL_ROW", C),
        kept("FeedRow", "group/channel menu: Pin", "FEED_ROW_MENU", C),
        kept("GroupInviteRow", "group invitation: Accept / Decline", "GROUP_INVITE", C),
        kept("RefusedInvitesRow", "«N invitations refused» · Clear", "REFUSED_INVITES", C),
        kept("ChatListScreen", "empty list «Your chats appear here. Tap +»", "EMPTY_STATE", C),
        kept("ChatListScreen", "«+» (new conversation)", "NEW_CONV_FAB", C),
        kept("NewConversationSheet", "title «New conversation»", "NEW_CONV_TITLE", N),
        kept("NewConversationSheet", "«Add contact» + its two-line subtitle", "NEW_CONV_ADD", N),
        kept("NewConversationSheet", "«New group», «New channel» (hidden by the flag)", "NEW_CONV_GROUP_CHANNEL", N),
        kept("NewConversationSheet", "«No contacts yet. Add the first…»", "NEW_CONV_EMPTY", N),
        kept("NewConversationSheet", "contact list", "NEW_CONV_CONTACTS", N),
        kept("ChatPeekSheet", "avatar and name", "PEEK_HEAD", P),
        kept("ChatPeekSheet", "«Messages stay unread»", "PEEK_HINT", P),
        kept("ChatPeekSheet", "up to 20 newest messages, pictures and files read-only", "PEEK_MESSAGES", P),
        kept("ChatPeekSheet", "«Open chat»", "PEEK_OPEN", P),
        kept("DirectRow (peek)", "Pin / Unpin", "PEEK_PIN", P),
        kept("DirectRow (peek)", "Rename + «Rename contact» dialog", "PEEK_RENAME", P),
        kept("DirectRow (peek)", "Block + its confirmation", "PEEK_BLOCK", P),
        kept("DirectRow (peek)", "Delete contact + its confirmation", "PEEK_DELETE", P),
        Old("DirectRow (peek)", "Saved: the same four items", "PEEK_PIN", P, decision = "3: Saved keeps only Pin"),
        kept("NewChatDialog", "address input, invitation QR scan (opened by nothing now)", "NEW_CHAT_DIALOG", C),
        kept("ChatListScreen", "«Accept the group invitation» dialog", "GROUP_INVITE_DIALOG", C),
        kept("NearbyScreen", "title «Contacts»", "CONTACTS_TITLE", K),
        kept("RequestsSection", "«Want to add you · N»", "REQUESTS", K),
        kept("RequestsSection", "two-line explanation", "REQUESTS_HINT", K),
        kept("RequestItem", "avatar, name, «Not verified · came by your card»", "REQUEST_ITEM", K),
        kept("RequestItem", "first message / «No text»", "REQUEST_QUOTE", K),
        kept("RequestItem", "Accept", "REQUEST_ACCEPT", K),
        kept("RequestItem", "Decline", "REQUEST_DECLINE", K),
        kept("RequestItem", "Block", "REQUEST_BLOCK", K),
        Old("NearbyScreen", "switch «Nearby · N / All · N»", null, null, decision = "2: one list with «Nearby» and «Others»"),
        Old("SearchHero", "«Looking for contacts nearby» card with the radar", null, null, decision = "4: a quiet line instead"),
        kept("SearchHero", "hint: «shows up here on their own» / «Bluetooth not working — why»", "NOBODY_NEAR", K),
        kept("SearchHero", "a tap on the card → network settings", "RADIO_LINE", K),
        kept("TransportPill", "Wi-Fi pill (on / off)", "RADIO_LINE", K),
        kept("TransportPill", "Bluetooth pill (not working → fix)", "RADIO_FIX", K),
        kept("NearbyPane", "Wi-Fi / Bluetooth start error (red line)", "TRANSPORT_ERROR", K),
        kept("NearbyPane", "contact nearby: avatar, name, «Wi-Fi · Bluetooth», «Message»", "NEAR_ROW", K),
        kept("NearbyPane", "«N more Min devices nearby»", "STRANGERS", K),
        kept("ContactsPane", "search by name", "CONTACTS_SEARCH", K),
        kept("ContactsPane", "contact row: name + where it is", "CONTACT_ROW", K),
        kept("ContactsPane", "«No contacts yet. Add someone with the button below.»", "CONTACTS_EMPTY", K),
        kept("ContactsPane", "«Nobody by that name»", "CONTACTS_NONE_FOUND", K),
        kept("AddContactFab", "«Add contact» button", "ADD_CONTACT_FAB", K),
        kept("BottomTabBar", "requests count on the Contacts tab", "TAB_REQUESTS_BADGE", ChatsPage.TAB_BAR),
        kept("NearbyScreen", "a min://intro link opens the card on «Scan»", "INTRO_LINK", K),
        kept("CardTabs", "Show / Scan", "CARD_TABS", S),
        kept("CardShowPane", "QR of changing frames with the Min mark", "CARD_QR", S),
        kept("FrameDots", "frame dots", "CARD_FRAMES", S),
        // TASK-809: the short ID under the name is gone; the name stays.
        kept("CardShowPane", "name and short ID", "CARD_ME", S),
        kept("CardShowPane", "three-line hint", "CARD_SHOW_HINT", S),
        kept("CardShowPane", "«Could not build the card…»", "CARD_EXPORT_FAILED", S),
        kept("CardShowPane", "«Tap» button", "CARD_TAP", S),
        kept("CardShowPane", "«Link» button → «Link copied»", "CARD_LINK", S),
        kept("PublicLinkBlock", "«Public link» / «Copy the public link» / «copied»", "CARD_PUBLIC_LINK", S),
        kept("PublicLinkBlock", "warning + «Cancel» / «Create link»", "CARD_PUBLIC_ASK", S),
        kept("PublicLinkBlock", "«Revoke the public link» + warning + «Revoke»", "CARD_PUBLIC_REVOKE", S),
        kept("PublicLinkBlock", "«Could not revoke»", "CARD_PUBLIC_REVOKE_FAILED", S),
        kept("Viewfinder", "viewfinder with corners", "CARD_VIEWFINDER", S),
        kept("Viewfinder", "«Min needs the camera» / «Allow camera» / «Open settings»", "CARD_CAMERA_ASK", S),
        kept("ScanProgress", "«Collected N of M» / «Checking the card…» / damaged", "CARD_SCAN_PROGRESS", S),
        kept("CardScanPane", "hint «Hold the camera…»", "CARD_SCAN_HINT", S),
        kept("AddedCard", "added: name, «ID · in contacts», Message, Another", "CARD_ADDED", S),
        kept("ScanFailure", "refusal reasons (expired, own, not ours…)", "CARD_SCAN_FAILURE", S),
        kept("LinkField", "«Or paste a friend's card link», field, Paste, ×", "CARD_LINK_FIELD", S),
        kept("LinkField", "«This is not a Min card link…»", "CARD_LINK_BAD", S),
        kept("LinkedCard", "«Add X to contacts?», ID, Add / Message; «X in contacts»", "CARD_LINKED", S),
        kept("LinkMark", "«Camera paused»", "CARD_LINK_MARK", S),
        kept("CardScanPane", "«Tap» button", "CARD_SCAN_TAP", S),
        kept("NfcExchangePage", "«Exchange by tap» page", "CARD_NFC_PAGE", S),
        kept("ChatHeader", "a tap on the name and avatar → «contact info»", "PEER_CARD_ENTRY", V),
        kept("VerifyScreen", "title «Verify contact» + name", "PEER_NAME", V),
        kept("VerifyScreen", "72 dp avatar (flies in from the header)", "PEER_AVATAR", V),
        kept("VerifyScreen", "«Loading…» / error", "PEER_LOADING", V),
        kept("VerifyScreen", "instruction «Compare this number…»", "PEER_REMOTE", V),
        kept("VerifyScreen", "safety number in monospace", "PEER_NUMBER", V),
        kept("VerifyAddresses", "contact's address + «Copy»", "PEER_ADDRESSES", V),
        Old("VerifyAddresses", "your address + «Copy»", null, null, decision = "809: TASK-809, decided 2026-12-16 — the permanent address only in About, behind a reveal"),
        kept("VerifyScreen", "five-line hint about the QR", "PEER_MEET", V),
        kept("VerifyCardQr", "your card as a QR", "PEER_QR", V),
        kept("VerifyScanButton", "«Scan their QR»", "PEER_SCAN", V),
        kept("VerifyScreen", "switch «Mark as verified»", "PEER_VERIFIED_SWITCH", V),
    )

    /**
     * Places that are not a row of the table: what the redesign adds — the
     * two sections that replace the switch (decision 2) and the line under
     * the peer's name that says where it is and whether it is verified.
     */
    private val NEW = setOf(
        "NEAR_SECTION",
        "OTHERS_SECTION",
        "PEER_STATUS",
        // TASK-928: the card as a file, sent and opened.
        "CARD_SEND",
        "CARD_PUBLIC_SEND",
        "CARD_FILE_PICK",
        // TASK-677 (question 7): the delivery of one's own last message on the row.
        "ROW_DELIVERY",
        // TASK-678 (question 6): what is done about the person, on their card.
        "PEER_RENAME",
        "PEER_MUTE",
        "PEER_EPHEMERAL",
        "PEER_BLOCK",
        "PEER_DELETE",
    )

    @Test
    fun every_element_has_a_place() {
        // Execution proof: the whole table is read, its 104 rows as on the design page.
        assertEquals("rows of the table «where each element went»", 104, BEFORE.size)

        val lost = BEFORE.filter { it.place != null && ChatsPlace.entries.none { p -> p.name == it.place } }
            .map { "${it.where} · ${it.what} → ${it.place}" }
        assertEquals("rows with no place in the new screens", emptyList<String>(), lost)

        val moved = BEFORE.filter { it.place != null }
            .filter { old -> ChatsPlace.valueOf(old.place!!).page != old.page }
            .map { "${it.where} · ${it.what}: ${ChatsPlace.valueOf(it.place!!).page}, agreed ${it.page}" }
        assertEquals("rows on another page than agreed", emptyList<String>(), moved)

        // The design page marks four rows removed or hidden, TASK-809 a fifth; each names its decision.
        assertEquals("rows removed or hidden by a named decision", 5, BEFORE.count { it.decision != null })
        assertEquals("rows dropped outright", listOf("2", "4", "8"), BEFORE.filter { it.place == null }.map { it.decision!!.take(1) })

        val root = MainSourceTree.root()
        val unplaced = ChatsPlace.entries.filter { p ->
            val mark = p.anchor ?: "ChatsPlace.${p.name})"
            p.page.screens.none { path -> mark in File(root, path).takeIf { it.isFile }?.readText().orEmpty() }
        }.map { "${it.name} (${it.page})" }
        assertEquals("elements no screen places", emptyList<String>(), unplaced)

        val extra = ChatsPlace.entries.filter { p -> BEFORE.none { it.place == p.name } }.map { it.name }.toSet()
        assertEquals("control: the registry holds the table's rows and the named new ones", NEW, extra)
    }

    /** The probe sees a tag when there is one: a control against a matcher that never matches. */
    @Test
    fun the_probe_finds_a_known_tag() {
        val root = MainSourceTree.root()
        val text = File(root, "ui/chats/ChatListScreen.kt").readText()
        assertEquals(true, "ChatsPlace.CHATS_TITLE)" in text)
    }
}
