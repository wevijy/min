// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag

/**
 * TASK-676: the screens of the agreed design page
 * (`target/design-review/chats-v1`), by section, and the files that draw them.
 */
enum class ChatsPage(val screens: List<String>) {
    /** §1.1–1.3, 1.6, 1.7 — the chat list, its search, its folders and rows. */
    CHATS(listOf("ui/chats/ChatListScreen.kt", "ui/chats/ChatFolderTabs.kt", "ui/components/ConfigIgnoredBanner.kt")),

    /** §1.4 — the long-press peek and the row's actions under it. */
    PEEK(listOf("ui/chats/ChatPeek.kt", "ui/chats/ChatListScreen.kt")),

    /** §1.5 — "+": a new conversation. */
    NEW_CONVERSATION(listOf("ui/chats/NewConversationSheet.kt")),

    /** §2 — the Contacts tab. */
    CONTACTS(
        listOf(
            "ui/nearby/NearbyScreen.kt",
            "ui/nearby/NearbyPanes.kt",
            "ui/nearby/RequestsSection.kt",
            "ui/nearby/AddContactMenu.kt",
        ),
    ),

    /** The tab bar under the tabs. */
    TAB_BAR(listOf("ui/components/BottomTabBar.kt")),

    /** §3 — the contact card sheet; kept in its current design (decided 2026-12-09). */
    CARD(
        listOf(
            "ui/contacts/ContactCardSheet.kt",
            "ui/contacts/CardShowPane.kt",
            "ui/contacts/CardScanPane.kt",
            "ui/contacts/CardLinkField.kt",
        ),
    ),

    /** §4 — the contact card ("Contact"), reached from the chat header. */
    PEER_CARD(listOf("ui/verify/VerifyScreen.kt", "ui/verify/VerifyAddresses.kt", "ui/chat/ChatHeader.kt")),
}

/**
 * TASK-676 AC#2: every element of the chat list, Contacts, the card sheet
 * and the contact card, and the page it lives on now. A screen marks each
 * one with [placeTag]; an element that has no modifier of its own to carry
 * a tag (a dialog, a deep link, a callback) names the [anchor] that places
 * it instead. The test `every_element_has_a_place` checks each element of
 * the page's §6 table against this list and against the screen sources.
 */
enum class ChatsPlace(val page: ChatsPage, val anchor: String? = null) {
    // §1.1 — header and search
    CHATS_TITLE(ChatsPage.CHATS),
    SEARCH_BUTTON(ChatsPage.CHATS),
    SEARCH_FIELD(ChatsPage.CHATS),
    SEARCH_RESULT(ChatsPage.CHATS),
    SEARCH_MORE(ChatsPage.CHATS),
    SEARCH_NOTHING(ChatsPage.CHATS),
    SAVED_BUTTON(ChatsPage.CHATS),
    CONFIG_CARD(ChatsPage.CHATS),

    // §1.1, 1.7 — folders
    FOLDER_TABS(ChatsPage.CHATS),
    FOLDER_COUNT(ChatsPage.CHATS),

    // §1.1 — a chat row
    ROW_AVATAR(ChatsPage.CHATS),
    ROW_NAME(ChatsPage.CHATS),
    ROW_PREVIEW(ChatsPage.CHATS),
    ROW_TIME(ChatsPage.CHATS),
    ROW_PIN(ChatsPage.CHATS),
    ROW_UNREAD(ChatsPage.CHATS),
    ROW_SAVED_AVATAR(ChatsPage.CHATS),
    ROW_DELIVERY(ChatsPage.CHATS),
    SWIPE_PIN(ChatsPage.CHATS, anchor = "pinAction(item.pinned, togglePin)"),
    SWIPE_DELETE(ChatsPage.CHATS, anchor = "label = stringResource(R.string.chat_delete_confirm)"),

    // §1.7 — groups and channels
    GROUP_ROW(ChatsPage.CHATS),
    CHANNEL_ROW(ChatsPage.CHATS),
    FEED_ROW_MENU(ChatsPage.CHATS),
    GROUP_INVITE(ChatsPage.CHATS),
    REFUSED_INVITES(ChatsPage.CHATS),
    GROUP_INVITE_DIALOG(ChatsPage.CHATS),
    NEW_CHAT_DIALOG(ChatsPage.CHATS, anchor = "NewChatDialog("),

    // §1.2
    EMPTY_STATE(ChatsPage.CHATS),
    NEW_CONV_FAB(ChatsPage.CHATS),

    // §1.5
    NEW_CONV_TITLE(ChatsPage.NEW_CONVERSATION),
    NEW_CONV_ADD(ChatsPage.NEW_CONVERSATION),
    NEW_CONV_GROUP_CHANNEL(ChatsPage.NEW_CONVERSATION),
    NEW_CONV_EMPTY(ChatsPage.NEW_CONVERSATION),
    NEW_CONV_CONTACTS(ChatsPage.NEW_CONVERSATION),

    // §1.4
    PEEK_HEAD(ChatsPage.PEEK),
    PEEK_HINT(ChatsPage.PEEK),
    PEEK_MESSAGES(ChatsPage.PEEK),
    PEEK_OPEN(ChatsPage.PEEK),
    PEEK_PIN(ChatsPage.PEEK),
    PEEK_RENAME(ChatsPage.PEEK),
    PEEK_BLOCK(ChatsPage.PEEK),
    PEEK_DELETE(ChatsPage.PEEK),

    // §2.1–2.3
    CONTACTS_TITLE(ChatsPage.CONTACTS),
    CONTACTS_SEARCH(ChatsPage.CONTACTS),
    REQUESTS(ChatsPage.CONTACTS),
    REQUESTS_HINT(ChatsPage.CONTACTS),
    REQUEST_ITEM(ChatsPage.CONTACTS),
    REQUEST_QUOTE(ChatsPage.CONTACTS),
    REQUEST_ACCEPT(ChatsPage.CONTACTS),
    REQUEST_DECLINE(ChatsPage.CONTACTS),
    REQUEST_BLOCK(ChatsPage.CONTACTS),
    NEAR_SECTION(ChatsPage.CONTACTS),
    NOBODY_NEAR(ChatsPage.CONTACTS),
    NEAR_ROW(ChatsPage.CONTACTS),
    STRANGERS(ChatsPage.CONTACTS),
    RADIO_LINE(ChatsPage.CONTACTS),
    RADIO_FIX(ChatsPage.CONTACTS),
    TRANSPORT_ERROR(ChatsPage.CONTACTS),
    OTHERS_SECTION(ChatsPage.CONTACTS),
    CONTACT_ROW(ChatsPage.CONTACTS),
    CONTACTS_EMPTY(ChatsPage.CONTACTS),
    CONTACTS_NONE_FOUND(ChatsPage.CONTACTS),
    ADD_CONTACT_FAB(ChatsPage.CONTACTS),
    INTRO_LINK(ChatsPage.CONTACTS, anchor = "CardSheetState(CardSheetMode.SCAN)"),
    TAB_REQUESTS_BADGE(ChatsPage.TAB_BAR, anchor = "contactsBadge"),

    // §3 — the card sheet, unchanged
    CARD_TABS(ChatsPage.CARD),
    CARD_QR(ChatsPage.CARD),
    CARD_FRAMES(ChatsPage.CARD),
    CARD_ME(ChatsPage.CARD),
    CARD_SHOW_HINT(ChatsPage.CARD),
    CARD_EXPORT_FAILED(ChatsPage.CARD),
    CARD_TAP(ChatsPage.CARD),
    CARD_SEND(ChatsPage.CARD),
    CARD_LINK(ChatsPage.CARD),
    CARD_PUBLIC_LINK(ChatsPage.CARD),
    CARD_PUBLIC_ASK(ChatsPage.CARD),
    CARD_PUBLIC_SEND(ChatsPage.CARD),
    CARD_PUBLIC_REVOKE(ChatsPage.CARD),
    CARD_PUBLIC_REVOKE_FAILED(ChatsPage.CARD),
    CARD_VIEWFINDER(ChatsPage.CARD),
    CARD_CAMERA_ASK(ChatsPage.CARD),
    CARD_SCAN_PROGRESS(ChatsPage.CARD),
    CARD_SCAN_HINT(ChatsPage.CARD),
    CARD_ADDED(ChatsPage.CARD),
    CARD_SCAN_FAILURE(ChatsPage.CARD),
    CARD_LINK_FIELD(ChatsPage.CARD),
    CARD_FILE_PICK(ChatsPage.CARD),
    CARD_LINK_BAD(ChatsPage.CARD),
    CARD_LINKED(ChatsPage.CARD),
    CARD_LINK_MARK(ChatsPage.CARD),
    CARD_SCAN_TAP(ChatsPage.CARD),
    CARD_NFC_PAGE(ChatsPage.CARD, anchor = "NfcExchangePage("),

    // §4 — the contact card
    PEER_CARD_ENTRY(ChatsPage.PEER_CARD, anchor = "onOpenProfile"),
    PEER_NAME(ChatsPage.PEER_CARD),
    PEER_STATUS(ChatsPage.PEER_CARD),
    PEER_AVATAR(ChatsPage.PEER_CARD),
    PEER_LOADING(ChatsPage.PEER_CARD),
    PEER_MEET(ChatsPage.PEER_CARD),
    PEER_QR(ChatsPage.PEER_CARD),
    PEER_SCAN(ChatsPage.PEER_CARD),
    PEER_REMOTE(ChatsPage.PEER_CARD),
    PEER_NUMBER(ChatsPage.PEER_CARD),
    PEER_VERIFIED_SWITCH(ChatsPage.PEER_CARD),
    PEER_ADDRESSES(ChatsPage.PEER_CARD),

    // TASK-678: what is done about the person, on their card
    PEER_RENAME(ChatsPage.PEER_CARD),
    PEER_MUTE(ChatsPage.PEER_CARD),
    PEER_EPHEMERAL(ChatsPage.PEER_CARD),
    PEER_BLOCK(ChatsPage.PEER_CARD),
    PEER_DELETE(ChatsPage.PEER_CARD),
}

/** Marks a composable as the place of [place] (a test tag, so a test finds it too). */
fun Modifier.placeTag(place: ChatsPlace): Modifier = testTag("place:${place.name}")
