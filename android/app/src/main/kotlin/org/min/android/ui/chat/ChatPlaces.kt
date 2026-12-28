// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag

/**
 * TASK-691: the parts of the 1:1 chat after the redesign — the sections of
 * the agreed design page (`target/design-review/chat-v1`).
 */
enum class ChatPlace {
    /** §1 — the header: back, avatar and name, the line about the peer, search. */
    HEADER,

    /** §1, 1.7 — the shorter «⋮» menu of the header. */
    HEADER_MENU,

    /** The contact's own screen, opened from the name (TASK-564); question 16. */
    PROFILE,

    /** §6 — the strips under the header: trust banner, card taken. */
    BANNER,

    /** §2, §7 — the feed around the bubbles: dates, service lines, the empty chat. */
    FEED,

    /** §2 — one bubble: its time and delivery mark. */
    BUBBLE,

    /** §5 — the message menu. */
    MESSAGE_MENU,

    /** §5, 5.2/5.3 — «Подробнее о сообщении». */
    MESSAGE_DETAILS,

    /** §3 — the input bar. */
    INPUT_BAR,

    /** §3, 3.1 — the paperclip's sheet. */
    ATTACH_SHEET,

    /** §4 — the photo preview before sending. */
    PHOTO_PREVIEW,

    /** TASK-729: the full-screen picture viewer's top panel. */
    VIEWER,
}

/**
 * TASK-691 AC#2: every element of the chat screen, and the place it now
 * lives in. A composable marks each element it draws with [chatTag]; the
 * test `every_chat_screen_element_has_a_place` checks each element the
 * screen had before the redesign against this list and against the files
 * that draw the place.
 */
enum class ChatElement(val place: ChatPlace) {
    BACK(ChatPlace.HEADER),
    PEER_NAME(ChatPlace.HEADER),
    EPHEMERAL_CLOCK(ChatPlace.HEADER),
    VERIFIED_MARK(ChatPlace.HEADER),
    PEER_STATUS(ChatPlace.HEADER),
    TYPING(ChatPlace.HEADER),
    KEY_STATE(ChatPlace.HEADER),
    PEER_LINE(ChatPlace.HEADER),
    SEARCH(ChatPlace.HEADER),
    MENU(ChatPlace.HEADER),

    MENU_EPHEMERAL(ChatPlace.HEADER_MENU),
    MENU_MUTE(ChatPlace.HEADER_MENU),

    SECURE_SESSION(ChatPlace.PROFILE),
    ASK_BUG_REPORT(ChatPlace.PROFILE),

    TRUST_BANNER(ChatPlace.BANNER),
    TRUST_BANNER_CLOSE(ChatPlace.BANNER),
    CARD_TAKEN(ChatPlace.BANNER),
    CLOCK_OFF(ChatPlace.BANNER),
    NO_PAIR(ChatPlace.BANNER),

    SEARCH_BAR(ChatPlace.FEED),
    SEARCH_RESULTS(ChatPlace.FEED),
    DATE_PILL(ChatPlace.FEED),
    SYSTEM_LINE(ChatPlace.FEED),
    EMPTY_HINT(ChatPlace.FEED),
    NEW_MESSAGES(ChatPlace.FEED),

    DELIVERY_MARK(ChatPlace.BUBBLE),
    FAILED_WORDS(ChatPlace.BUBBLE),
    FAILED_REASON(ChatPlace.BUBBLE),
    WAIT_WORDS(ChatPlace.BUBBLE),
    UNVERIFIED_MARK(ChatPlace.BUBBLE),
    EPHEMERAL_BADGE(ChatPlace.BUBBLE),
    VIA_RELAY(ChatPlace.BUBBLE),
    PROGRESS(ChatPlace.BUBBLE),
    QUOTE(ChatPlace.BUBBLE),
    EDITED(ChatPlace.BUBBLE),
    REACTION_CHIPS(ChatPlace.BUBBLE),
    FILE_PICTURE(ChatPlace.BUBBLE),

    /** TASK-855: a picture, voice note or file freed from «Данные и память». */
    ATTACHMENT_FREED(ChatPlace.BUBBLE),

    REACTIONS(ChatPlace.MESSAGE_MENU),
    RETRY(ChatPlace.MESSAGE_MENU),
    REPLY(ChatPlace.MESSAGE_MENU),
    COPY(ChatPlace.MESSAGE_MENU),
    FORWARD(ChatPlace.MESSAGE_MENU),
    EDIT(ChatPlace.MESSAGE_MENU),
    DETAILS(ChatPlace.MESSAGE_MENU),
    DELETE(ChatPlace.MESSAGE_MENU),

    DETAILS_STATE(ChatPlace.MESSAGE_DETAILS),
    DETAILS_REASON(ChatPlace.MESSAGE_DETAILS),
    DETAILS_SENT_AT(ChatPlace.MESSAGE_DETAILS),
    DETAILS_NEXT(ChatPlace.MESSAGE_DETAILS),

    /** TASK-812: how an incoming message came — the interface and the relays. */
    DETAILS_ARRIVAL(ChatPlace.MESSAGE_DETAILS),

    ATTACH(ChatPlace.INPUT_BAR),
    FIELD(ChatPlace.INPUT_BAR),
    SEND(ChatPlace.INPUT_BAR),
    MIC(ChatPlace.INPUT_BAR),
    REPLY_STRIP(ChatPlace.INPUT_BAR),

    ATTACH_PHOTO(ChatPlace.ATTACH_SHEET),
    ATTACH_FILE(ChatPlace.ATTACH_SHEET),

    PHOTO(ChatPlace.PHOTO_PREVIEW),
    PHOTO_COST(ChatPlace.PHOTO_PREVIEW),
    PHOTO_CAPTION(ChatPlace.PHOTO_PREVIEW),
    PHOTO_SEND(ChatPlace.PHOTO_PREVIEW),
    PHOTO_ORIGINAL(ChatPlace.PHOTO_PREVIEW),
    PHOTO_ORIGINAL_NOTE(ChatPlace.PHOTO_PREVIEW),
    PHOTO_CLEAN_LOCATION(ChatPlace.PHOTO_PREVIEW),

    VIEWER_OPEN_OUTSIDE(ChatPlace.VIEWER),
}

/** Marks a composable as the place of [element] (a test tag, so a test finds it too). */
fun Modifier.chatTag(element: ChatElement): Modifier = testTag("chat:${element.name}")
