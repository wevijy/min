// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-691 AC#2: the chat screen redesign moved and folded elements; none may
 * be lost on the way. [BEFORE] is the table «old element → new place» (§9 of
 * the agreed design page `target/design-review/chat-v1`, with our
 * decisions of 2026-12-12 and 2026-12-13): one line per element the 1:1 chat
 * drew before the redesign, conditional ones included, with the element and
 * place that carry it now. Each must be a [ChatElement] in that place, and a
 * file that draws the place must mark it ([chatTag]). Modelled on
 * `every_setting_has_a_place` (TASK-674).
 */
class ChatScreenPlacesTest {

    /** One element of the old chat: where it was, what it was, where it goes. */
    private class Old(val where: String, val what: String, val element: String, val place: ChatPlace)

    private companion object {
        const val HEADER = "header"
        const val MENU = "header ⋮ menu"
        const val UNDER = "under the header"
        const val FEED = "feed"
        const val BUBBLE = "bubble"
        const val SHEET = "message menu"
        const val INPUT = "input bar"
        const val ATTACH = "paperclip dropdown"
        const val DIALOG = "«Send photo» dialog"
        const val TILE = "file tile name menu"

        /** Elements the redesign added; each is named by the decision that asks for it. */
        val NEW = setOf(
            "WAIT_WORDS", // 2026-12-12: words and age on the last undelivered
            "DETAILS", // 2026-12-12 q.17, 2026-12-13: «Подробнее о сообщении»
            "DETAILS_SENT_AT",
            "DETAILS_NEXT",
            "PHOTO", // §4: the preview shows the picture
            "TRUST_BANNER_CLOSE", // 2026-12-13 q.15: the strip closes
            "PHOTO_ORIGINAL_NOTE", // TASK-716: the original goes as is, with the place it was taken
            "PHOTO_CLEAN_LOCATION", // TASK-715: the switch that removes the place at the original
            "FAILED_REASON", // TASK-711: why the last undelivered was not delivered
            "DETAILS_REASON", // TASK-711: the same in «Подробнее о сообщении»
            "FILE_PICTURE", // TASK-710: a picture sent as a file, drawn as a picture
            "DETAILS_ARRIVAL", // TASK-812: how an incoming message came
            "CLOCK_OFF", // TASK-871: the two phones' clocks differ
            "NO_PAIR", // TASK-909: no pair with this contact, exchange cards
            "ATTACHMENT_FREED", // TASK-855: an attachment freed from «Данные и память»
        )
    }

    private val BEFORE = listOf(
        Old(HEADER, "Back", "BACK", ChatPlace.HEADER),
        Old(HEADER, "avatar and name, open the contact", "PEER_NAME", ChatPlace.HEADER),
        Old(HEADER, "timer clock by the name", "EPHEMERAL_CLOCK", ChatPlace.HEADER),
        Old(HEADER, "verified mark by the name", "VERIFIED_MARK", ChatPlace.HEADER),
        Old(HEADER, "status from the announce", "PEER_STATUS", ChatPlace.HEADER),
        Old(HEADER, "«печатает…»", "TYPING", ChatPlace.HEADER),
        Old(HEADER, "key state (pq_core_only, pq_card_taken)", "KEY_STATE", ChatPlace.HEADER),
        Old(HEADER, "«рядом» with a dot", "PEER_LINE", ChatPlace.HEADER),
        Old(HEADER, "«На связи» with a dot", "PEER_LINE", ChatPlace.HEADER),
        Old(HEADER, "no line when the peer is away", "PEER_LINE", ChatPlace.HEADER),
        Old(HEADER, "search", "SEARCH", ChatPlace.HEADER),
        Old(HEADER, "⋮", "MENU", ChatPlace.HEADER),
        Old(MENU, "«Исчезающие сообщения»", "MENU_EPHEMERAL", ChatPlace.HEADER_MENU),
        // TASK-678 (decided 2026-12-09): the check lives on the card the name opens.
        Old(MENU, "«Проверить»", "PEER_NAME", ChatPlace.HEADER),
        Old(MENU, "«Защищённая связь» ✓", "SECURE_SESSION", ChatPlace.PROFILE),
        Old(MENU, "«Без звука»", "MENU_MUTE", ChatPlace.HEADER_MENU),
        Old(MENU, "«Запросить отчёт об ошибке»", "ASK_BUG_REPORT", ChatPlace.PROFILE),
        Old(UNDER, "«Контакт не проверен», permanent", "TRUST_BANNER", ChatPlace.BANNER),
        Old(UNDER, "name collision warning", "TRUST_BANNER", ChatPlace.BANNER),
        Old(UNDER, "contact link taken", "CARD_TAKEN", ChatPlace.BANNER),
        Old(FEED, "search field", "SEARCH_BAR", ChatPlace.FEED),
        Old(FEED, "search results", "SEARCH_RESULTS", ChatPlace.FEED),
        Old(FEED, "date pill", "DATE_PILL", ChatPlace.FEED),
        Old(FEED, "service line", "SYSTEM_LINE", ChatPlace.FEED),
        Old(FEED, "«Сообщений пока нет»", "EMPTY_HINT", ChatPlace.FEED),
        Old(FEED, "«N new» pill", "NEW_MESSAGES", ChatPlace.FEED),
        Old(BUBBLE, "«В пути» clock", "DELIVERY_MARK", ChatPlace.BUBBLE),
        Old(BUBBLE, "«Ждёт адресата» glyph", "DELIVERY_MARK", ChatPlace.BUBBLE),
        Old(BUBBLE, "«Ждёт сети» glyph", "DELIVERY_MARK", ChatPlace.BUBBLE),
        Old(BUBBLE, "«На узле» glyph", "DELIVERY_MARK", ChatPlace.BUBBLE),
        Old(BUBBLE, "«Доставлено» ✓ green", "DELIVERY_MARK", ChatPlace.BUBBLE),
        Old(BUBBLE, "«Прочитано» ✓✓", "DELIVERY_MARK", ChatPlace.BUBBLE),
        Old(BUBBLE, "«Не доставлено» in words", "FAILED_WORDS", ChatPlace.BUBBLE),
        Old(BUBBLE, "the four waiting states in words (TalkBack only)", "DETAILS_STATE", ChatPlace.MESSAGE_DETAILS),
        Old(BUBBLE, "⚠ unverified sender", "UNVERIFIED_MARK", ChatPlace.BUBBLE),
        Old(BUBBLE, "disappearing clock", "EPHEMERAL_BADGE", ChatPlace.BUBBLE),
        Old(BUBBLE, "via relay", "VIA_RELAY", ChatPlace.BUBBLE),
        Old(BUBBLE, "attachment progress", "PROGRESS", ChatPlace.BUBBLE),
        Old(BUBBLE, "reply quote", "QUOTE", ChatPlace.BUBBLE),
        Old(BUBBLE, "«изменено»", "EDITED", ChatPlace.BUBBLE),
        Old(BUBBLE, "reaction chips", "REACTION_CHIPS", ChatPlace.BUBBLE),
        Old(SHEET, "reactions row", "REACTIONS", ChatPlace.MESSAGE_MENU),
        Old(SHEET, "«Отправить снова»", "RETRY", ChatPlace.MESSAGE_MENU),
        Old(SHEET, "«Ответить»", "REPLY", ChatPlace.MESSAGE_MENU),
        Old(SHEET, "«Изменить»", "EDIT", ChatPlace.MESSAGE_MENU),
        Old(SHEET, "«Копировать»", "COPY", ChatPlace.MESSAGE_MENU),
        Old(SHEET, "«Переслать»", "FORWARD", ChatPlace.MESSAGE_MENU),
        Old(SHEET, "«Удалить»", "DELETE", ChatPlace.MESSAGE_MENU),
        Old(INPUT, "paperclip", "ATTACH", ChatPlace.INPUT_BAR),
        Old(INPUT, "text field", "FIELD", ChatPlace.INPUT_BAR),
        Old(INPUT, "send", "SEND", ChatPlace.INPUT_BAR),
        Old(INPUT, "mic", "MIC", ChatPlace.INPUT_BAR),
        Old(INPUT, "reply strip", "REPLY_STRIP", ChatPlace.INPUT_BAR),
        Old(ATTACH, "«Изображение»", "ATTACH_PHOTO", ChatPlace.ATTACH_SHEET),
        Old(ATTACH, "«Файл»", "ATTACH_FILE", ChatPlace.ATTACH_SHEET),
        Old(DIALOG, "cost in packets", "PHOTO_COST", ChatPlace.PHOTO_PREVIEW),
        Old(DIALOG, "«Отправить ужатое»", "PHOTO_SEND", ChatPlace.PHOTO_PREVIEW),
        Old(DIALOG, "«Отправить оригинал»", "PHOTO_ORIGINAL", ChatPlace.PHOTO_PREVIEW),
        Old(DIALOG, "the draft as caption, unseen", "PHOTO_CAPTION", ChatPlace.PHOTO_PREVIEW),
        // TASK-729: a picture file is a picture since TASK-710; its tile's «Открыть» lives in the viewer.
        Old(TILE, "«Открыть» of a picture file", "VIEWER_OPEN_OUTSIDE", ChatPlace.VIEWER),
    )

    /** The files that draw each place; an element of the place must be marked in one of them. */
    private val files = mapOf(
        ChatPlace.HEADER to listOf("ui/chat/ChatHeader.kt"),
        ChatPlace.HEADER_MENU to listOf("ui/chat/ChatHeader.kt"),
        ChatPlace.PROFILE to listOf("ui/verify/VerifyScreen.kt"),
        ChatPlace.BANNER to listOf("ui/chat/ChatScreen.kt", "ui/chat/CardTakenNote.kt", "ui/chat/ClockOffNote.kt", "ui/chat/NoPairNote.kt"),
        ChatPlace.FEED to listOf("ui/chat/ChatScreen.kt", "ui/chat/ChatSearch.kt"),
        ChatPlace.BUBBLE to listOf("ui/chat/Bubble.kt", "ui/chat/FileRefChip.kt"),
        ChatPlace.MESSAGE_MENU to listOf("ui/chat/MessageActionSheet.kt"),
        ChatPlace.MESSAGE_DETAILS to listOf("ui/chat/MessageDetailsSheet.kt"),
        ChatPlace.INPUT_BAR to listOf("ui/chat/ChatInputBar.kt", "ui/chat/QuoteStrip.kt"),
        ChatPlace.ATTACH_SHEET to listOf("ui/chat/ChatInputBar.kt"),
        ChatPlace.PHOTO_PREVIEW to listOf("ui/chat/PhotoSendPreview.kt"),
        ChatPlace.VIEWER to listOf("ui/chat/ImageViewerDialog.kt"),
    )

    @Test
    fun every_chat_screen_element_has_a_place() {
        // Execution proof: the whole table is read, as many rows as it holds.
        assertEquals("rows of the table «old element → new place»", 60, BEFORE.size)

        val lost = BEFORE.filter { old -> ChatElement.entries.none { it.name == old.element } }
            .map { "${it.where} · ${it.what} → ${it.element}" }
        assertEquals("old elements with no place in the new chat", emptyList<String>(), lost)

        val moved = BEFORE.filter { ChatElement.valueOf(it.element).place != it.place }
            .map { "${it.where} · ${it.what}: ${ChatElement.valueOf(it.element).place}, agreed ${it.place}" }
        assertEquals("elements in another place than agreed", emptyList<String>(), moved)

        val read = mutableSetOf<String>()
        val unplaced = ChatElement.entries.filter { e ->
            files.getValue(e.place).none { path ->
                read += path
                val text = MainSourceTree.masked(MainSourceTree.file(path).readText())
                "chatTag(ChatElement.${e.name})" in text
            }
        }.map { "${it.name} (${it.place})" }
        assertEquals("elements no file of their place marks", emptyList<String>(), unplaced)
        assertEquals("control: every place's files were read", files.values.flatten().toSet(), read)

        val extra = ChatElement.entries.filter { e -> BEFORE.none { it.element == e.name } }.map { it.name }.toSet()
        assertEquals("control: the registry holds the table's elements and the named new ones", NEW, extra)
    }
}
