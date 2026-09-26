// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.Immutable

/**
 * Статус исходящего сообщения (сводится из SendReceipt).
 *
 * `WAITING` — `PREKEY-NO-USER-SURFACE`: прямой путь не сложился, офлайн-плечо
 * не собралось, письмо ждёт возвращения адресата (до 7 суток). Отдельно от
 * `SENDING` потому, что раньше оба состояния рисовались одними часами: «шлём
 * прямо сейчас» и «ждём неделю» пользователь различить не мог.
 *
 * Приходит только живым событием: история чата поднимается из `messages.db`,
 * где ждущая строка неотличима от отправляемой (обе `in_flight`) ⇒ после
 * перезапуска пузырь показывает `SENDING`, пока узел не откажет офлайн-плечу
 * снова (`OFFLINE-WAIT-NOT-DURABLE`).
 */
/**
 * `LOCAL` (единица 12) — заметка в «Избранном». По проводу не ехала,
 * состояния доставки у неё НЕТ, поэтому пузырь не рисует ни часов, ни
 * галочек: любой значок из этого ряда был бы враньём про доставку.
 *
 * `AWAITING_TRANSPORT` (`SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`) — сообщение
 * написано, когда не был включён ни один транспорт: узел не работал, и
 * отправлять было нечем и некуда. Письмо лежит в `messages.db` и уедет само,
 * как только транспорт появится. Отдельно от `SENDING` потому, что «шлём
 * прямо сейчас» и «сети нет вовсе» — разные вещи, и переживает рестарт (в
 * отличие от `WAITING`).
 */
/**
 * Состояние отправленного сообщения.
 *
 * `STORED_ON_NODE` (UI-STORED-ON-NODE-GLYPH) — конверт принят
 * propagation-узлом, но адресат его ещё НЕ забрал. Это отдельное состояние, а
 * не оттенок «в пути»: Rust различал его с самого начала, а Kotlin сводил к
 * `SENDING`, и пользователь не мог отличить «письмо в очереди у меня» от
 * «письмо уже на узле и ждёт адресата».
 */
enum class MsgStatus { SENDING, WAITING, AWAITING_TRANSPORT, STORED_ON_NODE, DELIVERED, FAILED, LOCAL }

/**
 * Одно сообщение чата (in-memory, Phase 4e — не персистится между запусками).
 * `@Immutable` — гарантирует Compose стабильность элемента списка (skip
 * recomposition при неизменном instance), контрактно: все поля val/stable.
 */
@Immutable
data class ChatMsg(
    val id: String,
    val mine: Boolean,
    val text: String,
    val timeMs: Long,
    val sendId: String? = null,
    val status: MsgStatus = MsgStatus.SENDING,
    val verified: Boolean = true,
    // MSGR-REPLY R3+persist: цитата-снимок (self-contained, не reply-to-id).
    // Persisted: history-backfill восстанавливает из messages.db v7
    // (HistoryItem.reply_quote → ChatMsg.replyQuote).
    val replyQuote: String? = null,
    // MSGR-ATTACH R4c: изображение-вложение (P1). `imageType` —
    // "png"/"jpg"/"webp" (LXMF FIELD_IMAGE). Persisted (messages.db v17):
    // history() отдаёт `imageType`/`imageSize`, сами байты — лениво.
    val imageBytes: ByteArray? = null,
    val imageType: String? = null,
    // MSGR-FILE R4d (P2): произвольный файл (LXMF FIELD_FILE_
    // ATTACHMENTS 0x05). `fileName` = имя; `fileBytes` = контент.
    // Persisted так же, как картинка. UX берёт один файл за раз; wire
    // поддерживает список (R4b-wire).
    val fileName: String? = null,
    val fileBytes: ByteArray? = null,
    // PROD-ANDROID-ATTACH-RAM: размер вложения в байтах (без самих байт).
    // history() даёт size, а байты НЕ грузит — Bubble рисует placeholder/чип
    // по size и лениво подтягивает байты через NodeViewModel.loadAttachment
    // (OOM-fix: байты ≤500 строк больше не висят в messages StateFlow).
    // live-rx/send по-прежнему несут imageBytes/fileBytes (недавние, bounded).
    val imageSize: Int? = null,
    val fileSize: Int? = null,
    // MSGR-READ (v8): wall-clock момент применения read-receipt'а
    // (outbox.read_at_ms). `null` ⇒ ✓✓ серая «доставлено». Не-`null` ⇒
    // ✓✓ blue «прочитано». Inbox-сообщения всегда null (не показывают
    // receipt на стороне получателя).
    val readAtMs: Long? = null,
    // MSGR-REACT (v9): sender-set LXMF wire-timestamp — identifier для
    // wire-реакций. NodeViewModel.react передаёт это в send_reaction как
    // target_ts. `null` = legacy/pre-v8 строка (long-press → React
    // отключён, нечем targetnut'ь).
    val lxmfTimestampF64: Double? = null,
    // MSGR-REACT (v9): emoji реакции текущего устройства. `null` =
    // не реагировал/снял. Bubble рисует chip под текстом.
    val reactionMineEmoji: String? = null,
    // MSGR-REACT (v9): emoji реакции peer'а. `null` = peer не реагировал.
    val reactionTheirsEmoji: String? = null,
    // MSGR-EDITDEL (v12): новый text после редактирования (если было).
    // UI рисует editContent в Bubble + лейбл «(ред.)». `null` ⇒ оригинал.
    val editContent: String? = null,
    val editAtMs: Long? = null,
    // MSGR-EDITDEL (v12): `!= null` ⇒ автор удалил; Bubble placeholder.
    val deletedAtMs: Long? = null,
    // MSGR-ATTACH-progress receiver-bar: `!= null` ⇒ это inbound сообщение
    // пришло через Resource-over-Link (крупное вложение). Совпадает с
    // `NodeEvent::ResourceReceiveProgress.rhash_hex` → ChatScreen берёт
    // `ui.receiveProgress[msg.rhashHex]` для прогресс-бара на не-mine
    // bubble. Transient (в отличие от replyQuote/imageType): осмыслен только
    // пока идёт приём, в history не восстанавливается.
    val rhashHex: String? = null,
    // UX-D-3 (2026-05-28): пакет шёл через ретрансляторы (transport hops > 0).
    // Bubble рисует мелкую «↔↔» иконку рядом с timestamp. Source —
    // NodeEvent::LxmfReceived.viaRelay (FFI mirror). Transient как rhashHex.
    val viaRelay: Boolean = false,
    // SCRSEC-2 M3: сервис-строка (не bubble) — напр. «N сделал скриншот».
    // Рендерится центрированной серой строкой; `mine`/`status` неприменимы.
    // Transient (in-memory, как остальной chat-state до persist-carry).
    val system: Boolean = false,
)

/** Превью чата для списка. */
@Immutable
data class ChatPreview(
    val peerHashHex: String,
    val name: String,
    val lastText: String,
    val lastMs: Long,
    val unread: Int,
)
