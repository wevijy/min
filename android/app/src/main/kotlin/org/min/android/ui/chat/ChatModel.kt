package org.min.android.ui.chat

/** Статус исходящего сообщения (сводится из SendReceipt). */
enum class MsgStatus { SENDING, DELIVERED, FAILED }

/** Одно сообщение чата (in-memory, Phase 4e — не персистится между запусками). */
data class ChatMsg(
    val id: String,
    val mine: Boolean,
    val text: String,
    val timeMs: Long,
    val sendId: String? = null,
    val status: MsgStatus = MsgStatus.SENDING,
    val verified: Boolean = true,
)

/** Превью чата для списка. */
data class ChatPreview(
    val peerHashHex: String,
    val name: String,
    val lastText: String,
    val lastMs: Long,
    val unread: Int,
)
