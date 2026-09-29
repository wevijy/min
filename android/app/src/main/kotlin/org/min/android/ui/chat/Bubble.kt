// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.AttachmentBlob
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews

/**
 * Пузырь сообщения (Min.html Bubble, Variant A): асимметричные углы, статус.
 * MSGR-EPHEMERAL E3: при `ephemeral` (per-chat TTL включён, E1b-UI) —
 * субтильная честная метка-часы (НЕ live-countdown: тикающий таймер
 * подразумевал бы enforced-точность, которой фича лишена — получатель
 * может не удалить; honest-scope мандат). Метка = «в этом чате
 * сообщения исчезают», не per-message гарантия.
 */
// MSGR-REPLY R3: long-press → меню «Ответить» (onReply); при
// msg.replyQuote != null — quoted-блок над текстом (Telegram-стиль,
// левый акцент-бордюр, ellipsize). Цитата уже ≤120 char (single-cap).
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun Bubble(
    msg: ChatMsg,
    ephemeral: Boolean = false,
    // IFACE-BACKING: показывать ли read-state (синяя ✓✓ прочтения). При false
    // прочитанное визуально не отличается от доставленного.
    showRead: Boolean = true,
    // IFACE-BACKING: подробные статусы доставки. true = цветовое различие
    // SENDING/DELIVERED/READ; false (минимально) = нейтральная галочка
    // (FAILED всё равно красным — потерю нельзя скрывать).
    deliveryDetailed: Boolean = true,
    // MSGR-ATTACH-progress: sender-side прогресс отправки крупного
    // вложения (Resource-over-Link) `[0.0..1.0]`. `null` = не показывать.
    // ChatScreen передаёт `ui.sendProgress[msg.sendId]`.
    progress: Float? = null,
    onRetry: (() -> Unit)? = null,
    onReply: (() -> Unit)? = null,
    // MSGR-REACT (v9): callback с выбранным emoji (`""` = снять
    // mine-реакцию). `null` ⇒ menu-item скрыт (msg.lxmfTimestampF64 ==
    // null, legacy/pre-v8 — нечем target'нуть wire).
    onReact: ((String) -> Unit)? = null,
    // MSGR-EDITDEL B5: callback на «Изменить» — открыть EditDialog
    // с текущим текстом. `null` ⇒ item скрыт (показываем только для
    // own messages с lxmf_timestamp_f64).
    onEdit: (() -> Unit)? = null,
    // MSGR-EDITDEL B5: callback на «Удалить» (после confirm).
    onDelete: (() -> Unit)? = null,
    // Единица 12: «Сохранить в избранное» — положить текст этой строки
    // заметкой себе. `null` ⇒ item скрыт (в самом «Избранном» сохранять
    // заметку в себя же бессмысленно, и там же `onDelete` — уже локальный).
    onSave: (() -> Unit)? = null,
    // PROD-ANDROID-ATTACH-RAM: ленивый загрузчик байт вложения этой строки
    // (ChatScreen биндит к nodeVm.loadAttachment(peer, mine, lxmfTs)).
    // `null` ⇒ нет ленивого пути (legacy/нет lxmfTs) — рендерим только
    // live-байты msg.imageBytes/fileBytes. Bubble зовёт его из produceState
    // ТОЛЬКО когда у строки есть вложение, но байт нет (history) ⇒ off-screen
    // бабблы байт не держат (OOM-fix).
    loadAttachment: (suspend () -> AttachmentBlob?)? = null,
) {
    val mine = msg.mine
    val canRetry = mine && msg.status == MsgStatus.FAILED && onRetry != null
    val hasMenu = canRetry || onReply != null || onReact != null
        || onEdit != null || onDelete != null
    var menuOpen by remember { mutableStateOf(false) }
    // Зависит только от `mine` — мемоизируем (Bubble recompose'ится на каждое
    // изменение status/time в списке; без remember — лишняя аллокация на пузырь).
    val shape = remember(mine) {
        RoundedCornerShape(
            topStart = 16.dp,
            topEnd = 16.dp,
            bottomEnd = if (mine) 6.dp else 16.dp,
            bottomStart = if (mine) 16.dp else 6.dp,
        )
    }
    val bg = if (mine) MaterialTheme.minColors.bubbleMe else MaterialTheme.minColors.bubbleThem
    val time = remember(msg.timeMs) { hhmm(msg.timeMs) }
    val quotedDesc = stringResource(R.string.chat_reply_quoted)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 1.dp),
        horizontalArrangement = if (mine) Arrangement.End else Arrangement.Start,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth(0.78f)
                .background(bg, shape)
                // Retry lives in the menu, not on a bare tap: a tap on a
                // failed message opens the menu so the action is still one
                // tap away, and nothing resends by accident.
                .combinedClickable(
                    enabled = hasMenu,
                    onLongClick = { menuOpen = true },
                    onClick = { if (canRetry) menuOpen = true },
                )
                .padding(start = 10.dp, end = 10.dp, top = 6.dp, bottom = 4.dp),
        ) {
            Column(
                modifier = Modifier.padding(end = if (mine) 44.dp else 30.dp, bottom = 10.dp),
            ) {
                msg.replyQuote?.let { quote ->
                    Row(
                        modifier = Modifier
                            .padding(bottom = 4.dp)
                            .height(IntrinsicSize.Min),
                    ) {
                        Box(
                            modifier = Modifier
                                .width(3.dp)
                                .fillMaxHeight()
                                .background(
                                    MaterialTheme.colorScheme.primary,
                                    RoundedCornerShape(2.dp),
                                )
                                .semantics { contentDescription = quotedDesc },
                        )
                        Text(
                            text = quote,
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(start = 8.dp),
                        )
                    }
                }
                // MSGR-ATTACH R4c (P1) + PROD-ANDROID-ATTACH-RAM: изображение.
                // Байты — из live-rx/send (msg.imageBytes) ИЛИ лениво из истории
                // (msg.imageType set, байт нет → produceState грузит off-Main,
                // off-screen бабблы байт/битмап не держат — OOM-fix). Decode
                // keyed by msg.id (пере-decode только при смене пузыря/прихода).
                if (msg.imageBytes != null || msg.imageType != null) {
                    // См. LINT-APP-GATE-8-ERRORS: правило `ProduceStateDoesNotAssignValue`
                    // не понимает перегрузку `produceState` с ключами — сужено пятью
                    // руками (без ключа не падает, с ключом падает при любом типе и
                    // любой форме вызова). Ключ обязателен по существу: пере-decode
                    // при смене пузыря. Глушим правило, а не выкидываем ключ.
                    @Suppress("ProduceStateDoesNotAssignValue")
                    val imgBytes: ByteArray? = if (msg.imageBytes != null) {
                        msg.imageBytes
                    } else {
                        produceState<ByteArray?>(initialValue = null, key1 = msg.id) {
                            value = loadAttachment?.invoke()?.imageBytes
                        }.value
                    }
                    // Decode off the composition thread (Dispatchers.Default) —
                    // BitmapFactory на больших образах блокировал кадр (PROD-POLISH).
                    @Suppress("ProduceStateDoesNotAssignValue")
                    val bmp = produceState<ImageBitmap?>(
                        initialValue = null,
                        key1 = msg.id,
                        key2 = imgBytes != null,
                    ) {
                        value = imgBytes?.let { bytes ->
                            withContext(Dispatchers.Default) {
                                runCatching {
                                    // `INBOUND-IMAGE-DECODE-NO-PIXEL-CAP`: байты
                                    // пришли по сети; без Options аллокация шла
                                    // от размеров из заголовка.
                                    org.min.android.ImageAttachment
                                        .decodeInbound(bytes)
                                        ?.asImageBitmap()
                                }.getOrNull()
                            }
                        }
                    }.value
                    if (bmp != null) {
                        Image(
                            bitmap = bmp,
                            contentDescription = stringResource(R.string.chat_image_attachment),
                            contentScale = ContentScale.Fit,
                            modifier = Modifier
                                .padding(bottom = if (msg.text.isBlank()) 0.dp else 6.dp)
                                .heightIn(max = 240.dp)
                                .clip(RoundedCornerShape(12.dp)),
                        )
                    }
                }
                // MSGR-FILE R4d (P2): file-chip (icon + имя + размер).
                // MSGR-VOICE: для .m4a/.opus/.ogg расширений — chip-плеер
                // вместо обычного file-chip'а (одна кнопка ▶/⏸).
                msg.fileName?.let { fname ->
                    val isVoice = fname.endsWith(".m4a", true)
                        || fname.endsWith(".opus", true)
                        || fname.endsWith(".ogg", true)
                    // PROD-ANDROID-ATTACH-RAM: размер из live-байт ИЛИ msg.fileSize
                    // (history — без чтения blob). Voice грузит байты лениво
                    // (produceState, только on-screen); обычный file-chip байты
                    // НЕ грузит вовсе (показывает имя+размер).
                    val kb = (((msg.fileBytes?.size ?: msg.fileSize) ?: 0) + 1023) / 1024
                    @Suppress("ProduceStateDoesNotAssignValue")
                    val voiceBytes: ByteArray? = when {
                        !isVoice -> null
                        msg.fileBytes != null -> msg.fileBytes
                        else -> produceState<ByteArray?>(initialValue = null, key1 = msg.id) {
                            value = loadAttachment?.invoke()?.fileBytes
                        }.value
                    }
                    if (isVoice && voiceBytes != null) {
                        // TODO autoplay: gate playback on InterfaceStore.autoplayNotes
                        // when a voice/video-note auto-play trigger exists (chip is
                        // tap-to-play only today — pref persisted, no trigger to gate).
                        VoicePlayerChip(
                            filename = fname,
                            bytes = voiceBytes,
                            sizeKb = kb,
                            modifier = Modifier.padding(
                                bottom = if (msg.text.isBlank()) 0.dp else 6.dp,
                            ),
                        )
                    } else {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .padding(bottom = if (msg.text.isBlank()) 0.dp else 6.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(MaterialTheme.minColors.surface2)
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                        ) {
                            Icon(
                                MinIcons.Paperclip,
                                null,
                                tint = MaterialTheme.minColors.text2,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = "$fname  ·  $kb KB",
                                color = MaterialTheme.colorScheme.onSurface,
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(start = 8.dp),
                            )
                        }
                    }
                }
                // MSGR-EDITDEL (v12): deleted → placeholder (priority over
                // text + editContent); edited → editContent + лейбл; иначе
                // оригинал. Original `content` сохраняется в БД до tombstone.
                if (msg.deletedAtMs != null) {
                    Text(
                        text = stringResource(R.string.chat_msg_deleted),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyLarge.copy(
                            fontStyle = androidx.compose.ui.text.font.FontStyle.Italic,
                        ),
                    )
                } else {
                    val displayed = msg.editContent ?: msg.text
                    if (displayed.isNotBlank()) {
                        Text(
                            text = displayed,
                            color = if (mine) {
                                MaterialTheme.minColors.bubbleMeInk
                            } else {
                                MaterialTheme.colorScheme.onSurface
                            },
                            style = MaterialTheme.typography.bodyLarge,
                        )
                    }
                    if (msg.editContent != null) {
                        Text(
                            text = stringResource(R.string.chat_msg_edited),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(top = 2.dp),
                        )
                    }
                }
                // MSGR-ATTACH-progress: видим только пока progress в (0..1).
                // sender-side: `mine && progress` (передаётся как
                // `ui.sendProgress[msg.sendId]`). receiver-side: `!mine &&
                // progress` (передаётся как `ui.receiveProgress[msg.rhashHex]`,
                // mapping msg.rhashHex= ev.resourceRhashHex). Цвет одинаков —
                // одна и та же визуальная семантика «загрузка крупного
                // вложения», просто симметрично с двух сторон.
                if (progress != null && progress in 0f..1f) {
                    androidx.compose.material3.LinearProgressIndicator(
                        progress = { progress },
                        color = MaterialTheme.minColors.ok,
                        trackColor = MaterialTheme.minColors.surface2,
                        modifier = Modifier
                            .padding(top = 6.dp)
                            .fillMaxWidth()
                            .height(3.dp),
                    )
                }
            }
            Row(
                modifier = Modifier.align(Alignment.BottomEnd),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (!mine && !msg.verified) {
                    Text(
                        "⚠",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
                if (ephemeral) {
                    Icon(
                        MinIcons.Clock,
                        contentDescription = stringResource(R.string.chat_ephemeral_badge),
                        tint = MaterialTheme.minColors.text2,
                        modifier = Modifier.size(11.dp),
                    )
                }
                if (msg.viaRelay) {
                    Icon(
                        MinIcons.ViaRelay,
                        contentDescription = stringResource(R.string.chat_via_relay),
                        tint = MaterialTheme.minColors.text2,
                        modifier = Modifier.size(11.dp),
                    )
                }
                Text(
                    time,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelSmall,
                )
                // Единица 12: у заметки «Избранного» состояния доставки не
                // существует — весь ряд значков для неё выключен целиком.
                if (mine && msg.status != MsgStatus.LOCAL) {
                    // MSGR-DELIVERY: четыре различимых состояния вместо одной
                    // галочки, менявшей только оттенок (серый/зелёный/синий
                    // «чек» пользователь читал как один и тот же значок):
                    //   ⏳ в пути · ✓ доставлено · ✓✓ прочитано · ⚠ не доставлено.
                    // «Доставлено» приходит подтверждением от устройства
                    // адресата (min:ack), «в пути» держится, пока сообщение
                    // лежит в очереди — в том числе когда собеседник офлайн.
                    // MSGR-READ + IFACE-BACKING: ✓✓ показываем только при
                    // showRead; минимальный режим (!deliveryDetailed) гасит
                    // зелёное «доставлено» в нейтральное.
                    val read = showRead && msg.readAtMs != null
                    val icon = when {
                        msg.status == MsgStatus.FAILED -> MinIcons.Warning
                        msg.status == MsgStatus.WAITING -> MinIcons.PeerAway
                        // SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: «ждёт сети».
                        // Глиф — тот же Wi-Fi, что и в переключателях
                        // транспорта: пузырь показывает ровно ту вещь, которую
                        // пользователю нужно включить, чтобы письмо уехало.
                        msg.status == MsgStatus.AWAITING_TRANSPORT -> MinIcons.Wifi
                        // UI-STORED-ON-NODE-GLYPH: конверт на узле, адресат
                        // не забрал. Глиф ретрансляции — он и означает «идёт
                        // через посредника», а не «лежит у меня».
                        msg.status == MsgStatus.STORED_ON_NODE -> MinIcons.ViaRelay
                        msg.status == MsgStatus.SENDING -> MinIcons.Clock
                        read -> MinIcons.Check2
                        else -> MinIcons.Check1
                    }
                    val c = when {
                        msg.status == MsgStatus.FAILED -> MaterialTheme.colorScheme.error
                        // `WAITING` — не ошибка: письмо живо и уедет само.
                        // Тот же нейтральный оттенок, что у «в пути»; вся
                        // разница несётся глифом.
                        msg.status == MsgStatus.WAITING -> MaterialTheme.minColors.text2
                        // Тоже не ошибка: письмо цело и уедет, когда включат
                        // транспорт. Нейтральный оттенок, разница — в глифе.
                        msg.status == MsgStatus.AWAITING_TRANSPORT ->
                            MaterialTheme.minColors.text2
                        // Не ошибка и не доставка: письмо на полпути.
                        msg.status == MsgStatus.STORED_ON_NODE ->
                            MaterialTheme.minColors.text2
                        msg.status == MsgStatus.SENDING -> MaterialTheme.minColors.text2
                        read -> MaterialTheme.colorScheme.primary
                        deliveryDetailed -> MaterialTheme.minColors.ok
                        else -> MaterialTheme.minColors.text2
                    }
                    val desc = when {
                        msg.status == MsgStatus.FAILED ->
                            stringResource(R.string.msg_status_failed)
                        msg.status == MsgStatus.WAITING ->
                            stringResource(R.string.msg_status_waiting)
                        msg.status == MsgStatus.AWAITING_TRANSPORT ->
                            stringResource(R.string.msg_status_awaiting_transport)
                        msg.status == MsgStatus.STORED_ON_NODE ->
                            stringResource(R.string.msg_status_stored_on_node)
                        msg.status == MsgStatus.SENDING ->
                            stringResource(R.string.msg_status_pending)
                        read -> stringResource(R.string.msg_status_read)
                        else -> stringResource(R.string.msg_status_delivered)
                    }
                    // «Не доставлено» подписываем словами: одного значка мало,
                    // чтобы понять, что сообщение не дошло и его можно
                    // отправить снова из меню. Остальные состояния остаются значком (подпись у
                    // каждого сообщения была бы шумом) — их читает screen
                    // reader через contentDescription.
                    if (msg.status == MsgStatus.FAILED) {
                        Text(
                            desc,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
                    Icon(
                        icon,
                        contentDescription = desc,
                        tint = c,
                        modifier = Modifier.size(13.dp),
                    )
                }
            }
            DropdownMenu(
                expanded = menuOpen,
                onDismissRequest = { menuOpen = false },
            ) {
                if (canRetry) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.chat_retry)) },
                        onClick = {
                            menuOpen = false
                            onRetry?.invoke()
                        },
                    )
                }
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_reply)) },
                    onClick = {
                        menuOpen = false
                        onReply?.invoke()
                    },
                )
                // MSGR-EDITDEL B5: Edit/Delete только для own messages с
                // лежачим в БД (deletedAtMs == null), у которых есть wire-ts.
                if (onEdit != null && msg.deletedAtMs == null) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.chat_edit)) },
                        onClick = {
                            menuOpen = false
                            onEdit.invoke()
                        },
                    )
                }
                if (onSave != null) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.saved_save_message)) },
                        onClick = {
                            menuOpen = false
                            onSave.invoke()
                        },
                    )
                }
                if (onDelete != null && msg.deletedAtMs == null) {
                    DropdownMenuItem(
                        text = {
                            Text(
                                stringResource(R.string.chat_delete),
                                color = MaterialTheme.colorScheme.error,
                            )
                        },
                        onClick = {
                            menuOpen = false
                            onDelete.invoke()
                        },
                    )
                }
                // MSGR-REACT (v9): emoji-picker как inline row из 8
                // Telegram-default emoji. msg.lxmfTimestampF64==null
                // (legacy/pre-v8) ⇒ onReact==null ⇒ скрываем item.
                if (onReact != null && msg.lxmfTimestampF64 != null) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        for (e in REACT_EMOJI_SET) {
                            Text(
                                e,
                                style = MaterialTheme.typography.titleLarge,
                                modifier = Modifier
                                    .combinedClickable(
                                        onClick = {
                                            menuOpen = false
                                            // Toggle: тапнул тот же emoji
                                            // что моя текущая реакция ⇒ unreact.
                                            val next =
                                                if (msg.reactionMineEmoji == e) "" else e
                                            onReact(next)
                                        },
                                    )
                                    .padding(4.dp),
                            )
                        }
                    }
                }
            }
            // MSGR-REACT (v9): chip-блок с реакциями (mine + theirs),
            // под бабблом, ниже status-row. Видим если хотя бы один
            // slot не null. Mine — primary tint, theirs — surface tint.
            val mine = msg.reactionMineEmoji
            val theirs = msg.reactionTheirsEmoji
            if (mine != null || theirs != null) {
                Row(
                    modifier = Modifier
                        .align(Alignment.BottomStart)
                        .padding(top = 2.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    mine?.let { ReactionChip(it, isMine = true) }
                    theirs?.let { ReactionChip(it, isMine = false) }
                }
            }
        }
    }
}

/** MSGR-REACT: маленький chip с emoji. Mine = акцент-tint (primary),
 *  theirs = surface-tint. Плоский — не cluttered. */
@Composable
private fun ReactionChip(emoji: String, isMine: Boolean) {
    val bg = if (isMine) {
        MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)
    } else {
        MaterialTheme.minColors.surface2
    }
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(10.dp))
            .background(bg)
            .padding(horizontal = 6.dp, vertical = 2.dp),
    ) {
        Text(emoji, style = MaterialTheme.typography.labelSmall)
    }
}

private val REACT_EMOJI_SET =
    listOf("👍", "❤️", "😂", "😮",
           "😢", "👏", "🔥", "💯")

private fun hhmm(ms: Long): String {
    val d = java.util.Date(ms)
    return java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault()).format(d)
}

// Fixed timestamp: 2026-09-29 12:34 UTC, so screenshots do not drift with the clock.
private const val PREVIEW_TIME_MS = 1_790_685_240_000L

@MinPreviews
@Composable
private fun BubbleConversationPreview() {
    MinPreviewSurface {
        Column(
            modifier = Modifier.padding(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Bubble(ChatMsg("1", mine = false, text = "Привет! Ты рядом?", timeMs = PREVIEW_TIME_MS))
            Bubble(
                ChatMsg(
                    "2",
                    mine = true,
                    text = "Да, в соседнем подъезде. Сообщение дойдёт даже без интернета — через соседние телефоны.",
                    timeMs = PREVIEW_TIME_MS,
                    status = MsgStatus.DELIVERED,
                ),
            )
            Bubble(
                ChatMsg(
                    "3",
                    mine = true,
                    text = "Ок",
                    timeMs = PREVIEW_TIME_MS,
                    status = MsgStatus.SENDING,
                    replyQuote = "Привет! Ты рядом?",
                ),
            )
        }
    }
}

@MinPreviews
@Composable
private fun BubbleFailedPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.padding(8.dp)) {
            Bubble(
                ChatMsg("4", mine = true, text = "Не дошло", timeMs = PREVIEW_TIME_MS, status = MsgStatus.FAILED),
                onRetry = {},
            )
        }
    }
}
