// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.components.rememberClockTime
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
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.ChannelJoinState
import org.min.android.ChannelUri
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinShapes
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
    // TASK-246: this session's joins by invite, per channel address, and the
    // actions of the invite's button. `null` callbacks hide the button.
    channelJoins: Map<String, ChannelJoinState> = emptyMap(),
    onJoinChannel: ((link: String) -> Unit)? = null,
    onOpenChannel: ((channelHex: String) -> Unit)? = null,
) {
    val mine = msg.mine
    val canRetry = mine && msg.status == MsgStatus.FAILED && onRetry != null
    val hasMenu = canRetry || onReply != null || onReact != null
        || onEdit != null || onDelete != null
    var menuOpen by remember { mutableStateOf(false) }
    val shape = if (mine) MinShapes.bubbleMine else MinShapes.bubbleTheirs
    val bg = if (mine) MaterialTheme.minColors.bubbleMe else MaterialTheme.minColors.bubbleThem
    // TASK-190: secondary text on the mine bubble takes its own ink (AA there).
    val meta = if (mine) MaterialTheme.minColors.bubbleMeMeta else MaterialTheme.minColors.text2
    val time = rememberClockTime(msg.timeMs)
    val quotedDesc = stringResource(R.string.chat_reply_quoted)
    val actionsLabel = stringResource(R.string.chat_msg_actions)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 1.dp),
        horizontalArrangement = if (mine) Arrangement.End else Arrangement.Start,
    ) {
        Column(
            modifier = Modifier
                // TASK-190: as wide as the content, up to 78 % — not always 78 %.
                // IntrinsicSize.Max lets the full-width status line follow the
                // widest content instead of stretching the bubble to the cap.
                .fillMaxWidth(0.78f)
                .wrapContentWidth(if (mine) Alignment.End else Alignment.Start)
                .width(IntrinsicSize.Max)
                .background(bg, shape)
                // Retry lives in the menu, not on a bare tap: a tap on a
                // failed message opens the menu so the action is still one
                // tap away, and nothing resends by accident.
                // TASK-190: any tap opens the menu (as in Telegram), so the
                // tap TalkBack announces is never a no-op, and both gestures
                // are named.
                .combinedClickable(
                    enabled = hasMenu,
                    onClickLabel = actionsLabel,
                    onLongClickLabel = actionsLabel,
                    onLongClick = { menuOpen = true },
                    onClick = { menuOpen = true },
                )
                .padding(start = 10.dp, end = 10.dp, top = 6.dp, bottom = 4.dp),
        ) {
            Column {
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
                                    MinShapes.bar,
                                )
                                .semantics { contentDescription = quotedDesc },
                        )
                        Text(
                            text = quote,
                            color = meta,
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
                                .clip(MinShapes.media),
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
                    val size = humanSize(LocalContext.current, ((msg.fileBytes?.size ?: msg.fileSize) ?: 0).toLong())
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
                            size = size,
                            modifier = Modifier.padding(
                                bottom = if (msg.text.isBlank()) 0.dp else 6.dp,
                            ),
                        )
                    } else {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .padding(bottom = if (msg.text.isBlank()) 0.dp else 6.dp)
                                .clip(MinShapes.inBubbleChip)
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
                                text = "$fname  ·  $size",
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
                        color = meta,
                        style = MaterialTheme.typography.bodyLarge.copy(
                            fontStyle = androidx.compose.ui.text.font.FontStyle.Italic,
                        ),
                    )
                } else {
                    val displayed = msg.editContent ?: msg.text
                    if (displayed.isNotBlank()) {
                        BubbleText(displayed, mine, channelJoins, onJoinChannel, onOpenChannel)
                    }
                    if (msg.editContent != null) {
                        Text(
                            text = stringResource(R.string.chat_msg_edited),
                            color = meta,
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
            // TASK-190: status and reactions get their own line under the
            // content instead of a reserved corner the text still ran into.
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 2.dp),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BubbleReactions(msg, Modifier.weight(1f))
                BubbleStatus(msg, ephemeral, time, showRead, deliveryDetailed)
            }
            // TASK-182 п. 7: actions live in a bottom sheet (MessageActionSheet).
            if (menuOpen) {
                MessageActionSheet(
                    msg = msg,
                    canRetry = canRetry,
                    onDismiss = { menuOpen = false },
                    onRetry = onRetry,
                    onReply = onReply,
                    onReact = onReact,
                    onEdit = onEdit,
                    onDelete = onDelete,
                    onSave = onSave,
                )
            }
        }
    }
}

/** Time, badges and delivery state of a bubble. */
@Composable
private fun BubbleStatus(
    msg: ChatMsg,
    ephemeral: Boolean,
    time: String,
    showRead: Boolean,
    deliveryDetailed: Boolean,
) {
    val mine = msg.mine
    val meta = if (mine) MaterialTheme.minColors.bubbleMeMeta else MaterialTheme.minColors.text2
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        if (!mine && !msg.verified) {
            // TASK-190: named, so TalkBack says what the sign warns of.
            val unverified = stringResource(R.string.chat_unverified)
            Text(
                "⚠",
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier.clearAndSetSemantics { contentDescription = unverified },
            )
        }
        if (ephemeral) {
            Icon(
                MinIcons.Clock,
                contentDescription = stringResource(R.string.chat_ephemeral_badge),
                tint = meta,
                modifier = Modifier.size(11.dp),
            )
        }
        if (msg.viaRelay) {
            Icon(
                MinIcons.ViaRelay,
                contentDescription = stringResource(R.string.chat_via_relay),
                tint = meta,
                modifier = Modifier.size(11.dp),
            )
        }
        Text(
            time,
            color = meta,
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
                msg.status == MsgStatus.WAITING -> meta
                // Тоже не ошибка: письмо цело и уедет, когда включат
                // транспорт. Нейтральный оттенок, разница — в глифе.
                msg.status == MsgStatus.AWAITING_TRANSPORT ->
                    meta
                // Не ошибка и не доставка: письмо на полпути.
                msg.status == MsgStatus.STORED_ON_NODE ->
                    meta
                msg.status == MsgStatus.SENDING -> meta
                read -> MaterialTheme.colorScheme.primary
                deliveryDetailed -> MaterialTheme.minColors.okInk
                else -> meta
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
}

/**
 * MSGR-REACT (v9): reaction chips (mine + theirs) in the bubble's bottom
 * line, left of the status. Shown if at least one slot is set. Mine —
 * primary tint, theirs — surface tint.
 */
/**
 * The text of a message; a channel invite (TASK-246) shows as a label and a
 * join button instead of a few kilobytes of hex.
 */
@Composable
private fun BubbleText(
    text: String,
    mine: Boolean,
    channelJoins: Map<String, ChannelJoinState>,
    onJoinChannel: ((link: String) -> Unit)?,
    onOpenChannel: ((channelHex: String) -> Unit)?,
) {
    val ink = if (mine) MaterialTheme.minColors.bubbleMeInk else MaterialTheme.colorScheme.onSurface
    val invite = remember(text) { ChannelUri.parse(text)?.takeIf { it.inviteHex != null } }
    if (invite == null) {
        Text(text = text, color = ink, style = MaterialTheme.typography.bodyLarge)
        return
    }
    val channelJoin = channelJoins[invite.channelHex]
    Column {
        Text(
            text = stringResource(R.string.channel_invite_msg),
            color = ink,
            style = MaterialTheme.typography.bodyLarge,
        )
        Text(
            text = invite.channelHex.take(16),
            color = ink,
            style = MaterialTheme.typography.labelSmall,
        )
        if (mine) return@Column
        if (channelJoin == ChannelJoinState.FAILED) {
            Text(
                text = stringResource(R.string.channel_invite_failed),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        when {
            channelJoin == ChannelJoinState.JOINED && onOpenChannel != null ->
                TextButton(
                    onClick = { onOpenChannel(invite.channelHex) },
                    modifier = Modifier.testTag(BubbleTags.CHANNEL_OPEN),
                ) { Text(stringResource(R.string.channel_invite_open)) }
            onJoinChannel != null ->
                TextButton(
                    onClick = { onJoinChannel(text) },
                    enabled = channelJoin != ChannelJoinState.JOINING,
                    modifier = Modifier.testTag(BubbleTags.CHANNEL_JOIN),
                ) {
                    Text(
                        stringResource(
                            if (channelJoin == ChannelJoinState.JOINING) {
                                R.string.channel_invite_joining
                            } else {
                                R.string.channel_invite_join
                            },
                        ),
                    )
                }
        }
    }
}

/** Test tags of the bubble (emulator smoke). */
object BubbleTags {
    const val CHANNEL_JOIN = "bubble_channel_join"
    const val CHANNEL_OPEN = "bubble_channel_open"
}

@Composable
private fun BubbleReactions(msg: ChatMsg, modifier: Modifier = Modifier) {
    val mine = msg.reactionMineEmoji
    val theirs = msg.reactionTheirsEmoji
    if (mine != null || theirs != null) {
        Row(
            modifier = modifier,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            mine?.let { ReactionChip(it, isMine = true) }
            theirs?.let { ReactionChip(it, isMine = false) }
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
            .clip(MinShapes.inBubbleChip)
            .background(bg)
            .padding(horizontal = 6.dp, vertical = 2.dp),
    ) {
        Text(emoji, style = MaterialTheme.typography.labelSmall)
    }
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
