// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.semantics.Role
import org.min.android.ui.components.rememberClockTime
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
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
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.rememberVectorPainter
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.channel.ChannelJoinState
import org.min.android.uri.ChannelUri
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.HapticOnTurn
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.rememberMinHaptics
import org.min.android.ui.theme.messageText
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.MinColors
import androidx.compose.material3.ColorScheme
import uniffi.min_ffi.AttachmentBlob
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.LongTextProvider
import androidx.compose.ui.tooling.preview.PreviewParameter

/**
 * Message bubble (Min.html Bubble, Variant A): asymmetric corners, status.
 * MSGR-EPHEMERAL E3: with `ephemeral` (per-chat TTL on, E1b-UI) —
 * a subtle, honest clock label (NOT a live countdown: a ticking timer
 * would imply enforced precision, which the feature does not have — the recipient
 * may not delete; honest-scope mandate). The label means "in this chat
 * messages disappear", not a per-message guarantee.
 */
// MSGR-REPLY R3: long press → the "Reply" menu (onReply); when
// msg.replyQuote != null — a quoted block above the text (Telegram style,
// a left accent border, ellipsize). The quote is already ≤120 chars (single cap).
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun Bubble(
    msg: ChatMsg,
    modifier: Modifier = Modifier,
    ephemeral: Boolean = false,
    // IFACE-BACKING: whether to show the read state (blue ✓✓ read receipts). When false
    // a read message looks visually the same as a delivered one.
    showRead: Boolean = true,
    // MSGR-ATTACH-progress: sender-side send progress of a large
    // attachment (Resource-over-Link) `[0.0..1.0]`. `null` = do not show.
    // ChatScreen passes `ui.sendProgress[msg.sendId]`.
    progress: Float? = null,
    onRetry: (() -> Unit)? = null,
    onReply: (() -> Unit)? = null,
    // MSGR-REACT (v9): callback with the chosen emoji (`""` = remove
    // the mine-reaction). `null` ⇒ the menu item is hidden (msg.lxmfTimestampF64 ==
    // null, legacy / pre-v8 — there is nothing to target on the wire).
    onReact: ((String) -> Unit)? = null,
    // MSGR-EDITDEL B5: callback for "Edit" — opens EditDialog
    // with the current text. `null` ⇒ the item is hidden (shown only for
    // own messages with lxmf_timestamp_f64).
    onEdit: (() -> Unit)? = null,
    // MSGR-EDITDEL B5: callback for "Delete"; the chat asks for confirmation
    // (TASK-417, `DeleteMessageDialog`).
    onDelete: (() -> Unit)? = null,
    // TASK-457: "Forward" — open the chat picker for this row (Favourites
    // first, then contacts). `null` ⇒ the item is hidden (FWD-POLICY, or
    // nothing to forward).
    onForward: (() -> Unit)? = null,
    onCopy: (() -> Unit)? = null,
    // PROD-ANDROID-ATTACH-RAM: lazy loader of this row's attachment bytes
    // (ChatScreen binds it to nodeVm.messaging.loadAttachment(peer, mine, lxmfTs)).
    // `null` ⇒ there is no lazy path (legacy / no lxmfTs) — we render only the
    // live bytes msg.imageBytes/fileBytes. Bubble calls it from produceState
    // ONLY when the row has an attachment but no bytes (history) ⇒ off-screen
    // bubbles do not hold bytes (OOM fix).
    loadAttachment: (suspend () -> AttachmentBlob?)? = null,
    // TASK-246: this session's joins by invite, per channel address, and the
    // actions of the invite's button. `null` callbacks hide the button.
    channelJoins: Map<String, ChannelJoinState> = emptyMap(),
    onJoinChannel: ((link: String) -> Unit)? = null,
    onOpenChannel: ((channelHex: String) -> Unit)? = null,
    // TASK-334: a file sent by reference draws itself ([FileRefChip]);
    // ChatScreen passes the chip when `msg.fileIdHex` is set.
    fileRef: (@Composable (Modifier) -> Unit)? = null,
    // TASK-415: the chat this bubble is in, named on the "now playing" bar.
    voiceChat: org.min.android.media.VoiceChat? = null,
    // TASK-426/446: a voice note not heard yet (`showsUnheardDot`).
    voiceUnheard: Boolean = false,
    // TASK-426: the peer's voice note started playing; `null` = nothing to report.
    onVoiceStarted: (() -> Unit)? = null,
    // TASK-665: the voices of this chat in the order they play.
    voiceQueue: ChatVoiceQueue? = null,
    // TASK-415: a tap on the picture opens it full screen with these bytes.
    onOpenImage: ((ByteArray) -> Unit)? = null,
    // TASK-433: the quote strip, taken from the target in this chat
    // (`quoteView`); by default the snippet the row carries.
    quote: QuoteView? = msg.replyQuote?.let(QuoteView::Text),
    // TASK-433: a tap on the quote scrolls to its target; `null` = the
    // target is not in the loaded window, the quote is not clickable.
    onQuoteClick: (() -> Unit)? = null,
    // TASK-658: lifts the bubble out of the dimmed chat while its menu is open.
    spotlight: MessageSpotlight? = null,
    // TASK-667: where the quote's thumbnail comes from; `null` = icons only.
    quoteThumbs: QuoteThumbs? = null,
    // TASK-691: this is the last of one's own still on its way; its status
    // says in words how long it waits ("Ждёт адресата · 2 ч"). TASK-711: or
    // the last of one's own not delivered; it says why, when the node named it.
    wordsShown: Boolean = false,
    // TASK-691: the peer "Message details" speaks of; `null` offers no details.
    detailsTo: String? = null,
) {
    val mine = msg.mine
    val canRetry = mine && msg.status == MsgStatus.FAILED && onRetry != null
    val hasMenu = canRetry || onReply != null || onReact != null
        || onEdit != null || onDelete != null || detailsTo != null
    var menuOpen by remember { mutableStateOf(false) }
    // TASK-658: a long press answers with a touch; a tap opens the same menu quietly.
    val haptics = rememberMinHaptics()
    val openMenu: () -> Unit = {
        menuOpen = true
        spotlight?.lift(msg.id)
    }
    val longPressMenu: () -> Unit = {
        haptics.play(MinHaptic.MessageMenu)
        openMenu()
    }
    val shape = if (mine) MinShapes.bubbleMine else MinShapes.bubbleTheirs
    val bg = if (mine) MaterialTheme.minColors.bubbleMe else MaterialTheme.minColors.bubbleThem
    // TASK-190: secondary text on the mine bubble takes its own ink (AA there).
    val meta = if (mine) MaterialTheme.minColors.bubbleMeMeta else MaterialTheme.minColors.text2
    val time = rememberClockTime(msg.timeMs)
    val quotedDesc = stringResource(R.string.chat_reply_quoted)
    val actionsLabel = stringResource(R.string.chat_msg_actions)
    // TASK-656: drag the bubble toward the start edge to reply; the menu keeps "Reply" for TalkBack.
    val replySwipe = rememberReplySwipe(onReply)
    val replyIcon = rememberVectorPainter(MinIcons.Reply)
    Row(
        modifier = modifier
            .replySwipe(
                replySwipe,
                replyIcon,
                MaterialTheme.minColors.text2,
                rtl = LocalLayoutDirection.current == LayoutDirection.Rtl,
            )
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s2),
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
                .liftable(spotlight, msg.id, shape)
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
                    hapticFeedbackEnabled = false,
                    onLongClick = longPressMenu,
                    onClick = openMenu,
                )
                .padding(start = MinSpacing.s12, end = MinSpacing.s12, top = MinSpacing.s8, bottom = MinSpacing.s4),
        ) {
            Column {
                quote?.let { BubbleQuote(it, meta, quotedDesc, onQuoteClick, quoteThumbs) }
                // MSGR-ATTACH R4c (P1) + PROD-ANDROID-ATTACH-RAM: image ([BubbleImage]).
                if (msg.imageBytes != null || msg.imageType != null) {
                    BubbleImage(msg, loadAttachment, onOpenImage, onLongPress = if (hasMenu) longPressMenu else null)
                }
                // MSGR-FILE R4d (P2): file chip (icon + name + size).
                // MSGR-VOICE: a voice note gets a chip player instead of the
                // usual file chip (a single ▶/⏸ button). TASK-332: by the
                // sender's mark, not the extension — an .m4a sent as a file
                // stays a file.
                // TASK-710: a picture file held long opens the menu, as an inline picture does.
                fileRef?.let { ref ->
                    CompositionLocalProvider(LocalBubbleHold provides if (hasMenu) longPressMenu else null) {
                        ref(Modifier.padding(bottom = if (msg.text.isBlank()) 0.dp else MinSpacing.s8))
                    }
                }
                msg.fileName?.takeIf { fileRef == null }?.let { fname ->
                    BubbleFile(msg, fname, loadAttachment, voiceChat, voiceUnheard, onVoiceStarted, voiceQueue)
                }
                // MSGR-EDITDEL (v12): edited → editContent + a label; otherwise
                // the original. A deleted message has no bubble (TASK-417).
                val displayed = msg.shownText()
                if (displayed.isNotBlank()) {
                    BubbleText(displayed, mine, channelJoins, onJoinChannel, onOpenChannel)
                } else {
                    BubbleNeedsNewerApp(msg, meta)
                }
                if (msg.editContent != null) {
                    Text(
                        text = stringResource(R.string.chat_msg_edited),
                        color = meta,
                        style = MaterialTheme.typography.labelSmall,
                        modifier = Modifier.padding(top = MinSpacing.s2).chatTag(ChatElement.EDITED),
                    )
                }
                // MSGR-ATTACH-progress: visible only while the progress is in (0..1).
                // sender side: `mine && progress` (passed as
                // `ui.sendProgress[msg.sendId]`). receiver-side: `!mine &&
                // progress` (passed as `ui.receiveProgress[msg.rhashHex]`,
                // mapping msg.rhashHex= ev.resourceRhashHex). The colour is the same —
                // one and the same visual semantics of "loading a large
                // attachment", just symmetric on both sides.
                if (progress != null && progress in 0f..1f) {
                    androidx.compose.material3.LinearProgressIndicator(
                        progress = { progress },
                        color = MaterialTheme.minColors.ok,
                        trackColor = MaterialTheme.minColors.surface2,
                        modifier = Modifier
                            .padding(top = MinSpacing.s8)
                            .fillMaxWidth()
                            .height(3.dp)
                            .chatTag(ChatElement.PROGRESS),
                    )
                }
            }
            // TASK-190: status and reactions get their own line under the
            // content instead of a reserved corner the text still ran into.
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = MinSpacing.s2),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BubbleReactions(msg, Modifier.weight(1f))
                BubbleStatus(msg, ephemeral, time, showRead, wordsShown)
            }
            // TASK-182 item 7: actions live in a bottom sheet (MessageActionSheet);
            // TASK-691: details open from it ([BubbleSheets]).
            BubbleSheets(
                msg = msg,
                menuOpen = menuOpen,
                onMenuClosed = {
                    menuOpen = false
                    spotlight?.drop()
                },
                canRetry = canRetry,
                showRead = showRead,
                detailsTo = detailsTo,
                onRetry = onRetry,
                onReply = onReply,
                onReact = onReact,
                onEdit = onEdit,
                onDelete = onDelete,
                onForward = onForward,
                onCopy = onCopy,
                chatDims = spotlight != null,
            )
        }
    }
}

/**
 * MSGR-ATTACH R4c (P1) + PROD-ANDROID-ATTACH-RAM: the picture of [msg].
 * Bytes come from live rx/send (msg.imageBytes) OR lazily from history
 * (msg.imageType set, no bytes → produceState loads off-Main; off-screen
 * bubbles do not hold bytes/bitmap — OOM fix). Decode keyed by msg.id.
 * Its own composable, out of [Bubble], for the register ceiling (TASK-658).
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun BubbleImage(
    msg: ChatMsg,
    loadAttachment: (suspend () -> AttachmentBlob?)?,
    onOpenImage: ((ByteArray) -> Unit)?,
    onLongPress: (() -> Unit)?,
) {
    // TASK-855: freed from "Data and storage" — say so, take no picture's place.
    if (msg.pictureFreed()) {
        BubbleFreed(msg, stringResource(R.string.chat_photo_freed))
        return
    }
    // See LINT-APP-GATE-8-ERRORS: the rule `ProduceStateDoesNotAssignValue`
    // does not understand the `produceState` overload with keys — narrowed by five
    // hand-rolled cases (without a key it does not fail; with a key it fails
    // for any type and any form of call).
    // The key is required in substance: re-decode
    // when the bubble changes. We silence the rule, rather than drop the key.
    @Suppress("ProduceStateDoesNotAssignValue")
    val loaded: LoadedBytes? = if (msg.imageBytes != null) {
        LoadedBytes(msg.imageBytes)
    } else {
        produceState<LoadedBytes?>(initialValue = null, key1 = msg.id) {
            value = LoadedBytes(loadAttachment?.invoke()?.imageBytes)
        }.value
    }
    val imgBytes = loaded?.bytes
    // Decode off the composition thread (Dispatchers.Default) —
    // BitmapFactory on large images blocked the frame (PROD-POLISH).
    // TASK-671: a GIF decodes as an animation ([decodeBubblePicture]).
    @Suppress("ProduceStateDoesNotAssignValue")
    val picture = produceState<BubblePicture?>(
        initialValue = null,
        key1 = msg.id,
        key2 = imgBytes != null,
    ) {
        value = imgBytes?.let { bytes ->
            withContext(Dispatchers.Default) {
                runCatching { decodeBubblePicture(bytes) }.getOrNull()
            }
        }
    }.value
    // TASK-672: the picture holds its place before it decodes — its size from
    // the header once the bytes are here, a 4:3 guess while they load — so the
    // rows below do not jump when it appears. Bytes that never came, or do
    // not read as a picture, take no place.
    val box = remember(imgBytes) { imgBytes?.let { org.min.android.media.ImageAttachment.inboundSize(it) } }
    val placeholderColor = MaterialTheme.minColors.surface2
    if (picture == null && box == null && loaded != null) return
    val modifier = Modifier
        .padding(bottom = if (msg.text.isBlank()) 0.dp else MinSpacing.s8)
        .heightIn(max = 240.dp)
        .clip(MinShapes.media)
        // TASK-415: a tap opens the picture; a long press is still the menu.
        .combinedClickable(
            enabled = onOpenImage != null && imgBytes != null,
            onClickLabel = stringResource(R.string.viewer_open),
            hapticFeedbackEnabled = false,
            onLongClick = onLongPress,
            onClick = { imgBytes?.let { onOpenImage?.invoke(it) } },
        )
    when (picture) {
        is BubblePicture.Moving -> BubbleGif(picture.drawable, modifier)
        is BubblePicture.Still -> Image(
            bitmap = picture.bitmap,
            contentDescription = stringResource(R.string.chat_image_attachment),
            contentScale = ContentScale.Fit,
            modifier = modifier,
        )
        null -> Image(
            painter = remember(box, placeholderColor) {
                PhotoPlaceholder(box?.let { Size(it.width.toFloat(), it.height.toFloat()) } ?: PHOTO_GUESS, placeholderColor)
            },
            contentDescription = null,
            contentScale = ContentScale.Fit,
            modifier = modifier,
        )
    }
}

/** TASK-672: a picture's bytes as loaded; [bytes] `null` = the load gave none. */
private class LoadedBytes(val bytes: ByteArray?)

/**
 * TASK-672: the place of a picture not decoded yet — the picture's own size
 * in px, so the same `Image` modifiers lay it out exactly as the picture.
 */
private class PhotoPlaceholder(size: Size, private val color: Color) : Painter() {
    override val intrinsicSize: Size = size

    override fun DrawScope.onDraw() {
        drawRect(color)
    }
}

/**
 * TASK-672: the size assumed while a history picture's bytes load: the long
 * edge pictures are sent at, 4:3 — most photos are.
 */
private val PHOTO_GUESS = Size(
    org.min.android.media.ImageAttachment.MAX_EDGE.toFloat(),
    org.min.android.media.ImageAttachment.MAX_EDGE * PHOTO_GUESS_RATIO,
)

private const val PHOTO_GUESS_RATIO = 0.75f

/**
 * MSGR-FILE R4d (P2) / MSGR-VOICE: the file chip of [msg] named [fname], or
 * the voice player for a voice note. Its own composable, out of [Bubble],
 * for the register ceiling (TASK-658).
 */
@Composable
private fun BubbleFile(
    msg: ChatMsg,
    fname: String,
    loadAttachment: (suspend () -> AttachmentBlob?)?,
    voiceChat: org.min.android.media.VoiceChat?,
    voiceUnheard: Boolean,
    onVoiceStarted: (() -> Unit)?,
    voiceQueue: ChatVoiceQueue?,
) {
    val isVoice = msg.voice
    // TASK-855: freed from "Data and storage": no player, no chip to open.
    if (msg.fileFreed()) {
        val line = if (isVoice) {
            stringResource(R.string.chat_voice_freed)
        } else {
            "$fname  ·  ${stringResource(R.string.file_gone)}"
        }
        BubbleFreed(msg, line)
        return
    }
    // PROD-ANDROID-ATTACH-RAM: size from the live bytes OR msg.fileSize
    // (history — without reading the blob). Voice loads bytes lazily
    // (on-screen only, VoiceAttachment); the usual file chip does NOT load
    // bytes at all (it shows the name and size).
    val size = humanSize(LocalContext.current, ((msg.fileBytes?.size ?: msg.fileSize) ?: 0).toLong())
    if (isVoice) {
        // TASK-415: no file name — the generated "voice_<ts>.ogg" says nothing.
        VoiceAttachment(
            msg = msg,
            sizeText = size,
            loadAttachment = loadAttachment,
            chat = voiceChat,
            unheard = voiceUnheard,
            onStart = { onVoiceStarted?.invoke() },
            queue = voiceQueue,
            modifier = Modifier.padding(
                bottom = if (msg.text.isBlank()) 0.dp else MinSpacing.s8,
            ),
        )
    } else {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .padding(bottom = if (msg.text.isBlank()) 0.dp else MinSpacing.s8)
                .clip(MinShapes.inBubbleChip)
                // TASK-719 (design audit №35): not surface2, the incoming bubble's colour.
                .background(MaterialTheme.colorScheme.surface)
                .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8),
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
                modifier = Modifier.padding(start = MinSpacing.s8),
            )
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
    wordsShown: Boolean,
) {
    val mine = msg.mine
    val meta = if (mine) MaterialTheme.minColors.bubbleMeMeta else MaterialTheme.minColors.text2
    // TASK-658: one of mine failing while on screen is felt, not only seen.
    HapticOnTurn(mine && msg.status == MsgStatus.FAILED, MinHaptic.Failure)
    // TASK-711: the last of mine not delivered says why, above its ⚠ words.
    val reason = msg.failure?.takeIf { mine && wordsShown && msg.shownStatus() == MsgStatus.FAILED }
    Column(horizontalAlignment = Alignment.End) {
        if (reason != null) {
            Text(
                stringResource(reason.words),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.labelSmall,
                textAlign = TextAlign.End,
                modifier = Modifier.chatTag(ChatElement.FAILED_REASON),
            )
        }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s4),
        ) {
            if (!mine && !msg.verified) {
                // TASK-190: named, so TalkBack says what the sign warns of.
                val unverified = stringResource(R.string.chat_unverified)
                Icon(
                    MinIcons.Warning,
                    contentDescription = unverified,
                    tint = MaterialTheme.colorScheme.error,
                    modifier = Modifier.size(14.dp).chatTag(ChatElement.UNVERIFIED_MARK),
                )
            }
            if (ephemeral) {
                Icon(
                    MinIcons.Clock,
                    contentDescription = stringResource(R.string.chat_ephemeral_badge),
                    tint = meta,
                    modifier = Modifier.size(11.dp).chatTag(ChatElement.EPHEMERAL_BADGE),
                )
            }
            if (msg.viaRelay) {
                Icon(
                    MinIcons.ViaRelay,
                    contentDescription = stringResource(R.string.chat_via_relay),
                    tint = meta,
                    modifier = Modifier.size(11.dp).chatTag(ChatElement.VIA_RELAY),
                )
            }
            Text(
                time,
                color = meta,
                style = MaterialTheme.typography.labelSmall,
            )
            // Unit 12: a note in "Favourites" has no delivery states —
            // the whole row of badges is turned off for it.
            if (mine && msg.status != MsgStatus.LOCAL) DeliveryMark(msg, showRead, wordsShown, meta)
        }
    }
}

/**
 * The delivery mark of one's own message. TASK-691 (decision
 * 2026-12-13): the bubble shows three marks, not seven — on its way (the
 * clock, whatever it waits on), delivered (✓ in the accent the person
 * picked) and not delivered (⚠, red, in words: a loss is never hidden).
 * Read draws ✓✓ in the bubble's ink, so it is told from delivered by colour
 * as well as by the second check. The seven states live in "Message
 * details"; TalkBack still hears each one here ([statusWords]). The last of
 * one's own still on its way says in words how long it waits ([wordsShown]).
 */
@Composable
private fun DeliveryMark(msg: ChatMsg, showRead: Boolean, wordsShown: Boolean, meta: Color) {
    val read = showRead && msg.readAtMs != null
    // TASK-515 (1): a read message was delivered, whatever receipt came last.
    val status = msg.shownStatus()
    val failed = status == MsgStatus.FAILED
    val waiting = status in IN_TRANSIT
    val desc = stringResource(statusWords(status, read))
    if (failed) {
        Text(
            desc,
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.chatTag(ChatElement.FAILED_WORDS),
        )
    } else if (waiting && wordsShown) {
        val age = ageText(ageOf(rememberMinuteClock() - msg.timeMs))
        Text(
            stringResource(R.string.msg_wait_line, stringResource(waitWords(status)), age),
            color = meta,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.chatTag(ChatElement.WAIT_WORDS),
        )
    }
    Icon(
        deliveryIcon(status, read),
        contentDescription = desc,
        tint = when {
            failed -> MaterialTheme.colorScheme.error
            waiting -> meta
            read -> readInk(MaterialTheme.minColors)
            else -> deliveredInk(MaterialTheme.colorScheme)
        },
        modifier = Modifier.size(13.dp).chatTag(ChatElement.DELIVERY_MARK),
    )
}

/**
 * The glyph of a delivery state: ⚠ not delivered, the clock on its way, ✓✓
 * read, ✓ delivered. TASK-677: the chat row draws the same one as the bubble.
 */
internal fun deliveryIcon(status: MsgStatus, read: Boolean): ImageVector = when {
    status == MsgStatus.FAILED -> MinIcons.Warning
    status in IN_TRANSIT -> MinIcons.Clock
    read -> MinIcons.Check2
    else -> MinIcons.Check1
}

/** TASK-691 (decision 2026-12-12): "delivered" in the accent the person picked. */
internal fun deliveredInk(scheme: ColorScheme): Color = scheme.primary

/** TASK-691: "read" in the bubble's own ink, so it is never the accent of "delivered". */
internal fun readInk(colors: MinColors): Color = colors.bubbleMeInk

/**
 * The text of a message; a channel invite (TASK-246) shows as a label and a
 * join button instead of a few kilobytes of hex.
 */
/**
 * TASK-433: the quote strip of a reply. A gone target is said so in
 * italics, never with the sender's text; [onClick] scrolls to the target.
 * TASK-667: a picture, video or file shows its thumbnail or icon ([QuoteBody]).
 */
@Composable
private fun BubbleQuote(
    quote: QuoteView,
    color: androidx.compose.ui.graphics.Color,
    quotedDesc: String,
    onClick: (() -> Unit)?,
    thumbs: QuoteThumbs?,
) {
    Row(
        modifier = Modifier
            .chatTag(ChatElement.QUOTE)
            .padding(bottom = MinSpacing.s4)
            .height(IntrinsicSize.Min)
            .then(if (onClick != null) Modifier.clickable(role = Role.Button, onClick = onClick) else Modifier),
    ) {
        QuoteBar(Modifier.semantics { contentDescription = quotedDesc })
        QuoteBody(quote, color, maxLines = 2, thumbs)
    }
}

/**
 * TASK-686: the stub of a message this version cannot show
 * ([needsNewerApp]); TASK-700: a message with no text whose attachment the
 * core dropped says the attachment did not come. Nothing for any other
 * message. Its own composable, so the checks and the text cost [Bubble] one
 * call.
 */
/**
 * TASK-855: the line in place of an attachment freed on this device, in the
 * bubble's quiet colour, as [BubbleNeedsNewerApp] says what is missing.
 */
@Composable
private fun BubbleFreed(msg: ChatMsg, line: String) {
    Text(
        text = line,
        color = if (msg.mine) MaterialTheme.minColors.bubbleMeMeta else MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodyMedium,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier
            .padding(bottom = if (msg.text.isBlank()) 0.dp else MinSpacing.s8)
            .chatTag(ChatElement.ATTACHMENT_FREED),
    )
}

@Composable
private fun BubbleNeedsNewerApp(msg: ChatMsg, color: Color) {
    val note = when {
        msg.needsNewerApp() -> R.string.chat_msg_needs_newer_app
        !msg.mine && msg.attachmentsDropped > 0 -> R.string.chat_msg_attachment_dropped
        else -> return
    }
    Text(
        text = stringResource(note),
        color = color,
        style = MaterialTheme.typography.bodyMedium,
    )
}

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
    // TASK-815: message text takes the size the person picked in Appearance.
    if (invite == null) {
        Text(text = text, color = ink, style = MaterialTheme.messageText)
        return
    }
    val channelJoin = channelJoins[invite.channelHex]
    Column {
        Text(
            text = stringResource(R.string.channel_invite_msg),
            color = ink,
            style = MaterialTheme.messageText,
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

/**
 * MSGR-REACT (v9): reaction chips (mine + theirs) in the bubble's bottom
 * line, left of the status. Shown if at least one slot is set. Mine —
 * primary tint, theirs — surface tint.
 */
@Composable
private fun BubbleReactions(msg: ChatMsg, modifier: Modifier = Modifier) {
    val mine = msg.reactionMineEmoji
    val theirs = msg.reactionTheirsEmoji
    if (mine != null || theirs != null) {
        Row(
            modifier = modifier.chatTag(ChatElement.REACTION_CHIPS),
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s4),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            mine?.let { ReactionChip(it, isMine = true) }
            theirs?.let { ReactionChip(it, isMine = false) }
        }
    }
}

/** MSGR-REACT: a small chip with an emoji. Mine = accent tint (primary),
 *  theirs = surface tint. Flat — not cluttered. */
@Composable
private fun ReactionChip(emoji: String, isMine: Boolean) {
    val bg = if (isMine) {
        MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)
    } else {
        // TASK-719 (design audit №35): not surface2, the incoming bubble's colour.
        MaterialTheme.colorScheme.surface
    }
    Box(
        modifier = Modifier
            .clip(MinShapes.inBubbleChip)
            .background(bg)
            .padding(horizontal = MinSpacing.s8, vertical = MinSpacing.s2),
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
            modifier = Modifier.padding(MinSpacing.s8),
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
        ) {
            Bubble(ChatMsg("1", mine = false, text = "Hi! Are you nearby?", timeMs = PREVIEW_TIME_MS))
            Bubble(
                ChatMsg(
                    "2",
                    mine = true,
                    text = "Yes, next building over. The message gets through even without internet — via nearby phones.",
                    timeMs = PREVIEW_TIME_MS,
                    status = MsgStatus.DELIVERED,
                ),
            )
            Bubble(
                ChatMsg(
                    "3",
                    mine = true,
                    text = "OK",
                    timeMs = PREVIEW_TIME_MS,
                    status = MsgStatus.SENDING,
                    replyQuote = "Hi! Are you nearby?",
                ),
            )
        }
    }
}

@MinPreviews
@Composable
private fun BubbleFailedPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.padding(MinSpacing.s8)) {
            Bubble(
                ChatMsg("4", mine = true, text = "Not delivered", timeMs = PREVIEW_TIME_MS, status = MsgStatus.FAILED),
                onRetry = {},
            )
        }
    }
}

/** TASK-560: incoming and own bubbles whose text breaks along [LongTextProvider]. */
@MinPreviews
@Composable
private fun BubbleLongContentPreview(@PreviewParameter(LongTextProvider::class) text: String) {
    MinPreviewSurface {
        Column(
            modifier = Modifier.padding(MinSpacing.s8),
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
        ) {
            Bubble(ChatMsg("1", mine = false, text = text, timeMs = PREVIEW_TIME_MS))
            Bubble(ChatMsg("2", mine = true, text = text, timeMs = PREVIEW_TIME_MS, status = MsgStatus.DELIVERED, replyQuote = text))
        }
    }
}

/**
 * TASK-515 (1): the delivery state the bubble draws for this message. A
 * message the peer has read was delivered, whatever receipt came last: the
 * badge of one still in transit (sending, waiting, stored on a node) gives way
 * to "delivered", and the read mark then draws ✓✓. A failure stands.
 */
internal fun ChatMsg.shownStatus(): MsgStatus = when {
    readAtMs == null -> status
    status in IN_TRANSIT -> MsgStatus.DELIVERED
    else -> status
}

internal val IN_TRANSIT = setOf(
    MsgStatus.SENDING,
    MsgStatus.WAITING,
    MsgStatus.AWAITING_TRANSPORT,
    MsgStatus.STORED_ON_NODE,
)
