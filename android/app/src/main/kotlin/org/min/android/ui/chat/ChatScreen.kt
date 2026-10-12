// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.components.searchKeys
import android.content.Context
import org.min.android.ui.components.sameDay
import org.min.android.ui.components.rememberClockFormat
import org.min.android.ui.components.longDate
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.BYTES_PER_MIB
import org.min.android.ConnStatus
import org.min.android.ImageAttachment
import org.min.android.MAX_FILE_ATTACH_BYTES
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.connStatusOf
import org.min.android.peerTypingVisible
import org.min.android.readAtMost
import org.min.android.saveOutOfChatAllowed
import org.min.android.service.MsgSearchResult
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.FollowNewest
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MenuCheck
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.NoSearchResults
import org.min.android.ui.components.rememberSearch
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.chatWallpaperColor
import org.min.android.ui.theme.minColors

@Composable
fun ChatScreen(
    peerHashHex: String,
    peerName: String,
    onBack: () -> Unit,
    onVerify: () -> Unit,
    nodeVm: NodeViewModel,
    onOpenChannel: (channelHex: String) -> Unit = {},
) {
    val ui by nodeVm.state.collectAsStateWithLifecycle()
    val verifyRev by nodeVm.verifyRev.collectAsStateWithLifecycle()
    val verified = remember(peerHashHex, verifyRev) { nodeVm.isContactVerified(peerHashHex) }
    // MSGR-PROFILE: the peer's status from the announce; re-read on each new announce
    // (ui.nearby is rebuilt on receipt).
    val peerStatus = remember(peerHashHex, ui.nearby) { nodeVm.peerStatus(peerHashHex) }
    val messages = ui.messages[peerHashHex].orEmpty()
    // Unit 12: the Saved chat is the same screen, but with its own address.
    // There is no send here: the note is written to the DB directly (store-direct),
    // because it is addressed to nobody and must be kept even when
    // the transport is off and the node is not running.
    val isSaved = peerHashHex.equals(ui.savedChatHash, ignoreCase = true)
    // ONBOARD-PQ-BOUND-NOT-IN-UI: we re-read on every new announce —
    // the peer's key is fetched exactly by it, and without a re-read the "key still is being
    // fetched" label would linger after the key has already been fetched.
    // TASK-213: read off the main thread (it is a store read through FFI);
    // the previous value stays on screen until the new one arrives.
    var pqBinding by remember(peerHashHex) { mutableStateOf<uniffi.min_ffi.PqBinding?>(null) }
    LaunchedEffect(peerHashHex, ui.nearby, isSaved) {
        pqBinding = if (isSaved) null else nodeVm.pqBinding(peerHashHex)
    }
    // UI-REDESIGN M2: labels of the date-pill separators.
    val todayStr = stringResource(R.string.chat_date_today)
    val yesterdayStr = stringResource(R.string.chat_date_yesterday)
    // `CHAT-DRAFT-AND-SEARCH-IN-SAVED-INSTANCE-STATE`: `remember`, not
    // `rememberSaveable`. Saveable state goes into the activity's `Bundle`,
    // i.e. across the process boundary, into `system_server`, which holds it
    // itself, surviving both an app process death and the app-lock screen: after
    // unlocking, the typed text returns to its place. Neither SEC-1c
    // (`SealingContactPrefs`) nor SEC-1 (`IdentityDek`) reach there —
    // the draft lies there in the clear. The cost: the draft is lost on rotation
    // of the screen; the conversation is worth it. (Whether the Bundle survives a reboot is
    // UNCONFIRMED: only `PersistableBundle` is guaranteed to be written to disk,
    // which is not used here. The fix
    // does not depend on the answer.)
    var draft by remember { mutableStateOf("") }
    // MSGR-EPHEMERAL E1b-UI: per-chat TTL for disappearing messages. Seeded from sealed-
    // prefs; re-seeded when the chat changes (key peerHashHex). This screen is
    // the only mutator, so a global rev (like verifyRev) is not needed.
    var ttlMenuOpen by remember { mutableStateOf(false) }
    var ttlSel by remember(peerHashHex) {
        mutableStateOf(nodeVm.contactTtlSeconds(peerHashHex))
    }
    // MSGR-BLOCK (mute-only): local mute state, like ttlSel
    // (sealed-prefs, the only mutator is this screen; reset by peerHashHex).
    var muted by remember(peerHashHex) {
        mutableStateOf(nodeVm.isContactMuted(peerHashHex))
    }
    // MSGR-REPLY R3: the quoted message (transient, per-chat —
    // like ttlSel; reset when the chat changes, keyed by peerHashHex).
    var pendingReply by remember(peerHashHex) { mutableStateOf<String?>(null) }
    // MSGR-EDITDEL B5: state for EditDialog (opened by tapping Edit
    // in the Bubble menu; closed after save/cancel).
    var editingMsg by remember(peerHashHex) { mutableStateOf<ChatMsg?>(null) }
    // MSGR-ATTACH R4c (P1): system photo picker (no runtime-
    // permission). Selection → read bytes + mime → send as
    // FIELD_IMAGE (small: opportunistic; large: honest FAILED,
    // Resource-over-Link = R4b-integ carry).
    val ctx = LocalContext.current
    // IFACE-BACKING: persistent UI settings (background wallpaper + read/delivery-
    // detail of bubbles). Snapshot state → live recomposition on change.
    val iface = remember(ctx) { MinApp.from(ctx).interfaceStore }
    // SEC-15 TOFU: if the contact is unverified and the user has not yet confirmed
    // (needsUnverifiedConfirm), sending is deferred — we keep the action
    // and show a dialog before the 1st send. After "Send" we set the ack and
    // run the action; verified/ack make the flag stale (the dialog disappears).
    var pendingSend by remember(peerHashHex) { mutableStateOf<(() -> Unit)?>(null) }
    val guardedSend: (() -> Unit) -> Unit = { action ->
        if (nodeVm.needsUnverifiedConfirm(peerHashHex)) pendingSend = action else action()
    }
    // MEDIA-IMAGE-RECOMPRESS: a photo no longer goes out byte-for-byte as the
    // camera wrote it. We shrink it before sending (two orders of magnitude in packet count),
    // but the choice stays with the person — the decision of 2026-08-22: silent
    // quality degradation is dishonest. The dialog shows the cost of both options.
    var pendingImage by remember { mutableStateOf<Pair<ByteArray, ImageAttachment.Encoded>?>(null) }
    // TASK-190: reading the picked file and re-encoding the image run off the
    // main thread — a camera photo is megabytes and a decode+encode pass.
    val pickScope = rememberCoroutineScope()
    val pickImage = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia(),
    ) { uri ->
        if (uri != null) pickScope.launch {
            // TASK-275: the source is read only up to its ceiling.
            var tooLarge = false
            val picked = withContext(Dispatchers.IO) {
                ctx.contentResolver.openInputStream(uri)
                    ?.use { s ->
                        s.readAtMost(ImageAttachment.MAX_SOURCE_BYTES).also { tooLarge = it == null }
                    }
                    ?.let { it to ImageAttachment.recompress(it) }
            }
            if (tooLarge) refuseTooLarge(ctx, ImageAttachment.MAX_SOURCE_BYTES)
            if (picked != null) {
                val (bytes, encoded) = picked
                when {
                    // Not an image — it is more honest to send nothing than garbage.
                    encoded == null -> Unit
                    // The original is already smaller than the compressed one: nothing to ask.
                    !encoded.recompressed -> guardedSend {
                        nodeVm.send(
                            peerHashHex, draft.trim(), pendingReply,
                            image = encoded.type to encoded.bytes,
                        )
                        draft = ""
                        pendingReply = null
                    }
                    else -> pendingImage = bytes to encoded
                }
            }
        }
    }
    // MSGR-FILE R4d (P2): arbitrary file (LXMF FIELD_0x05).
    // GetContent("*/*") + DISPLAY_NAME for the name. Small → opportunistic
    // (R4b); large → honest FAILED (Resource-over-Link carry).
    val pickFile = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent(),
    ) { uri ->
        if (uri != null) pickScope.launch {
            // TASK-275: a file over the store's ceiling is refused unread.
            var tooLarge = false
            val picked = withContext(Dispatchers.IO) {
                val cr = ctx.contentResolver
                cr.openInputStream(uri)
                    ?.use { s -> s.readAtMost(MAX_FILE_ATTACH_BYTES).also { tooLarge = it == null } }
                    ?.let { bytes ->
                        val name = cr.query(
                            uri,
                            arrayOf(android.provider.OpenableColumns.DISPLAY_NAME),
                            null, null, null,
                        )?.use { c -> if (c.moveToFirst()) c.getString(0) else null } ?: "file"
                        name to bytes
                    }
            }
            if (tooLarge) refuseTooLarge(ctx, MAX_FILE_ATTACH_BYTES)
            if (picked != null) {
                val (name, bytes) = picked
                guardedSend {
                    nodeVm.send(peerHashHex, draft.trim(), pendingReply, file = name to bytes)
                    draft = ""
                    pendingReply = null
                }
            }
        }
    }
    var attachMenu by remember { mutableStateOf(false) }
    var showVoiceDialog by remember { mutableStateOf(false) }
    val listState = rememberLazyListState()
    // Unit 13: search WITHIN this chat. State is per-chat (key
    // peerHashHex), like ttlSel — changing the chat must reset it.
    var searchOpen by rememberSaveable(peerHashHex) { mutableStateOf(false) }
    // The search query is user text, just like the draft
    // (usually a name or a phrase from the conversation); see the comment on `draft`.
    var searchQuery by remember(peerHashHex) { mutableStateOf("") }
    // TASK-190: Back closes the search before it leaves the chat.
    BackHandler(enabled = searchOpen) {
        searchOpen = false
        searchQuery = ""
    }
    // Debounce as in the chat list: decode-on-query decrypts bodies, and calling
    // FFI on every character is expensive.
    val search = rememberSearch(searchQuery, key = peerHashHex) { nodeVm.searchInChat(peerHashHex, it) }

    LaunchedEffect(peerHashHex) {
        nodeVm.markRead(peerHashHex)
        // MSGR-READ: notify the peer that we have read its messages.
        // FFI silently drops if NotRunning / no-path / empty inbox.
        nodeVm.markChatRead(peerHashHex)
    }
    // SCRSEC-2 A: chat opened/closed — the VM sends the peer our toggle A (min:noss) and
    // remembers the active peer for announce-resend (robustness).
    DisposableEffect(peerHashHex) {
        nodeVm.onChatOpened(peerHashHex)
        // SCRSEC-2 M3: we listen for screenshots while the chat is open (API34+; fires
        // only if the screen is NOT FLAG_SECURE) → notify the peer (min:ss_taken).
        (ctx as? MainActivity)?.startScreenshotDetection {
            nodeVm.sendScreenshotTaken(peerHashHex)
        }
        onDispose {
            nodeVm.onChatClosed(peerHashHex)
            (ctx as? MainActivity)?.stopScreenshotDetection()
        }
    }
    // SCRSEC-2: FLAG_SECURE on the chat screen = B (self-block pref, in setScreenSecure)
    // OR the counterpart asked not to be screenshotted (their toggle A, noScreenshotPeers). Re-key
    // on a change of membership in the set (ScreenPolicyReceived) ⇒ live recomputation.
    // onDispose returns the window to the base (B) when leaving the chat.
    val peerNoScreenshot = peerHashHex in ui.noScreenshotPeers
    DisposableEffect(peerNoScreenshot) {
        (ctx as? MainActivity)?.setScreenSecure(peerNoScreenshot)
        onDispose { (ctx as? MainActivity)?.setScreenSecure(false) }
    }
    // Key — id of the last message (stable): `messages.size` is unstable
    // (a new List instance with the same size re-triggered the effect).
    // FT-net4-6: when the keyboard opens, the list is scrolled to the bottom. Padding is NOT
    // touched (root already insets safeDrawing together with ime — otherwise an empty strip).
    // TASK-190: new messages are followed only from the bottom or when mine.
    FollowNewest(
        listState = listState,
        count = messages.size,
        lastKey = messages.lastOrNull()?.id,
        lastIsMine = messages.lastOrNull()?.mine == true,
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(chatWallpaperColor(iface.wallpaper, MaterialTheme.colorScheme.background)),
    ) {
        // header — extracted into ChatHeader (FT-QR-STARTCHAT-CRASH: the monolithic
        // ChatScreen exceeded 256 registers → ART VerifyError on class load;
        // splitting into sub-composables relieves register pressure).
        val secureEstablished = ui.secureSessions.contains(peerHashHex)
        val securePending = ui.securePending.contains(peerHashHex)
        ChatHeader(
            peerName = peerName,
            // Unit 16: the counterpart's photo, if they sent one.
            peerPhoto = ui.peerAvatars[peerHashHex],
            isSaved = isSaved,
            peerStatus = peerStatus,
            verified = verified,
            conn = connStatusOf(ui.peers.size, ui.nodeRunning),
            // Unit 14: the "no-typing" toggle is mutual — when it is switched off,
            // the person does not see the other side's indicator either. It is read on every
            // recomposition: the setting lives on a neighbouring screen, and by the time
            // they return to the chat the value is already new.
            pqBinding = pqBinding,
            isPeerTyping = peerTypingVisible(
                enabled = MinApp.from(ctx).sendTypingMarkers,
                peerIsTyping = peerHashHex in ui.typingPeers,
                peerBlocked = peerHashHex in ui.blocked,
            ),
            ttlSel = ttlSel,
            ttlMenuOpen = ttlMenuOpen,
            onTtlMenuOpen = { ttlMenuOpen = it },
            onTtlSelect = { secs ->
                ttlSel = secs
                nodeVm.setContactTtlSeconds(peerHashHex, secs)
                ttlMenuOpen = false
            },
            muted = muted,
            onMutedToggle = {
                muted = !muted
                nodeVm.setContactMuted(peerHashHex, muted)
                ttlMenuOpen = false
            },
            secureEstablished = secureEstablished,
            securePending = securePending,
            searchOpen = searchOpen,
            onSearchToggle = {
                searchOpen = !searchOpen
                if (!searchOpen) searchQuery = ""
            },
            onBack = onBack,
            onVerify = onVerify,
            onEstablishSecure = {
                if (!secureEstablished && !securePending) {
                    nodeVm.establishSecure(peerHashHex)
                }
            },
        )

        if (searchOpen) {
            ChatSearchBar(
                query = searchQuery,
                onQueryChange = { searchQuery = it },
                onClear = { searchQuery = "" },
            )
        }

        // SEC-15 TOFU: trust banner for an unverified contact. On
        // a name collision (another contact has the same name) we escalate to
        // a substitution warning. Tapping the banner leads to the QR check.
        if (!verified && !isSaved) {
            val collision = remember(peerHashHex, verifyRev, ui.nearby, ui.chats) {
                nodeVm.nameCollision(peerHashHex)
            }
            ChatTrustBanner(collision = collision, onVerify = onVerify)
        }

        if (searchOpen && searchQuery.isNotBlank()) {
            // Results mode: the chat feed is replaced by matches. Neither
            // highlighting nor jumping to the message in the feed exists in v1 — the match
            // is read directly in the result row (the honest remainder is named in the
            // report of unit 13).
            ChatSearchResults(
                hits = search.hits,
                pending = search.pending,
                todayStr = todayStr,
                yesterdayStr = yesterdayStr,
                modifier = Modifier.weight(1f).fillMaxWidth(),
            )
        } else if (messages.isEmpty()) {
            Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                Text(
                    stringResource(R.string.chat_empty),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        } else {
            LazyColumn(
                state = listState,
                modifier = Modifier.weight(1f).fillMaxWidth(),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(vertical = 12.dp),
            ) {
                itemsIndexed(messages, key = { _, m -> m.id }) { index, msg ->
                    if (msg.system) {
                        SystemLine(msg.text)
                        return@itemsIndexed
                    }
                    val prev = messages.getOrNull(index - 1)
                    if (prev == null || !sameDay(prev.timeMs, msg.timeMs)) {
                        DatePill(dateLabel(ctx, msg.timeMs, todayStr, yesterdayStr))
                    }
                    // FT-net3 bug-1: a quote of a deleted message must NOT reveal
                    // its content. Bubble renders a placeholder by deletedAtMs,
                    // but the reply capture took the raw msg.text ⇒ a leak into the quote (and
                    // on the wire — pendingReply feeds both persist and sending).
                    val deletedLabel = stringResource(R.string.chat_msg_deleted)
                    Bubble(
                        msg,
                        ephemeral = ttlSel != null,
                        // IFACE-BACKING: read-receipt visibility + detail
                        // of the delivery status from the persistent settings.
                        //
                        // READ-RECEIPTS-OFF-STILL-SHOWS-THEIRS: reciprocity
                        // is promised by the privacy toggle's label ("if
                        // you turn it off, you will not see the marks on
                        // your own either"), but only `iface.showRead` controlled it —
                        // a different toggle on a different screen. A promise that
                        // the person has already read is worth more than code, so the code
                        // is brought in line with the label, not the other way round.
                        // `sendReadReceipts`
                        // = a strictly stronger condition: not sending — not
                        // seeing; `showRead` remains a way to hide the marks
                        // while still sending them.
                        showRead = iface.showRead && MinApp.from(ctx).sendReadReceipts,
                        deliveryDetailed = iface.deliveryDetailed,
                        // MSGR-ATTACH-progress: progress of large attachments
                        // (Resource-over-Link). sender-side: `mine` ⇒
                        // sendProgress[sendId]. receiver-side: `!mine` ⇒
                        // receiveProgress[rhashHex] (rhash = the wire tag from
                        // ev.resourceRhashHex). Symmetric on both sides.
                        progress = if (msg.mine) {
                            msg.sendId?.let { ui.sendProgress[it] }
                        } else {
                            msg.rhashHex?.let { ui.receiveProgress[it] }
                        },
                        onRetry = { nodeVm.retry(peerHashHex, msg) },
                        channelJoins = ui.channelJoins,
                        onJoinChannel = { link -> nodeVm.introduceChannel(link) },
                        onOpenChannel = onOpenChannel,
                        onReply = {
                            pendingReply =
                                if (msg.deletedAtMs != null) deletedLabel else msg.text
                        },
                        // MSGR-REACT (v9): the React menu is available if the
                        // row has a wire-ts (legacy/pre-v8 ⇒ null ⇒
                        // Bubble hides the item itself).
                        onReact = msg.lxmfTimestampF64?.let { ts ->
                            { emoji -> nodeVm.react(peerHashHex, ts, emoji) }
                        },
                        // MSGR-EDITDEL B5: Edit/Delete are available only
                        // for my own messages with a wire-ts (mirror REACT).
                        onEdit = if (msg.mine && msg.lxmfTimestampF64 != null) {
                            { editingMsg = msg }
                        } else null,
                        onDelete = when {
                            // Unit 12: a note is deleted locally by sendId —
                            // the wire path `sendDeleteMessage` does not apply here
                            // (a note has no wire-ts and no addressee).
                            isSaved -> msg.sendId?.let { sid -> { nodeVm.deleteNote(sid) } }
                            msg.mine && msg.lxmfTimestampF64 != null ->
                                { { nodeVm.sendDeleteMessage(peerHashHex, msg.lxmfTimestampF64) } }
                            else -> null
                        },
                        // Unit 12: "Save to Saved" — in any chat,
                        // except the Saved chat itself, and only on a row with
                        // text (there is nothing to save on an empty row with an attachment).
                        // Unit 15 (FWD-POLICY): "Save to Saved" is
                        // the only action in Min that copies a FOREIGN
                        // message outside this chat. If the counterpart
                        // asked not to take it out (`min:nofwd`), the item is hidden
                        // for THEIR messages; the person always saves their own
                        // messages — their request does not apply to them.
                        onSave = if (!isSaved && msg.text.isNotBlank() &&
                            saveOutOfChatAllowed(
                                mine = msg.mine,
                                peerAskedNoForward = peerHashHex in ui.noForwardPeers,
                            )
                        ) {
                            { nodeVm.saveNote(msg.text) }
                        } else null,
                        // PROD-ANDROID-ATTACH-RAM: lazy loader of bytes
                        // of an attachment (Bubble calls it only when there is an attachment
                        // without
                        // bytes = history). Row key = lxmfTimestampF64;
                        // null ⇒ no lazy path (Bubble falls back to live bytes).
                        loadAttachment = msg.lxmfTimestampF64?.let { ts ->
                            { nodeVm.loadAttachment(peerHashHex, msg.mine, ts) }
                        },
                    )
                }
            }
        }

        // Unit 13: in search mode the composer is hidden entirely. Leaving it
        // would allow sending a message to a chat whose feed is not currently
        // visible: the bubble would go into an invisible feed, and nothing on screen would
        // change — "the message vanished" for no reason.
        if (!searchOpen) {
            // MSGR-REPLY R3: quote strip above the composer. pendingReply
            // is truncated in send() (single-cap) — here it is ellipsized to 1 line.
            pendingReply?.let { quote ->
                val cancelDesc = stringResource(R.string.chat_reply_cancel)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(MaterialTheme.colorScheme.surface)
                        .padding(start = 12.dp, end = 4.dp, top = 6.dp)
                        .height(IntrinsicSize.Min),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .width(3.dp)
                            .fillMaxHeight()
                            .background(
                                MaterialTheme.colorScheme.primary,
                                MinShapes.bar,
                            ),
                    )
                    Text(
                        text = quote,
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .weight(1f)
                            .padding(start = 8.dp),
                    )
                    IconButton(onClick = { pendingReply = null }) {
                        Text(
                            "✕",
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.semantics {
                                contentDescription = cancelDesc
                            },
                        )
                    }
                }
            }
            // input — UI-REDESIGN M2: glass-pill (design-track). Extracted into
            // ChatInputBar (FT-QR-STARTCHAT-CRASH register pressure, see header).
            ChatInputBar(
                draft = draft,
                onDraftChange = {
                    draft = it
                    // MSGR-TYPING: poke the marker (debounced in the ViewModel).
                    // Only with a non-empty draft — empty means "erased", not typing.
                    // Unit 12: in the Saved chat there is no one to show "typing" to.
                    if (it.isNotEmpty() && !isSaved) nodeVm.sendTyping(peerHashHex)
                },
                attachMenu = attachMenu,
                onAttachMenu = { attachMenu = it },
                onPickImage = {
                    pickImage.launch(
                        PickVisualMediaRequest(
                            ActivityResultContracts.PickVisualMedia.ImageOnly,
                        ),
                    )
                },
                onPickFile = { pickFile.launch("*/*") },
                onVoice = { showVoiceDialog = true },
                attachAllowed = !isSaved,
                hint = if (isSaved) {
                    stringResource(R.string.saved_hint)
                } else {
                    stringResource(R.string.chat_input)
                },
                onSend = {
                    if (isSaved) {
                        nodeVm.saveNote(draft.trim())
                        draft = ""
                        pendingReply = null
                        return@ChatInputBar
                    }
                    // MSGR-DELIVERY: a single send path. The branch "session exists →
                    // sendSecure, otherwise send" was left over from A-S4d, and after the flip
                    // of the default (PQ-BODY-1 P1b) it became harmful: `sendSecure` does not
                    // create a queue row, so messages sent over
                    // a live session had neither a delivery status, nor a retry, nor a
                    // history entry. `send` encrypts exactly the same way (core itself
                    // routes 1-1 into secure, fail-closed) and additionally handles attachments.
                    // SEC-15: wrapped in guardedSend (dialog before the 1st send
                    // to an unverified contact).
                    guardedSend {
                        nodeVm.send(peerHashHex, draft.trim(), pendingReply)
                        draft = ""
                        pendingReply = null
                    }
                },
            )
        }

        // MSGR-EDITDEL B5: Edit dialog (opened from Bubble long-press →
        // "Edit"). Pre-filled with the current editContent ?: text; save → sendEdit.
        editingMsg?.let { m ->
            var text by remember(m.id) { mutableStateOf(m.editContent ?: m.text) }
            MinDialog(
                onDismissRequest = { editingMsg = null },
                title = { Text(stringResource(R.string.chat_edit_title)) },
                text = {
                    androidx.compose.material3.OutlinedTextField(
                        value = text,
                        onValueChange = { v: String -> text = v.take(8192) },
                        maxLines = 8,
                        modifier = Modifier.fillMaxWidth(),
                    )
                },
                confirmButton = {
                    DialogPrimaryButton(
                        onClick = {
                            nodeVm.sendEdit(peerHashHex, m.lxmfTimestampF64, text.trim())
                            editingMsg = null
                        },
                        enabled = text.trim().isNotEmpty()
                            && text.trim() != (m.editContent ?: m.text),
                    ) { Text(stringResource(R.string.chat_edit_save)) }
                },
                dismissButton = {
                    DialogGhostButton(onClick = { editingMsg = null }) {
                        Text(stringResource(R.string.rosters_cancel))
                    }
                },
            )
        }

        // MSGR-VOICE: modal recorder. On "Send" — sendLxmf with the .m4a
        // attachment via R4d attach-base (filename voice_<ts>.ogg, fallback .m4a).
        if (showVoiceDialog) {
            VoiceRecordDialog(
                onSend = { filename, bytes ->
                    guardedSend {
                        nodeVm.send(peerHashHex, draft.trim(), pendingReply, file = filename to bytes)
                        draft = ""
                        pendingReply = null
                    }
                },
                onDismiss = { showVoiceDialog = false },
            )
        }

        // MEDIA-IMAGE-RECOMPRESS: choice "compressed or original". Both branches go
        // through guardedSend — the TOFU confirmation is not bypassed by an attachment.
        pendingImage?.let { (original, encoded) ->
            ImageSendDialog(
                original = original,
                encoded = encoded,
                onSend = { type, bytes ->
                    pendingImage = null
                    guardedSend {
                        nodeVm.send(peerHashHex, draft.trim(), pendingReply, image = type to bytes)
                        draft = ""
                        pendingReply = null
                    }
                },
                onDismiss = { pendingImage = null },
            )
        }

        // SEC-15 TOFU: confirmation dialog before the 1st send
        // to an unverified contact. "Send" → ack + run
        // the deferred action; "Verify" → QR check; scrim/back → cancel.
        pendingSend?.let { action ->
            UnverifiedSendDialog(
                peerName = peerName,
                onSendAnyway = {
                    nodeVm.ackUnverified(peerHashHex)
                    action()
                    pendingSend = null
                },
                onVerify = {
                    pendingSend = null
                    onVerify()
                },
                onDismiss = { pendingSend = null },
            )
        }
    }
}

/**
 * FT-QR-STARTCHAT-CRASH: chat header extracted from [ChatScreen]. State
 * stays hoisted in [ChatScreen] — values and callbacks come in here.
 * Extraction lowers the register count of the ChatScreen method below the ART limit of 256.
 */
@Composable
private fun ChatHeader(
    peerName: String,
    peerPhoto: ByteArray?,
    // Unit 12: the Saved chat. No counterpart ⇒ no link status, neither
    // verification, nor a secured session, nor disappearing messages. Showing these
    // elements would promise something nonexistent — the same class that unit 10
    // removed with the `auto` mode.
    isSaved: Boolean,
    peerStatus: String?,
    verified: Boolean,
    conn: ConnStatus,
    isPeerTyping: Boolean,
    /// ONBOARD-PQ-BOUND-NOT-IN-UI: the peer acquaintance state.
    /// `null` — not read yet (first frame), or this is the Saved chat.
    pqBinding: uniffi.min_ffi.PqBinding?,
    ttlSel: Int?,
    ttlMenuOpen: Boolean,
    onTtlMenuOpen: (Boolean) -> Unit,
    onTtlSelect: (Int?) -> Unit,
    muted: Boolean,
    onMutedToggle: () -> Unit,
    secureEstablished: Boolean,
    securePending: Boolean,
    // Unit 13: search in this chat. Also present in the Saved chat — notes are searched
    // by exactly the same path as conversations (unit 12 put them into the outbox
    // for exactly this purpose).
    searchOpen: Boolean,
    onSearchToggle: () -> Unit,
    onBack: () -> Unit,
    onVerify: () -> Unit,
    onEstablishSecure: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(start = 12.dp, end = 12.dp, top = 8.dp, bottom = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconButton(onClick = onBack) {
            Icon(MinIcons.Back, stringResource(R.string.nav_back), tint = MaterialTheme.colorScheme.onSurface)
        }
        Avatar(name = peerName, size = 38.dp, photo = peerPhoto)
        Column(modifier = Modifier.weight(1f).padding(start = 10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    peerName,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                // The timer left the header for the menu; the clock by the
                // name keeps an active one visible.
                if (ttlSel != null && !isSaved) {
                    Icon(
                        MinIcons.Clock,
                        stringResource(R.string.chat_ephemeral),
                        tint = MaterialTheme.minColors.text2,
                        modifier = Modifier.padding(start = 6.dp).size(16.dp),
                    )
                }
                if (verified) {
                    Icon(
                        MinIcons.Check2,
                        stringResource(R.string.chat_identity_verified),
                        tint = MaterialTheme.minColors.ok,
                        modifier = Modifier.padding(start = 6.dp).size(18.dp),
                    )
                }
            }
            // MSGR-PROFILE: the peer status from the announce (under the name, if set).
            if (!peerStatus.isNullOrBlank() && !isSaved) {
                Text(
                    text = peerStatus,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            // MSGR-TYPING: the "X is typing…" indicator instead of the conn status
            // while the peer is actively typing (8s visibility). Replaces
            // the row, so the header does not grow to three lines.
            if (isSaved) {
                // Neither "online" nor "offline" — there is no link here by construction.
                // The text does NOT repeat the input field label: two identical
                // lines on screen are noise, and there is something of its own to say here.
                Text(
                    text = stringResource(R.string.saved_subtitle),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                )
            } else if (isPeerTyping) {
                Text(
                    text = stringResource(R.string.chat_typing),
                    color = MaterialTheme.minColors.okInk,
                    style = MaterialTheme.typography.labelMedium,
                )
            } else if (pqBinding != null && pqBinding != uniffi.min_ffi.PqBinding.BOUND) {
                // ONBOARD-PQ-BOUND-NOT-IN-UI: while the peer's PQ key has not been fetched,
                // "online/offline" is not the truth the person needs.
                // The node may be reachable, yet the message still will not go out,
                // because we do not yet know the addressee in full. So
                // we REPLACE the link row instead of adding a fourth: the header is
                // three lines anyway, and this is its own rule (see MSGR-TYPING).
                //
                // The two states are kept apart on purpose. CORE_ONLY — "it will
                // pass by itself, we wait for the bundle"; UNKNOWN — "nothing to wait for, we need
                // their
                // announce". Merging them into one would lie in one of the
                // two cases, namely at this fork the person decides
                // whether to wait or to introduce themselves again.
                Text(
                    text = stringResource(
                        if (pqBinding == uniffi.min_ffi.PqBinding.CORE_ONLY) {
                            R.string.pq_core_only
                        } else {
                            R.string.pq_unknown
                        },
                    ),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            } else {
                val statusColor = when (conn) {
                    ConnStatus.CONNECTED -> MaterialTheme.minColors.okInk
                    ConnStatus.CONNECTING -> MaterialTheme.minColors.text2
                    ConnStatus.OFFLINE -> MaterialTheme.colorScheme.error
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(statusColor),
                    )
                    Text(
                        stringResource(
                            when (conn) {
                                ConnStatus.CONNECTED -> R.string.chat_conn_online
                                ConnStatus.CONNECTING -> R.string.chat_conn_connecting
                                ConnStatus.OFFLINE -> R.string.chat_conn_offline
                            },
                        ),
                        color = statusColor,
                        style = MaterialTheme.typography.labelMedium,
                    )
                }
            }
        }
        IconButton(onClick = onSearchToggle) {
            Icon(
                MinIcons.Search,
                stringResource(R.string.chat_search_cd),
                tint = if (searchOpen) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.onSurface
                },
            )
        }
        if (!isSaved) Box {
            var moreOpen by remember { mutableStateOf(false) }
            IconButton(onClick = { moreOpen = true }) {
                Icon(
                    MinIcons.More,
                    stringResource(R.string.chat_menu_cd),
                    tint = MaterialTheme.colorScheme.onSurface,
                )
            }
            // One menu for what used to be three header buttons (timer,
            // shield, lock), in the prototype's order.
            DropdownMenu(expanded = moreOpen, onDismissRequest = { moreOpen = false }) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_ephemeral)) },
                    leadingIcon = { MenuIcon(MinIcons.Clock) },
                    trailingIcon = {
                        Text(
                            stringResource(ephemeralLabel(ttlSel)),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.labelMedium,
                        )
                    },
                    onClick = {
                        moreOpen = false
                        onTtlMenuOpen(true)
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_verify_cd)) },
                    leadingIcon = { MenuIcon(MinIcons.Shield) },
                    onClick = {
                        moreOpen = false
                        onVerify()
                    },
                )
                // A-S4d: tap starts EstablishSecureSession; there is no
                // "disable secure" — after PQ-BODY-1 P1b the 1-1 body goes
                // through MLS without an opportunistic fallback (fail-closed).
                // The check follows the real session, not a local toggle.
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_secure_session)) },
                    leadingIcon = { MenuIcon(MinIcons.Lock) },
                    trailingIcon = { if (secureEstablished) MenuCheck() },
                    enabled = !securePending,
                    onClick = {
                        moreOpen = false
                        onEstablishSecure()
                    },
                )
                // MSGR-BLOCK (mute-only): messages still arrive, only the
                // missed-message notification is silenced.
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_mute_notifs)) },
                    leadingIcon = { MenuIcon(MinIcons.BellOff) },
                    trailingIcon = { if (muted) MenuCheck() },
                    onClick = {
                        moreOpen = false
                        onMutedToggle()
                    },
                )
            }
            DropdownMenu(
                expanded = ttlMenuOpen,
                onDismissRequest = { onTtlMenuOpen(false) },
            ) {
                // Honest hint (think-phase A2): not end-to-end
                // enforced — the recipient's client may not delete its copy.
                DropdownMenuItem(
                    text = {
                        Text(
                            stringResource(R.string.chat_ephemeral_hint),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.minColors.text2,
                        )
                    },
                    onClick = {},
                    enabled = false,
                )
                EPHEMERAL_CHOICES.forEach { secs ->
                    DropdownMenuItem(
                        text = { Text(stringResource(ephemeralLabel(secs))) },
                        leadingIcon = {
                            MenuIcon(if (secs == null) MinIcons.X else MinIcons.Clock)
                        },
                        trailingIcon = { if (ttlSel == secs) MenuCheck() },
                        onClick = { onTtlSelect(secs) },
                    )
                }
            }
        }
    }
}

/** Timer choices of the chat menu, in seconds; `null` is "off". */
private val EPHEMERAL_CHOICES = listOf(null, 3600, 86400)

private fun ephemeralLabel(secs: Int?): Int = when (secs) {
    null -> R.string.chat_ephemeral_off
    3600 -> R.string.chat_ephemeral_1h
    else -> R.string.chat_ephemeral_1d
}

/**
 * FT-QR-STARTCHAT-CRASH: the bottom input panel of the chat, extracted from [ChatScreen]
 * (glass-pill, UI-REDESIGN M2). State hoisted into [ChatScreen]. Extraction is
 * part of reducing ChatScreen register pressure below the ART limit of 256.
 */
@Composable
private fun ChatInputBar(
    draft: String,
    onDraftChange: (String) -> Unit,
    attachMenu: Boolean,
    onAttachMenu: (Boolean) -> Unit,
    onPickImage: () -> Unit,
    onPickFile: () -> Unit,
    onVoice: () -> Unit,
    onSend: () -> Unit,
    // Unit 12: attachments in the Saved chat are not supported — the image and
    // file path goes through `send`, i.e. over the wire and through the node, but a note has
    // neither an addressee nor a node. We hide the clip rather than leave a button
    // that silently does nothing; attachment support is an honest remainder.
    attachAllowed: Boolean,
    // Unit 12: input field label. In the Saved chat it is "Note to self…" —
    // the only visible sign that the text will go nowhere.
    hint: String,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 10.dp, vertical = 8.dp)
            .clip(MinShapes.inputBar)
            .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.92f))
            .border(1.dp, MaterialTheme.minColors.border, MinShapes.inputBar)
            .padding(start = 6.dp, end = 6.dp, top = 4.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (attachAllowed) Box {
            IconButton(onClick = { onAttachMenu(true) }) {
                Icon(
                    MinIcons.Paperclip,
                    stringResource(R.string.chat_attach_cd),
                    tint = MaterialTheme.minColors.text2,
                )
            }
            DropdownMenu(
                expanded = attachMenu,
                onDismissRequest = { onAttachMenu(false) },
            ) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.attach_image)) },
                    leadingIcon = { MenuIcon(MinIcons.Image) },
                    onClick = {
                        onAttachMenu(false)
                        onPickImage()
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.attach_file)) },
                    leadingIcon = { MenuIcon(MinIcons.File) },
                    onClick = {
                        onAttachMenu(false)
                        onPickFile()
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.attach_voice)) },
                    leadingIcon = { MenuIcon(MinIcons.Mic) },
                    onClick = {
                        onAttachMenu(false)
                        onVoice()
                    },
                )
            }
        }
        TextField(
            value = draft,
            onValueChange = onDraftChange,
            modifier = Modifier.weight(1f),
            placeholder = { Text(hint) },
            maxLines = 4,
            shape = MinShapes.inputField,
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
            ),
        )
        val canSend = draft.isNotBlank()
        // TASK-182 item 9: an empty field turns send into mic (prototype
        // `.input-bar` without `has-text`), which opens the same voice
        // recorder as the attach menu. The Saved chat has no voice path, so there
        // the button stays a disabled send.
        val voice = !canSend && attachAllowed
        val active = canSend || voice
        IconButton(
            onClick = if (voice) onVoice else onSend,
            enabled = active,
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(
                        if (active) MaterialTheme.colorScheme.primary
                        else MaterialTheme.minColors.surface2,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    if (voice) MinIcons.Mic else MinIcons.Send,
                    stringResource(if (voice) R.string.chat_voice_cd else R.string.chat_send_cd),
                    tint = if (active) MaterialTheme.colorScheme.onPrimary
                    else MaterialTheme.minColors.text3,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}

/**
 * SEC-15 TOFU: trust banner under the chat header for an unverified
 * contact. Base view — neutral "verify by QR"; on [collision]
 * (another contact has the same name, [NodeViewModel.nameCollision]) —
 * escalation to a red warning about possible substitution. S8c: a key change
 * yields a new dest-hash (= a new contact), so the only real
 * TOFU vector here is a name substitution. Tap leads to the QR check ([onVerify]).
 * Extracted into a separate composable for ChatScreen register pressure (ART 256).
 */
@Composable
private fun ChatTrustBanner(collision: Boolean, onVerify: () -> Unit) {
    val text = if (collision) {
        stringResource(R.string.sec_impersonation_banner)
    } else {
        stringResource(R.string.sec_unverified_banner)
    }
    val tint = if (collision) {
        MaterialTheme.colorScheme.error
    } else {
        MaterialTheme.minColors.text2
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .clickable(onClick = onVerify)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Icon(MinIcons.Shield, null, tint = tint, modifier = Modifier.size(16.dp))
        Text(
            text = text,
            color = tint,
            style = MaterialTheme.typography.labelMedium,
        )
    }
}

/**
 * SEC-15 TOFU: confirmation dialog before the first message is sent
 * to an unverified contact (enforcement "confirm before 1st send").
 * "Send" ([onSendAnyway]) — mark ack and perform the send;
 * "Verify" ([onVerify]) — go to the QR check; scrim/back ([onDismiss]) —
 * cancel. Extracted for ChatScreen register pressure (ART 256).
 */
@Composable
private fun UnverifiedSendDialog(
    peerName: String,
    onSendAnyway: () -> Unit,
    onVerify: () -> Unit,
    onDismiss: () -> Unit,
) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.sec_send_unverified_title)) },
        text = { Text(stringResource(R.string.sec_send_unverified_body, peerName)) },
        confirmButton = {
            DialogPrimaryButton(onClick = onSendAnyway) {
                Text(stringResource(R.string.sec_send_anyway))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onVerify) {
                Text(stringResource(R.string.sec_verify_now))
            }
        },
    )
}

/**
 * SCRSEC-2 M3: a service row in the chat (e.g. "N took a screenshot") — centered
 * small grey text without a bubble. Rendered for [ChatMsg.system].
 */
@Composable
private fun SystemLine(text: String) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp, horizontal = 24.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.minColors.text3,
            textAlign = TextAlign.Center,
        )
    }
}

/**
 * UI-REDESIGN M2: centered "pill" date separator (Telegram-style).
 */
@Composable
private fun DatePill(label: String) {
    Box(
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .clip(MinShapes.toggle)
                .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.6f))
                .padding(horizontal = 13.dp, vertical = 4.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.minColors.text2,
            )
        }
    }
}

/**
 * Unit 13: search row under the chat header. Its own field, not a reuse
 * of the composer: they have different text fates (the query is sent nowhere) and
 * different state. The cross clears the query but does not close the mode — closing
 * lives on the same icon in the header as opening does.
 */
@Composable
private fun ChatSearchBar(
    query: String,
    onQueryChange: (String) -> Unit,
    onClear: () -> Unit,
) {
    val clearDesc = stringResource(R.string.search_clear)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(start = 12.dp, end = 6.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        TextField(
            value = query,
            onValueChange = onQueryChange,
            modifier = Modifier.weight(1f),
            singleLine = true,
            placeholder = { Text(stringResource(R.string.chat_search_hint)) },
            shape = MinShapes.inputField,
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
            ),
        )
        if (query.isNotEmpty()) {
            IconButton(onClick = onClear) {
                Text(
                    "✕",
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.semantics { contentDescription = clearDesc },
                )
            }
        }
    }
}

/**
 * Unit 13: search matches within one chat. Results come from Store already
 * narrowed by chat (`searchInChat`) — filtering them here is not allowed: the limit
 * cuts results BEFORE the filter, and a match is lost once a neighbouring chat
 * fills the limit with fresh ones (measurement `arm_before_narrowing_outside_loses_the_chat`).
 * A separate composable — for ChatScreen register pressure (ART limit 256).
 */
@Composable
private fun ChatSearchResults(
    hits: List<MsgSearchResult>,
    pending: Boolean,
    todayStr: String,
    yesterdayStr: String,
    modifier: Modifier = Modifier,
) {
    if (hits.isEmpty()) {
        NoSearchResults(pending, modifier)
        return
    }
    val ctx = LocalContext.current
    val clock = rememberClockFormat()
    val youPrefix = stringResource(R.string.search_you_prefix)
    val keys = remember(hits) { searchKeys(hits) { "${it.timeMs}:${it.mine}" } }
    LazyColumn(modifier = modifier) {
        itemsIndexed(hits, key = { i, _ -> keys[i] }) { _, hit ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
            ) {
                Text(
                    dateLabel(ctx, hit.timeMs, todayStr, yesterdayStr) + " · " +
                        clock.format(java.util.Date(hit.timeMs)),
                    color = MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.labelSmall,
                )
                Text(
                    if (hit.mine) "$youPrefix ${hit.text}" else hit.text,
                    color = MaterialTheme.colorScheme.onBackground,
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            HorizontalDivider(color = MaterialTheme.minColors.border)
        }
    }
}

/** Date-pill label: "Today"/"Yesterday"/date (with year if it is not the current one). */
private fun dateLabel(context: Context, ms: Long, today: String, yesterday: String): String {
    val now = System.currentTimeMillis()
    if (sameDay(ms, now)) return today
    if (sameDay(ms, now - 86_400_000L)) return yesterday
    return longDate(context, ms, now)
}

/** TASK-275: tell the user the picked attachment is over [limit] and was not sent. */
private fun refuseTooLarge(ctx: android.content.Context, limit: Int) {
    android.widget.Toast.makeText(
        ctx,
        ctx.getString(R.string.attach_too_large, limit / BYTES_PER_MIB),
        android.widget.Toast.LENGTH_LONG,
    ).show()
}
