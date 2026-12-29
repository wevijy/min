// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.components.MinNotices
import androidx.compose.ui.semantics.Role
import org.min.android.ui.components.sharedAvatarKey
import androidx.compose.animation.AnimatedContent
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.components.MinSnackbarHost
import androidx.compose.material3.SnackbarHostState
import org.min.android.ui.components.textOrEmpty
import org.min.android.ui.components.rememberKeptInput
import org.min.android.ui.components.NewMessagesPill
import org.min.android.ui.components.UnderGlassBar
import org.min.android.ui.components.rememberUndoableDelete
import android.content.Context
import android.net.Uri
import org.min.android.ui.components.sameDay
import org.min.android.ui.components.longDate
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.media.BYTES_PER_MIB
import org.min.android.media.ImageAttachment
import org.min.android.media.PhotoLocation
import org.min.android.media.PhotoMetadata
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.media.MediaOrigin
import org.min.android.R
import org.min.android.ui.draft.rememberDraft
import org.min.android.ui.theme.MinMotion
import uniffi.min_ffi.AttachmentBlob
import uniffi.min_ffi.DraftChatKind
import org.min.android.policy.peerTypingVisible
import org.min.android.media.readAtMost
import org.min.android.service.MessageActions
import org.min.android.service.MsgSearchResult
import org.min.android.service.photoOf
import org.min.android.service.pictureExport
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.FollowNewest
import org.min.android.ui.components.rememberFeedPlace
import org.min.android.di.AppContainer
import org.min.android.ui.nearby.ContactRow
import org.min.android.ui.nearby.contactRows
import org.min.android.ui.nearby.presenceOf
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.rememberSearch
import uniffi.min_ffi.SearchCursor
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.chatWallpaper
import org.min.android.ui.theme.wallpaperPattern
import org.min.android.ui.theme.feedPill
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
    val verifyRev by nodeVm.contacts.verifyRev.collectAsStateWithLifecycle()
    val verified = remember(peerHashHex, verifyRev) { nodeVm.contacts.isContactVerified(peerHashHex) }
    // MSGR-PROFILE: the peer's status from the announce; re-read on each new announce
    // (ui.nearby is rebuilt on receipt).
    val peerStatus = remember(peerHashHex, ui.nearby) { nodeVm.contacts.peerStatus(peerHashHex) }
    // TASK-564: a note in Saved is deleted with Undo, not at once.
    val chatSnackbar = remember { SnackbarHostState() }
    val noteUndo = rememberUndoableDelete(
        chatSnackbar,
        stringResource(R.string.note_deleted),
        stringResource(R.string.undo),
    ) { sid -> nodeVm.messaging.deleteNote(sid) }
    val messages = ui.messages[peerHashHex].orEmpty().let { all ->
        if (noteUndo.hidden.isEmpty()) all else all.filterNot { it.sendId in noteUndo.hidden }
    }
    // TASK-415: names this chat on the "now playing" bar of its voices.
    val voiceChat = remember(peerHashHex, peerName) { org.min.android.media.VoiceChat(peerHashHex, peerName) }
    // Unit 12: the Saved chat is the same screen, but with its own address.
    // There is no send here: the note is written to the DB directly (store-direct),
    // because it is addressed to nobody and must be kept even when
    // the transport is off and the node is not running.
    val isSaved = peerHashHex.equals(ui.savedChatHash, ignoreCase = true)
    // TASK-665: the next unheard voice of this chat plays after the current one.
    val voiceQueue = rememberChatVoiceQueue(messages, peerHashHex, isSaved, voiceChat, nodeVm)
    // ONBOARD-PQ-BOUND-NOT-IN-UI: we re-read on every new announce —
    // the peer's key is fetched exactly by it, and without a re-read the "key still is being
    // fetched" label would linger after the key has already been fetched.
    // TASK-386: the bundle is bound after the announce, so the announce alone re-reads
    // too early; binding the peer (`pqBoundPeers`) re-reads once more.
    // TASK-213: read off the main thread (it is a store read through FFI);
    // the previous value stays on screen until the new one arrives.
    var pqBinding by remember(peerHashHex) { mutableStateOf<uniffi.min_ffi.PqBinding?>(null) }
    val pqBound = peerHashHex in ui.pqBoundPeers
    // TASK-595: the peer said its card was used by somebody else — re-read.
    val cardTaken = peerHashHex in ui.cardTakenPeers
    // TASK-691: when the peer was last heard, for "online N ago"; re-read
    // as the peer comes and goes, off the main thread (a store read).
    var lastHeardMs by remember(peerHashHex) { mutableStateOf<Long?>(null) }
    LaunchedEffect(peerHashHex, ui.nearby, ui.farContacts, isSaved, pqBound, cardTaken) {
        pqBinding = if (isSaved) null else nodeVm.contacts.pqBinding(peerHashHex)
        lastHeardMs = if (isSaved) null else nodeVm.contacts.peerLastHeardMs(peerHashHex)
    }
    // UI-REDESIGN M2: labels of the date-pill separators.
    val todayStr = stringResource(R.string.chat_date_today)
    val yesterdayStr = stringResource(R.string.chat_date_yesterday)
    // TASK-553: the draft and the reply it answers live in the store
    // (`rememberDraft`), not in the saved-state `Bundle`
    // (`CHAT-DRAFT-AND-SEARCH-IN-SAVED-INSTANCE-STATE`: that leaves the process
    // in the clear). So they survive leaving for the verify screen, the app
    // lock and the death of the process.
    val chatDraft = rememberDraft(DraftChatKind.DIRECT, peerHashHex, PendingReplyCodec)
    var draft by chatDraft::text
    // MSGR-EPHEMERAL E1b-UI: per-chat TTL for disappearing messages. Seeded from sealed-
    // prefs; re-seeded when the chat changes (key peerHashHex). This screen is
    // the only mutator, so a global rev (like verifyRev) is not needed.
    var ttlMenuOpen by remember { mutableStateOf(false) }
    var ttlSel by remember(peerHashHex) {
        mutableStateOf(nodeVm.contacts.contactTtlSeconds(peerHashHex))
    }
    // MSGR-BLOCK (mute-only): local mute state, like ttlSel
    // (sealed-prefs; reset by peerHashHex). TASK-678: the contact card sets
    // both as well; it covers this screen, which reads them again on return.
    var muted by remember(peerHashHex) {
        mutableStateOf(nodeVm.contacts.isContactMuted(peerHashHex))
    }
    // MSGR-REPLY R3: the quoted message, per chat; part of the draft (TASK-553).
    var pendingReply by chatDraft::reply
    // MSGR-EDITDEL B5: state for EditDialog (opened by tapping Edit
    // in the Bubble menu; closed after save/cancel).
    // TASK-633 п.9: the edit dialog and its text outlive a rotation; the
    // text stays out of the saved-state Bundle (KeptInput).
    val editing = rememberKeptInput("edit-message:$peerHashHex")
    val editingMsg = editing.target?.let { id -> messages.firstOrNull { it.id == id } }
    // TASK-417: the message whose "Delete" waits for confirmation.
    var deletingMsg by remember(peerHashHex) { mutableStateOf<ChatMsg?>(null) }
    // MSGR-ATTACH R4c (P1): system photo picker (no runtime-
    // permission). Selection → read bytes + mime → send as
    // FIELD_IMAGE (small: opportunistic; large: honest FAILED,
    // Resource-over-Link = R4b-integ carry).
    val ctx = LocalContext.current
    val resources = LocalResources.current
    // IFACE-BACKING: persistent UI settings (background wallpaper + read/delivery-
    // detail of bubbles). Snapshot state → live recomposition on change.
    val iface = remember(ctx) { MinApp.from(ctx).interfaceStore }
    // SEC-15 TOFU: if the contact is unverified and the user has not yet confirmed
    // (needsUnverifiedConfirm), sending is deferred — we keep the action
    // and show a dialog before the 1st send. After "Send" we set the ack and
    // run the action; verified/ack make the flag stale (the dialog disappears).
    var pendingSend by remember(peerHashHex) { mutableStateOf<(() -> Unit)?>(null) }
    // TASK-457: a note in Saved goes to nobody, so nothing to confirm.
    val guardedSend: (() -> Unit) -> Unit = { action ->
        if (!isSaved && nodeVm.contacts.needsUnverifiedConfirm(peerHashHex)) pendingSend = action else action()
    }
    // TASK-457: the message whose "Forward" picks a chat.
    var forwarding by remember(peerHashHex) { mutableStateOf<ChatMsg?>(null) }
    // MEDIA-IMAGE-RECOMPRESS: a photo no longer goes out byte-for-byte as the
    // camera wrote it. We shrink it before sending (two orders of magnitude in packet count),
    // but the choice stays with the person — the decision of 2026-08-22: silent
    // quality degradation is dishonest. The dialog shows the cost of both options.
    // TASK-727: the picked photo and the choices in its preview outlive a
    // recreated activity (rotation, theme): a view model of the screen.
    val pendingPhoto = rememberPendingPhoto(peerHashHex)
    // TASK-810: a photo picked as "File" waits for its "Remove metadata" choice.
    val pendingFile = rememberPendingFile(peerHashHex)

    // TASK-190: reading the picked file and re-encoding the image run off the
    // main thread — a camera photo is megabytes and a decode+encode pass.
    val pickScope = rememberCoroutineScope()

    // TASK-708: a picture inline under the cap; an original over it by reference.
    // TASK-713/716: without the place it was taken unless the original was chosen
    // by hand; TASK-715: then on request (`pictureSend`, which works off the main
    // thread; the chat state is touched back on it). A part cut off was said in
    // the preview before the send, and nothing is said after it (decision
    // 2026-12-14).
    fun sendPicture(uri: android.net.Uri, type: String, bytes: ByteArray, choice: PhotoChoice) {
        val limits = MinApp.from(ctx).fileLimitsStore
        pickScope.launch {
            when (val send = pictureSend(type, bytes, isSaved, choice, limits::refusesSend)) {
                PictureSend.Refused -> nodeVm.showError(R.string.image_send_original_over_limit)
                PictureSend.Unclean -> nodeVm.showError(R.string.photo_clean_refused)
                is PictureSend.File -> guardedSend {
                    nodeVm.messaging.sendFile(peerHashHex, uri, draft.trim(), pendingReply, stripped = send.bytes)
                    draft = ""
                    pendingReply = null
                }
                is PictureSend.Inline -> guardedSend {
                    nodeVm.messaging.attach(
                        peerHashHex, isSaved, draft.trim(), pendingReply, image = send.type to send.bytes,
                    )
                    draft = ""
                    pendingReply = null
                }
            }
        }
    }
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
                    // Not an image — it is more honest to send nothing than garbage,
                    // and to say so (TASK-554: this used to end in silence).
                    encoded == null -> undecodableImageNotice(encoded)?.let(nodeVm::showError)
                    // TASK-691: every picked picture shows before it leaves, so its
                    // caption is seen. One the shrinking did not make smaller has no
                    // choice there and still goes as the picked file's own bytes
                    // (TASK-708: an animation kept as is can be over the inline cap).
                    else -> pendingPhoto.show(PendingPhoto.Picked(bytes, encoded, uri))
                }
            }
        }
    }
    // TASK-334: "File" in the paperclip goes by reference, whatever its
    // size: the picked file's descriptor is sealed by the core, never read
    // into the heap, and the recipient pulls the content.
    // TASK-715, TASK-810: byte for byte unless the per-send flag removes a photo's metadata.
    val sendPickedFile: (Uri, Boolean) -> Unit = { uri, removeLocation ->
        guardedSend {
            // TASK-457: in Saved the file is sealed the same way and a note names it.
            if (isSaved) {
                nodeVm.messaging.saveNoteFile(peerHashHex, uri, draft.trim(), removeLocation)
            } else {
                nodeVm.messaging.sendFile(peerHashHex, uri, draft.trim(), pendingReply, removeLocation = removeLocation)
            }
            draft = ""
            pendingReply = null
        }
    }
    val pickFile = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent(),
    ) { uri ->
        // TASK-810: a photo asks whether to remove its metadata; anything else goes at once.
        if (uri != null) pickScope.launch {
            val photo = photoPicked(ctx.contentResolver, uri)
            if (photo != null) pendingFile.show(photo) else sendPickedFile(uri, false)
        }
    }
    // TASK-335 / TASK-415: the open picture and video live in the process
    // (they survive rotation and are purged by the lock and logout).
    val viewer = remember(ctx) { MinApp.from(ctx).mediaViewer }
    val youLabel = stringResource(R.string.voice_author_you)
    val latestMessages by rememberUpdatedState(messages)
    // TASK-334: a file bubble's taps. Open hands the chosen app a virtual
    // file, share a plain copy in Download/Min (TASK-443); with no app for
    // the type the user is told so.
    val fileActions = remember(nodeVm, ctx) {
        val files = nodeVm.files
        fun launch(intent: android.content.Intent?, chooser: Boolean) = startOutside(ctx, intent, chooser)
        FileRefActions(
            info = files::info,
            localFrame = files::localFrame,
            download = files::download,
            pause = files::pause,
            open = { id -> pickScope.launch { launch(files.openIntent(id), chooser = false) } },
            play = { id ->
                pickScope.launch {
                    val video = files.playable(id)
                    if (video != null) {
                        val msg = latestMessages.lastOrNull { it.fileIdHex == id }
                        viewer.openVideo(video, mediaOrigin(msg, peerName, youLabel))
                    } else {
                        launch(files.openIntent(id), chooser = false)
                    }
                }
            },
            share = { id -> pickScope.launch { launch(files.shareIntent(id), chooser = true) } },
            save = { id -> files.save(id) },
            upload = files::upload,
            cancelUpload = files::cancelUpload,
            uploadByHand = files::uploadByHand,
            picture = files::pictureBytes,
            // TASK-710: a picture file opens where an inline picture does.
            openPicture = { id ->
                pickScope.launch {
                    val bytes = files.pictureBytes(id)
                    if (bytes != null) {
                        val msg = latestMessages.lastOrNull { it.fileIdHex == id }
                        viewer.openImage(bytes, mediaOrigin(msg, peerName, youLabel), fileIdHex = id)
                    } else {
                        launch(files.openIntent(id), chooser = false)
                    }
                }
            },
        )
    }
    // TASK-667: the thumbnails of reply quotes, from the chat as it is now.
    val quoteThumbs = remember(nodeVm, peerHashHex, isSaved) {
        QuoteThumbs(
            find = { id -> latestMessages.firstOrNull { it.id == id } },
            attachment = { m -> nodeVm.messaging.attachmentLoader(peerHashHex, isSaved, m) },
            fileInfo = nodeVm.files::info,
        )
    }
    var attachMenu by remember { mutableStateOf(false) }
    // MSGR-VOICE: a voice note, voice_<ts>.ogg (fallback .m4a). TASK-670: held on
    // the mic of the input bar, Telegram's way, instead of a modal dialog.
    // TASK-332: it goes as sendVoice, marked as a note; the note carries no
    // caption, so the draft stays in the field.
    val voiceHold = rememberVoiceHold { filename, bytes ->
        guardedSend {
            nodeVm.messaging.attach(
                peerHashHex, isSaved, "", pendingReply, file = filename to bytes, voice = true,
            )
            pendingReply = null
        }
    }
    val listState = rememberLazyListState()
    // Unit 13: search WITHIN this chat. State is per-chat (key
    // peerHashHex), like ttlSel — changing the chat must reset it.
    var searchOpen by rememberSaveable(peerHashHex) { mutableStateOf(false) }
    // The search query is user text, just like the draft
    // (usually a name or a phrase from the conversation); see the comment on `draft`.
    var searchQuery by remember(peerHashHex) { mutableStateOf("") }
    // TASK-668: the result whose message the feed shows after a tap on it;
    // the query stays, and Back or a new query returns to the results.
    var shownHit by remember(peerHashHex) { mutableStateOf<MsgSearchResult?>(null) }
    // TASK-190: Back closes the search before it leaves the chat.
    BackHandler(enabled = searchOpen) {
        if (shownHit != null) {
            shownHit = null
        } else {
            searchOpen = false
            searchQuery = ""
        }
    }
    // Debounce as in the chat list: decode-on-query decrypts bodies, and calling
    // FFI on every character is expensive.
    val search = rememberSearch(searchQuery, key = peerHashHex) { q, cursor: SearchCursor? ->
        nodeVm.messaging.searchInChat(peerHashHex, q, cursor)
    }

    // TASK-418: on screen = resumed, so the receipt also goes when the app comes
    // back to the foreground on this chat, and a message landing while it is on
    // screen is acknowledged at once (`NodeViewModel`, `LxmfReceived`).
    LifecycleResumeEffect(peerHashHex) {
        nodeVm.messaging.markRead(peerHashHex)
        // MSGR-READ: notify the peer that we have read its messages.
        // FFI silently drops if NotRunning / no-path / empty inbox.
        nodeVm.signals.onChatVisible(peerHashHex)
        onPauseOrDispose { nodeVm.signals.onChatHidden(peerHashHex) }
    }
    // SCRSEC-2 A: chat opened/closed — the VM sends the peer our toggle A (min:noss) and
    // remembers the active peer for announce-resend (robustness).
    DisposableEffect(peerHashHex) {
        nodeVm.signals.onChatOpened(peerHashHex)
        // SCRSEC-2 M3: we listen for screenshots while the chat is open (API34+; fires
        // only if the screen is NOT FLAG_SECURE) → notify the peer (min:ss_taken).
        (ctx as? MainActivity)?.startScreenshotDetection {
            nodeVm.signals.sendScreenshotTaken(peerHashHex)
        }
        onDispose {
            nodeVm.signals.onChatClosed(peerHashHex)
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
    // TASK-658: a long-pressed message lifts out of the dimmed chat.
    val spotlight = rememberMessageSpotlight()
    // TASK-665: the mini-player leads back to its voice's row.
    VoiceFocusEffect(messages, listState)
    LoadOlderOnScroll(listState, messages.firstOrNull { !it.system }?.id) { nodeVm.messaging.loadOlder(peerHashHex) }
    // TASK-668: the message a search hit leads to is lit for a moment.
    val highlight = rememberFeedHighlight()
    val keyboardGone = rememberKeyboardGone()
    val missed = FollowNewest(
        listState = listState,
        count = messages.size,
        lastKey = messages.lastOrNull()?.id,
        lastIsMine = messages.lastOrNull()?.mine == true,
        // TASK-672: the chat reopens where the reader left it.
        place = rememberFeedPlace(AppContainer.feedPositions, peerHashHex.lowercase(), messages) { it.id },
    )

    // TASK-815: the fill under the whole screen; its pattern under the feed.
    val wallpaper = chatWallpaper(iface.wallpaper, iface.wallpaperPattern)
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(wallpaper.fill)
            .spotlightHost(spotlight),
    ) {
        // header — extracted into ChatHeader (FT-QR-STARTCHAT-CRASH: the monolithic
        // ChatScreen exceeded 256 registers → ART VerifyError on class load;
        // splitting into sub-composables relieves register pressure).
        val presence = presenceOf(peerHashHex, ui.nearby, ui.farContacts, lastMs = 0L)
        ChatHeader(
            peerName = peerName,
            // Unit 16: the counterpart's photo, if they sent one.
            peerPhoto = ui.photoOf(peerHashHex),
            avatarKey = sharedAvatarKey(peerHashHex),
            isSaved = isSaved,
            peerStatus = peerStatus,
            verified = verified,
            presence = presence,
            lastHeardMs = lastHeardMs,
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
                nodeVm.contacts.setContactTtlSeconds(peerHashHex, secs)
                ttlMenuOpen = false
            },
            muted = muted,
            onMutedToggle = {
                muted = !muted
                nodeVm.contacts.setContactMuted(peerHashHex, muted)
                ttlMenuOpen = false
            },
            searchOpen = searchOpen,
            onSearchToggle = {
                searchOpen = !searchOpen
                if (!searchOpen) searchQuery = ""
            },
            onBack = onBack,
            // TASK-691: "Secure connection" and "Ask for a bug report" moved there.
            // TASK-564: the contact's own screen (address, check) from its name.
            onOpenProfile = if (isSaved) null else onVerify,
        )

        if (searchOpen) {
            ChatSearchBar(
                query = searchQuery,
                onQueryChange = {
                    searchQuery = it
                    shownHit = null
                },
                onClear = {
                    searchQuery = ""
                    shownHit = null
                },
            )
        }

        // SEC-15 TOFU: trust banner for an unverified contact. On
        // a name collision (another contact has the same name) we escalate to
        // a substitution warning. Tapping the banner leads to the QR check.
        // TASK-691 (decision 2026-12-13): the plain strip closes with ✕
        // for good in this chat; a name shared with another contact brings it
        // back, loud and without ✕.
        if (!verified && !isSaved) {
            val collision = remember(peerHashHex, verifyRev, ui.nearby, ui.chats) {
                nodeVm.contacts.nameCollision(peerHashHex)
            }
            ChatTrustBanner(
                collision = collision,
                closedAtFirst = { nodeVm.contacts.isTrustBannerClosed(peerHashHex) },
                onClose = { nodeVm.contacts.closeTrustBanner(peerHashHex) },
                onVerify = onVerify,
                key = peerHashHex,
            )
        }

        if (pqBinding == uniffi.min_ffi.PqBinding.CARD_TAKEN) CardTakenNote(peerName)
        if (!isSaved) NoPairNote(peerHashHex, peerName, presence, nodeVm)
        if (!isSaved) ClockOffNote(peerHashHex, peerName)

        // TASK-564: the list area also holds the "N new" pill and the Undo snackbar.
        // TASK-644: the feed runs under the input bar, whose glass blurs it.
        UnderGlassBar(
            ground = wallpaper.fill,
            groundPattern = Modifier.wallpaperPattern(wallpaper),
            modifier = Modifier.weight(1f).fillMaxWidth(),
            content = { barHeight ->
        val mode = when {
            searchOpen && searchQuery.isNotBlank() && shownHit == null -> FeedMode.RESULTS
            messages.isEmpty() -> FeedMode.EMPTY
            else -> FeedMode.FEED
        }
        // TASK-658: new messages arrive in motion, a sent one out of the input bar.
        val arrivals = rememberFeedArrivals(messages)
        // TASK-691: the one bubble that says how long it waits; TASK-711: and the one that says why it failed.
        val wordsIds = remember(messages) { setOfNotNull(lastWaitingId(messages), lastFailedId(messages)) }
        val highlightColor = MaterialTheme.colorScheme.primary.copy(alpha = HIGHLIGHT_ALPHA)
        AnimatedContent(mode, Modifier.fillMaxSize(), transitionSpec = { MinMotion.contentSwap() }, label = "chat-feed") { shown ->
            if (shown == FeedMode.RESULTS) {
                // Results mode: the chat feed is replaced by matches. TASK-668:
                // a tap on one shows the feed at its message, lit for a moment;
                // older history is read first when the chat does not hold it.
                ChatSearchResults(
                    search = search,
                    todayStr = todayStr,
                    yesterdayStr = yesterdayStr,
                    modifier = Modifier.fillMaxSize().chatTag(ChatElement.SEARCH_RESULTS),
                    query = searchQuery,
                    onHit = { hit ->
                        shownHit = hit
                        pickScope.launch {
                            openHit(
                                jump = {
                                    jumpToHit(
                                        hit,
                                        { latestMessages },
                                        { from -> nodeVm.messaging.loadChatBack(peerHashHex, from) },
                                        listState,
                                        highlight,
                                        keyboardGone,
                                    )
                                },
                                onMissed = { if (shownHit == hit) shownHit = null },
                                say = { chatSnackbar.showSnackbar(resources.getString(R.string.chat_search_hit_gone)) },
                            )
                        }
                    },
                )
            } else if (shown == FeedMode.EMPTY) {
                EmptyChatHint(if (isSaved) null else presence, peerName, ui.activeNodes.isNotEmpty(), Modifier.padding(bottom = barHeight))
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(
                        top = MinSpacing.s12,
                        bottom = MinSpacing.s12 + barHeight,
                    ),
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
                        Bubble(
                            msg,
                            wordsShown = msg.id in wordsIds,
                            // TASK-691: details of a message; a note in Saved went nowhere.
                            // TASK-812: an incoming one's too, to say how it came.
                            detailsTo = peerName.takeIf { !isSaved },
                            modifier = Modifier
                                .highlighted(highlight, msg.id, highlightColor)
                                .arrival(arrivals, msg.id, if (msg.mine) barHeight else MinMotion.ArrivalRise),
                            spotlight = spotlight,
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
                            // TASK-834: the one read setting; not sending — not seeing.
                            showRead = MinApp.from(ctx).sendReadReceipts,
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
                            onRetry = { nodeVm.messaging.retry(peerHashHex, msg) },
                            channelJoins = ui.channelJoins,
                            onJoinChannel = { link -> nodeVm.channels.introduceChannel(link) },
                            onOpenChannel = onOpenChannel,
                            voiceChat = voiceChat,
                            voiceQueue = voiceQueue,
                            // TASK-426: the dot on ours follows the read ✓✓ (the
                            // same setting); TASK-446: the dot on theirs is the
                            // user's own and goes on the start. The Saved chat
                            // has no listener.
                            voiceUnheard = !isSaved &&
                                showsUnheardDot(msg, MinApp.from(ctx).sendReadReceipts),
                            onVoiceStarted = msg.lxmfTimestampF64?.takeIf { !msg.mine && !isSaved }?.let { ts ->
                                {
                                    nodeVm.messaging.markVoiceHeardHere(peerHashHex, ts)
                                    nodeVm.signals.onVoiceStarted(peerHashHex, ts)
                                }
                            },
                            onOpenImage = { bytes -> viewer.openImage(bytes, mediaOrigin(msg, peerName, youLabel)) },
                            fileRef = msg.fileIdHex?.let { id ->
                                { chipModifier ->
                                    FileRefChip(
                                        fileIdHex = id,
                                        fallbackName = msg.fileName,
                                        // TASK-457: a note's file went to nobody; no
                                        // "the peer has it" or upload lines.
                                        mine = msg.mine && !isSaved,
                                        live = ui.fileTransfers[id],
                                        peerReceived = ui.filePeerProgress[id],
                                        peerHasIt = id in ui.filesPeerHas,
                                        liveUpload = ui.fileUploads[id],
                                        epoch = ui.filesEpoch,
                                        actions = fileActions,
                                        modifier = chipModifier,
                                    )
                                }
                            } ?: msg.takeIf { it.preparing }?.let { m ->
                                // TASK-442: the bubble shows before the core has sealed the file.
                                { chipModifier ->
                                    PreparingFileChip(
                                        m.fileName.orEmpty(),
                                        (m.fileSize ?: 0).toLong(),
                                        onCancel = { nodeVm.messaging.cancelPreparingFile(peerHashHex, m.id) },
                                        modifier = chipModifier,
                                    )
                                }
                            },
                            onReply = {
                                pendingReply = msg.pendingReply()
                            },
                            // TASK-433: the quote comes from the target in this
                            // chat; a tap scrolls to it when it is loaded.
                            quote = quoteView(msg, messages),
                            quoteThumbs = quoteThumbs,
                            onQuoteClick = replyScroll(msg, messages) { target ->
                                pickScope.launch {
                                    val i = reachReplyTarget(target, { latestMessages }) {
                                        nodeVm.messaging.loadOlder(peerHashHex)
                                    }
                                    if (i >= 0) listState.animateScrollToItem(i)
                                }
                            },
                            // MSGR-REACT (v9): the React menu is available if the
                            // row has a wire-ts (legacy/pre-v8 ⇒ null ⇒
                            // Bubble hides the item itself).
                            onReact = msg.lxmfTimestampF64?.let { ts ->
                                { emoji -> nodeVm.signals.react(peerHashHex, ts, emoji) }
                            },
                            // MSGR-EDITDEL B5: Edit/Delete are available only
                            // for my own messages with a wire-ts (mirror REACT).
                            onEdit = if (msg.mine && msg.lxmfTimestampF64 != null) {
                                {
                                    editing.target = msg.id
                                    editing.open = true
                                }
                            } else null,
                            onDelete = when {
                                // Unit 12: a note is deleted locally by sendId —
                                // the chat path `deleteMessage` does not apply here
                                // (a note has no wire-ts and no addressee).
                                isSaved -> msg.sendId?.let { sid -> { noteUndo.delete(sid) } }
                                // TASK-417: any 1:1 message, ours (even before its
                                // stamp) or the peer's, after a confirmation.
                                else -> msg.deleteRef()?.let { { deletingMsg = msg } }
                            },
                            // TASK-457: "Forward" to Saved or a contact, in any
                            // chat. Unit 15 (FWD-POLICY): if the counterpart asked
                            // not to forward (`min:nofwd`), the item is hidden for
                            // THEIR messages; one's own always go. A file's "Share"
                            // and "Save to Downloads" are not covered (TASK-429).
                            // TASK-564: copy follows the forward policy — a text
                            // the peer asked not to pass on is not handed to the clipboard.
                            onCopy = if (msg.shownText().isNotBlank() && forwardOffered(msg, peerHashHex in ui.noForwardPeers)) {
                                { copyMessageText(ctx, msg.shownText()) }
                            } else null,
                            onForward = if (forwardOffered(msg, peerHashHex in ui.noForwardPeers)) {
                                { forwarding = msg }
                            } else null,
                            // PROD-ANDROID-ATTACH-RAM: lazy loader of bytes
                            // of an attachment (Bubble calls it only when there is an attachment
                            // without
                            // bytes = history). Row key = lxmfTimestampF64;
                            // null ⇒ no lazy path (Bubble falls back to live bytes).
                            // TASK-457: a note has no stamp; it reads by its send id.
                            loadAttachment = nodeVm.messaging.attachmentLoader(peerHashHex, isSaved, msg),
                        )
                    }
                }
            }
        }
        NewMessagesPill(
            missed,
            listState,
            Modifier.align(Alignment.BottomCenter).padding(bottom = MinSpacing.s12 + barHeight).chatTag(ChatElement.NEW_MESSAGES),
        )
        MinSnackbarHost(chatSnackbar, modifier = Modifier.align(Alignment.BottomCenter).padding(bottom = barHeight))
        },
        ) { backdrop ->

        // Unit 13: in search mode the composer is hidden entirely. Leaving it
        // would allow sending a message to a chat whose feed is not currently
        // visible: the bubble would go into an invisible feed, and nothing on screen would
        // change — "the message vanished" for no reason.
        if (!searchOpen) {
            // MSGR-REPLY R3: quote strip above the composer. pendingReply
            // is truncated in send() (single-cap) — here it is ellipsized to 1 line.
            // TASK-667: with the thumbnail or icon of what the target carries.
            pendingReply?.let { reply ->
                ReplyComposerStrip(reply.quoteView(), quoteThumbs, onCancel = { pendingReply = null })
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
                    if (it.isNotEmpty() && !isSaved) nodeVm.signals.sendTyping(peerHashHex)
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
                voice = voiceHold,
                backdrop = backdrop,
                hint = if (isSaved) {
                    stringResource(R.string.saved_hint)
                } else {
                    stringResource(R.string.chat_input)
                },
                onSend = {
                    if (isSaved) {
                        nodeVm.messaging.saveNote(draft.trim())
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
                        nodeVm.messaging.send(peerHashHex, draft.trim(), pendingReply)
                        draft = ""
                        pendingReply = null
                    }
                },
            )
        }
        }

        // MSGR-EDITDEL B5: Edit dialog (opened from Bubble long-press →
        // "Edit"). Pre-filled with the current editContent ?: text; save → sendEdit.
        editingMsg?.takeIf { editing.open }?.let { m ->
            if (editing.text == null) editing.text = m.shownText()
            EditMessageDialog(
                original = m.shownText(),
                text = editing.textOrEmpty,
                onText = { editing.text = it },
                onSave = { edited ->
                    nodeVm.messaging.sendEdit(peerHashHex, m.lxmfTimestampF64, edited)
                    editing.clear()
                },
                onDismiss = { editing.clear() },
            )
        }

        deletingMsg?.let { m ->
            DeleteMessageDialog(
                onDelete = { forEveryone ->
                    nodeVm.messaging.deleteMessage(peerHashHex, m, forEveryone)
                    deletingMsg = null
                },
                onDismiss = { deletingMsg = null },
            )
        }

        // TASK-335: a video Media3 cannot play goes to another app instead.
        // TASK-445: the open picture leaves the chat the way a file does.
        MediaViewerHost(
            viewer,
            fileActions,
            onSharePicture = { open ->
                val picture = pictureExport(open.bytes, open.origin.timeMs)
                startOutside(ctx, nodeVm.files.shareIntent(picture), chooser = true)
            },
            onSavePicture = { open -> nodeVm.files.save(pictureExport(open.bytes, open.origin.timeMs)) },
        )

        // MEDIA-IMAGE-RECOMPRESS, TASK-691: the photo preview — shrunk by default,
        // the original behind a long press on Send, the draft as its caption in
        // view. Both choices go through guardedSend — the TOFU confirmation is
        // not bypassed by an attachment.
        pendingPhoto.picked?.let { picked ->
            PhotoSendHost(
                pendingPhoto, isSaved, draft,
                onCaption = { draft = it },
                onDismiss = { pendingPhoto.clear() },
            ) { type, bytes, choice ->
                pendingPhoto.clear()
                // TASK-708: a camera original is megabytes, over the inline cap.
                sendPicture(picked.uri, type, bytes, choice)
            }
        }

        // TASK-810: the "Remove metadata" choice of a photo picked as "File";
        // its Send goes through guardedSend too.
        FileSendHost(pendingFile, onSend = sendPickedFile)

        // SEC-15 TOFU: confirmation dialog before the 1st send
        // to an unverified contact. "Send" → ack + run
        // the deferred action; "Verify" → QR check; scrim/back → cancel.
        pendingSend?.let { action ->
            UnverifiedSendDialog(
                peerName = peerName,
                onSendAnyway = {
                    nodeVm.contacts.ackUnverified(peerHashHex)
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

        forwarding?.let { m ->
            ForwardHost(nodeVm, peerHashHex, isSaved, m, onDone = { forwarding = null })
        }
    }
}

/**
 * TASK-457: the composer's picture or voice note goes to the peer, or in
 * Saved into a note kept in its own row; nothing reaches the wire from Saved.
 */
private fun MessageActions.attach(
    peerHashHex: String,
    isSaved: Boolean,
    text: String,
    reply: PendingReply?,
    image: Pair<String, ByteArray>? = null,
    file: Pair<String, ByteArray>? = null,
    voice: Boolean = false,
) {
    if (isSaved) {
        saveNoteInline(text, image = image, file = file, voice = voice)
    } else {
        send(peerHashHex, text, reply, image = image, file = file, voice = voice)
    }
}

/**
 * PROD-ANDROID-ATTACH-RAM: the lazy loader of [msg]'s attachment bytes, by
 * its stamp; TASK-457: a note has no stamp and reads by its send id. `null`
 * when the row can be named neither way.
 */
internal fun MessageActions.attachmentLoader(
    peerHashHex: String,
    isSaved: Boolean,
    msg: ChatMsg,
): (suspend () -> AttachmentBlob?)? = if (isSaved) {
    msg.sendId?.let { sid -> { loadNoteAttachment(sid) } }
} else {
    msg.lxmfTimestampF64?.let { ts -> { loadAttachment(peerHashHex, msg.mine, ts) } }
}

/**
 * TASK-457: "Forward" of [msg] from the chat [fromPeer]: the chat picker,
 * then, for a contact not yet verified and not yet confirmed, the SEC-15
 * question before the first send — a forward is a send like any other.
 */
@Composable
private fun ForwardHost(
    nodeVm: NodeViewModel,
    fromPeer: String,
    fromSaved: Boolean,
    msg: ChatMsg,
    onDone: () -> Unit,
) {
    val ui by nodeVm.state.collectAsStateWithLifecycle()
    var confirming by remember(msg.id) { mutableStateOf<ContactRow?>(null) }
    val saved = ui.savedChatHash
    val go: (String, Boolean) -> Unit = { to, toSaved ->
        nodeVm.messaging.forward(fromPeer, fromSaved, msg, to, toSaved)
        onDone()
    }
    val target = confirming
    if (target != null) {
        UnverifiedSendDialog(
            peerName = target.name,
            onSendAnyway = {
                nodeVm.contacts.ackUnverified(target.hash)
                go(target.hash, false)
            },
            onVerify = null,
            onDismiss = onDone,
        )
        return
    }
    val contacts = remember(saved, ui.contacts, ui.blocked, ui.nearby, ui.farContacts, ui.chats) {
        forwardTargets(saved, ui.contactRows()) {
            it.hash
        }
    }
    ForwardSheet(
        showSaved = !fromSaved && saved != null,
        contacts = contacts,
        onDismiss = onDone,
        onSaved = { saved?.let { go(it, true) } },
        onContact = { row ->
            if (nodeVm.contacts.needsUnverifiedConfirm(row.hash)) confirming = row else go(row.hash, false)
        },
    )
}

/**
 * TASK-691 (decision 2026-12-13): whether the trust strip shows. A
 * contact not verified shows it until it is closed; a name shared with
 * another contact shows it whatever was closed — that is the one case the
 * strip is there for.
 */
internal fun trustBannerShown(verified: Boolean, collision: Boolean, closed: Boolean): Boolean =
    !verified && (collision || !closed)

/**
 * SEC-15 TOFU: trust banner under the chat header for an unverified
 * contact. Base view — neutral "verify by QR"; on [collision]
 * (another contact has the same name, [ContactActions.nameCollision]) —
 * escalation to a red warning about possible substitution. S8c: a key change
 * yields a new dest-hash (= a new contact), so the only real
 * TOFU vector here is a name substitution. Tap leads to the QR check ([onVerify]).
 * TASK-691: the neutral strip has ✕; closed, it stays closed for this
 * contact ([closedAtFirst] reads the kept mark, [onClose] keeps it). The
 * red one has no ✕.
 * Extracted into a separate composable for ChatScreen register pressure (ART 256).
 */
@Composable
internal fun ChatTrustBanner(
    collision: Boolean,
    closedAtFirst: () -> Boolean,
    onClose: () -> Unit,
    onVerify: () -> Unit,
    key: String,
) {
    var closed by remember(key) { mutableStateOf(closedAtFirst()) }
    if (!trustBannerShown(verified = false, collision = collision, closed = closed)) return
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
            .chatTag(ChatElement.TRUST_BANNER)
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .clickable(role = Role.Button, onClick = onVerify)
            .padding(start = MinSpacing.s16, end = if (collision) MinSpacing.s16 else MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Icon(MinIcons.Shield, null, tint = tint, modifier = Modifier.size(16.dp))
        Text(
            text = text,
            color = tint,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.weight(1f).padding(vertical = MinSpacing.s8),
        )
        if (!collision) {
            IconButton(
                onClick = {
                    closed = true
                    onClose()
                },
                modifier = Modifier.chatTag(ChatElement.TRUST_BANNER_CLOSE),
            ) {
                Icon(MinIcons.X, stringResource(R.string.sec_unverified_banner_close), tint = tint, modifier = Modifier.size(18.dp))
            }
        }
    }
}

/**
 * TASK-691 §7: the empty chat says what happens next, by where the peer is
 * ([presence]; `null` in Saved, which keeps its plain line). TASK-925: with no
 * node on ([hasNode]) a person out of reach never "comes online" here — the
 * message goes when the phones meet, and the line says so.
 */
@Composable
internal fun EmptyChatHint(presence: org.min.android.ui.nearby.Presence?, peerName: String, hasNode: Boolean, modifier: Modifier = Modifier) {
    val text = when (presence) {
        null -> stringResource(R.string.chat_empty)
        is org.min.android.ui.nearby.Presence.Near -> stringResource(R.string.chat_empty_near, peerName)
        org.min.android.ui.nearby.Presence.Far -> stringResource(R.string.chat_empty_online, peerName)
        is org.min.android.ui.nearby.Presence.Away ->
            stringResource(if (hasNode) R.string.chat_empty_away else R.string.chat_empty_away_no_node, peerName)
    }
    Box(modifier = modifier.fillMaxSize().padding(horizontal = MinSpacing.s32), contentAlignment = Alignment.Center) {
        // TASK-814: on the feed, so on the wallpaper — it takes the feed pill.
        Text(
            text,
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .chatTag(ChatElement.EMPTY_HINT)
                .clip(MinShapes.datePill)
                .background(feedPill(MaterialTheme.colorScheme.surface))
                .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s4),
        )
    }
}

/**
 * TASK-691: the photo preview with what it needs from the app — the file
 * send limit the original is held to.
 */
@Composable
private fun PhotoSendHost(
    state: PendingPhoto,
    isSaved: Boolean,
    caption: String,
    onCaption: (String) -> Unit,
    onDismiss: () -> Unit,
    onSend: (type: String, bytes: ByteArray, choice: PhotoChoice) -> Unit,
) {
    val ctx = LocalContext.current
    val limits = MinApp.from(ctx).fileLimitsStore
    val original = state.picked?.original ?: return
    PhotoSendPreview(
        state = state,
        caption = caption,
        onCaption = onCaption,
        originalRefused = imageRoute(original.size.toLong(), isSaved, true, limits::refusesSend) == ImageRoute.REFUSED,
        limitText = humanSize(ctx, limits.limits.maxSendBytes.toLong()),
        onSend = onSend,
        onDismiss = onDismiss,
    )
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
    // TASK-457: `null` for a forward, whose target's check is not this
    // chat's; the button then cancels.
    onVerify: (() -> Unit)?,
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
            DialogGhostButton(onClick = onVerify ?: onDismiss) {
                Text(stringResource(if (onVerify != null) R.string.sec_verify_now else R.string.cancel))
            }
        },
    )
}

/**
 * SCRSEC-2 M3: a service row in the chat (e.g. "N took a screenshot") — centered
 * small grey text without a bubble, on the feed pill (TASK-814). Rendered for [ChatMsg.system].
 */
@Composable
private fun SystemLine(text: String) {
    Box(
        modifier = Modifier
            .chatTag(ChatElement.SYSTEM_LINE)
            .fillMaxWidth()
            .padding(vertical = MinSpacing.s8, horizontal = MinSpacing.s24),
        contentAlignment = Alignment.Center,
    ) {
        // TASK-814: on the wallpaper, so on the feed pill as the date is, in
        // the date's tone (the third one would need an all but opaque pill).
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.minColors.text2,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .clip(MinShapes.datePill)
                .background(feedPill(MaterialTheme.colorScheme.surface))
                .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s4),
        )
    }
}

/**
 * UI-REDESIGN M2: centered "pill" date separator (Telegram-style).
 */
@Composable
private fun DatePill(label: String) {
    Box(
        modifier = Modifier.chatTag(ChatElement.DATE_PILL).fillMaxWidth().padding(vertical = MinSpacing.s8),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .clip(MinShapes.datePill)
                .background(feedPill(MaterialTheme.colorScheme.surface))
                .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s4),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.minColors.text2,
            )
        }
    }
}

/** Date-pill label: "Today"/"Yesterday"/date (with year if it is not the current one). */
internal fun dateLabel(context: Context, ms: Long, today: String, yesterday: String): String {
    val now = System.currentTimeMillis()
    if (sameDay(ms, now)) return today
    if (isYesterday(ms, now)) return yesterday
    return longDate(context, ms, now)
}

/**
 * TASK-515 (5): whether [ms] falls on the calendar day before the day of
 * [now]. "24 hours ago" missed it for an hour on the days the clocks change
 * (a day is 23 or 25 hours long then).
 */
internal fun isYesterday(ms: Long, now: Long): Boolean {
    val dayBefore = java.util.Calendar.getInstance().apply {
        timeInMillis = now
        add(java.util.Calendar.DAY_OF_YEAR, -1)
    }
    return sameDay(ms, dayBefore.timeInMillis)
}

/** TASK-275: tell the user the picked attachment is over [limit] and was not sent. */
/** TASK-554: what to tell when a picked file did not decode as a picture; null when it did. */
internal fun undecodableImageNotice(encoded: ImageAttachment.Encoded?): Int? =
    if (encoded == null) R.string.image_send_undecodable else null

/** TASK-708: how a picked picture leaves the chat. */
internal enum class ImageRoute {
    /** Inside the message, as a picture (`sendLxmf` `image`). */
    INLINE,

    /** By reference through the file path (`sendFile`); the peer pulls it. */
    FILE,

    /** Over this device's file send limit too: not sent, and the chat says why. */
    REFUSED,
}

/**
 * TASK-708: the route of a picture of [size] bytes. A camera original of
 * megabytes is over the inline cap, and the node refused it with a bare
 * "failed" mark; it goes by reference instead, as a picked file does. A note
 * in Saved stays on the device under the store's larger cap, so it keeps the
 * inline path whatever its size.
 *
 * Only an [isOriginal] choice may take the file path: it sends the picked
 * photo's own bytes (TASK-713: with the location cut out, [pictureSend]),
 * so a shrunk choice goes as its own bytes whatever their size.
 */
internal fun imageRoute(
    size: Long,
    isSaved: Boolean,
    isOriginal: Boolean,
    refusesFile: (Long) -> Boolean,
): ImageRoute = when {
    isSaved || !isOriginal || size <= ImageAttachment.MAX_INLINE_BYTES -> ImageRoute.INLINE
    refusesFile(size) -> ImageRoute.REFUSED
    else -> ImageRoute.FILE
}

/** TASK-716: how the picture to send was chosen in the photo preview. */
internal enum class PhotoChoice(val isOriginal: Boolean) {
    /** The shrunk picture, the default. */
    SHRUNK(false),

    /** The picked file's own bytes, with no choice shown: shrinking did not make it smaller. */
    ONLY(true),

    /** The original, chosen by hand (long press on Send): byte for byte. */
    ORIGINAL(true),

    /** TASK-715: the original, its metadata removed on request ([PhotoMetadata.cleanOrCut]). */
    ORIGINAL_CLEANED(true),
}

/** TASK-713: what leaves for a picked picture, and how ([imageRoute]). */
internal sealed interface PictureSend {
    /** Inside the message, as a picture. */
    class Inline(val type: String, val bytes: ByteArray) : PictureSend

    /**
     * By reference: [bytes] are sealed through the file path in place of the
     * picked file; `null` seals the picked file itself (TASK-716: the
     * original chosen by hand).
     */
    class File(val bytes: ByteArray?) : PictureSend

    /** Over this device's file send limit: not sent, and the chat says why. */
    data object Refused : PictureSend

    /** TASK-715: the metadata was asked off and could not be removed: not sent, and the chat says why. */
    data object Unclean : PictureSend
}

/**
 * What leaves for a picked picture, by its [choice], on either route.
 *
 * - TASK-713 (decision 2026-12-13): a picture the person did not choose
 *   as the original leaves without its location, cut out of the metadata
 *   ([PhotoLocation.strip]); the image data is not re-encoded. A shrunk
 *   picture is stripped too: it is a re-encode that carries no metadata on
 *   the host, and the device's encoder is not measured.
 * - TASK-716 (decision 2026-12-13): the original chosen by hand goes
 *   byte for byte, like "File" — the strip loses a motion photo's video and
 *   the HDR layer. On the file route the picked file itself is sealed.
 * - TASK-715: the original with its metadata removed on request
 *   ([PhotoMetadata.cleanOrCut]): the video and the HDR layer stay; a part
 *   that does not clean is cut — the preview said so before the send
 *   ([originalNote]); a picture that does not clean at all is not sent.
 *
 * Suspends: the cut copies the picture, up to `MAX_SOURCE_BYTES`, and runs
 * off the main thread whoever calls it (`BlockingKdfPolicyTest`).
 */
internal suspend fun pictureSend(
    type: String,
    bytes: ByteArray,
    isSaved: Boolean,
    choice: PhotoChoice,
    refusesFile: (Long) -> Boolean,
): PictureSend {
    val out = when (choice) {
        PhotoChoice.ORIGINAL -> bytes
        PhotoChoice.ORIGINAL_CLEANED ->
            when (val scrubbed = PhotoMetadata.cleanOrCut(bytes)) {
                is PhotoLocation.Scrubbed.Whole -> scrubbed.bytes
                is PhotoLocation.Scrubbed.Cut -> scrubbed.bytes
                is PhotoLocation.Scrubbed.Refused -> return PictureSend.Unclean
            }
        PhotoChoice.SHRUNK, PhotoChoice.ONLY -> withContext(Dispatchers.Default) { PhotoLocation.strip(bytes) }
    }
    return when (imageRoute(out.size.toLong(), isSaved, choice.isOriginal, refusesFile)) {
        ImageRoute.INLINE -> PictureSend.Inline(type, out)
        ImageRoute.FILE -> PictureSend.File(if (choice == PhotoChoice.ORIGINAL) null else out)
        ImageRoute.REFUSED -> PictureSend.Refused
    }
}

private fun refuseTooLarge(ctx: android.content.Context, limit: Int) {
    // TASK-719 (design audit №7): a Min snackbar, not a system toast.
    MinNotices.say(ctx.getString(R.string.attach_too_large, limit / BYTES_PER_MIB))
}

/** TASK-415: the viewer's panels for [msg] — who sent it, when, its caption. */
/** Hand [intent] to another app; with no app for it the user is told so. */
private fun startOutside(ctx: android.content.Context, intent: android.content.Intent?, chooser: Boolean) {
    if (intent == null) return
    val start = if (chooser) android.content.Intent.createChooser(intent, null) else intent
    try {
        ctx.startActivity(start)
    } catch (_: android.content.ActivityNotFoundException) {
        MinNotices.say(ctx.getString(R.string.file_no_app))
    }
}

private fun mediaOrigin(msg: ChatMsg?, peerName: String, you: String) = MediaOrigin(
    sender = if (msg?.mine == true) you else peerName,
    timeMs = msg?.timeMs ?: 0L,
    caption = msg?.text.orEmpty(),
)

/** What the feed area shows; [AnimatedContent] crossfades between them (TASK-605). */
private enum class FeedMode { RESULTS, EMPTY, FEED }
