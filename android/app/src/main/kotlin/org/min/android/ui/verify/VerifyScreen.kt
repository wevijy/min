// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.verify

import org.min.android.ui.components.MinNotices
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalResources
import kotlinx.coroutines.launch
import org.min.android.ui.about.BugReportHost
import org.min.android.ui.about.BugReportRequest
import org.min.android.ui.about.PairCode
import org.min.android.ui.chat.ChatElement
import org.min.android.ui.chat.chatTag
import org.min.android.ui.components.MenuCheck
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.SharedAvatar
import org.min.android.ui.components.sharedAvatarKey
import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.identity.SafetyNumber
import org.min.android.service.NodeViewModel
import org.min.android.service.photoOf
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
import org.min.android.ui.components.AnimatedQr
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.TonalButton
import org.min.android.ui.components.Trailing
import org.min.android.ui.components.Choice
import org.min.android.ui.components.ChoiceValueRow
import org.min.android.ui.chat.EPHEMERAL_CHOICES
import org.min.android.ui.chat.ephemeralLabel
import org.min.android.ui.chats.BlockContactDialog
import org.min.android.ui.chats.DeleteContactDialog
import org.min.android.ui.chats.RenameContactDialog
import org.min.android.ui.contacts.ContactCardSheet
import org.min.android.ui.contacts.CardSheetState
import org.min.android.ui.contacts.CardSheetMode
import org.min.android.ui.nearby.presenceLabel
import org.min.android.ui.nearby.presenceOf
import org.min.android.ui.nfc.NfcExchangeViewModel
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.QrPaper
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.softFill
import androidx.compose.foundation.clickable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.semantics.Role
import androidx.compose.runtime.LaunchedEffect
import org.min.android.ui.chat.ProfilePhotoViewerDialog

/**
 * MSGR-VERIFY, TASK-676 (design page `chats-v1` §4): the contact card,
 * opened from the chat header. Who it is, where it is now and whether it is
 * verified; then the two ways to verify, the surer first:
 *  - **In person:** each scans the other's card → auto-verified (UX-C scan
 *    flow, slice 2c; TASK-633: the scan starts right here).
 *  - **Untrusted channel** (a call): compare the safety number aloud; it
 *    matches ⇒ no MITM ⇒ mark verified by hand.
 * The addresses for matching Min with the CLI come last (TASK-470).
 *
 * The number derives from the pair of dest-hashes, symmetric — the
 * counterpart has the same one. The crypto is sound even without this
 * (announce enforces dest-hash↔pubkey); the screen covers trust in the
 * channel the dest-hash came by.
 */
@Composable
fun VerifyScreen(
    peerHashHex: String,
    peerName: String,
    onBack: () -> Unit,
    nodeVm: NodeViewModel,
    /** TASK-678: the contact was blocked or deleted here; its chat is gone too. */
    onGone: () -> Unit = onBack,
) {
    val vm: VerifyViewModel = viewModel()
    val state by vm.state.collectAsState()
    var verified by rememberSaveable {
        mutableStateOf(nodeVm.contacts.isContactVerified(peerHashHex))
    }
    // TASK-633 п.3: the other side's QR is scanned from here; a QR scan of
    // this contact verifies it.
    var scanning by rememberSaveable { mutableStateOf(false) }
    if (scanning) {
        ContactCardSheet(
            initial = CardSheetState(CardSheetMode.SCAN),
            onDismiss = { scanning = false },
            onOpenChat = { _, _ -> scanning = false },
            onCardImported = { hash, source ->
                nodeVm.contacts.addIntroducedChat(hash, source)
                if (hash == peerHashHex) {
                    verified = nodeVm.contacts.isContactVerified(peerHashHex)
                    scanning = false
                }
            },
            onAddContact = nodeVm.contacts::addContact,
            knownAs = nodeVm.contacts::knownAs,
        )
    }
    val ui by nodeVm.state.collectAsStateWithLifecycle()
    val lastMs = ui.chats.firstOrNull { it.peerHashHex == peerHashHex }?.lastMs ?: 0L
    val where = presenceLabel(presenceOf(peerHashHex, ui.nearby, ui.farContacts, lastMs))
    // TASK-678: the same two settings the chat's «⋮» menu toggles, read from
    // the same store; the chat reads them again when it is back on screen.
    var muted by remember(peerHashHex) { mutableStateOf(nodeVm.contacts.isContactMuted(peerHashHex)) }
    var ttlSeconds by remember(peerHashHex) { mutableStateOf(nodeVm.contacts.contactTtlSeconds(peerHashHex)) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Row(modifier = Modifier.padding(start = MinSpacing.s4, top = MinSpacing.s4)) {
            IconButton(onClick = onBack) {
                Icon(MinIcons.Back, stringResource(R.string.nav_back), tint = MaterialTheme.colorScheme.onSurface)
            }
        }
        PeerCard(
            peerHashHex = peerHashHex,
            peerName = peerName,
            photo = ui.photoOf(peerHashHex),
            fullPhoto = ui.peerPhotos[peerHashHex],
            largePhoto = ui.peerLargePhotos[peerHashHex],
            onPhotoOpened = { nodeVm.openContactPhoto(peerHashHex) },
            where = where,
            verified = verified,
            muted = muted,
            onMuted = {
                muted = it
                nodeVm.contacts.setContactMuted(peerHashHex, it)
            },
            ttlSeconds = ttlSeconds,
            onTtl = {
                ttlSeconds = it
                nodeVm.contacts.setContactTtlSeconds(peerHashHex, it)
            },
            onRename = { nodeVm.contacts.setContactName(peerHashHex, it) },
            onBlock = {
                nodeVm.contacts.setContactBlocked(peerHashHex, true)
                onGone()
            },
            onDelete = {
                nodeVm.contacts.forgetContact(peerHashHex)
                onGone()
            },
            checks = {
                when (val s = state) {
                    is VerifyUi.Loading -> Centered(stringResource(R.string.verify_loading))
                    is VerifyUi.Error -> Centered(stringResource(s.message))
                    is VerifyUi.Ready -> PeerChecks(
                        peerName = peerName,
                        number = rememberSafetyNumber(s.ownDestHashHex, peerHashHex),
                        verified = verified,
                        onVerified = {
                            verified = it
                            nodeVm.contacts.setContactVerified(peerHashHex, it)
                        },
                        onScan = { scanning = true },
                        addresses = { VerifyAddresses(peerHashHex = peerHashHex) },
                        qr = { VerifyCardQr() },
                    )
                }
            },
            // TASK-691 (decision 2026-12-13, question 16): the two
            // items that left the chat's «⋮» menu.
            link = {
                PeerLinkGroup(
                    established = peerHashHex in ui.secureSessions,
                    pending = peerHashHex in ui.securePending,
                    onEstablish = { nodeVm.signals.establishSecure(peerHashHex) },
                    onAskBugReport = { nodeVm.signals.askBugReport(peerHashHex)?.let { PairCode(it, peerHashHex) } },
                )
            },
        )
    }
}

/**
 * TASK-678 (question 6 of the design page `chats-v1`, decisions
 * 2026-12-09 and 2026-12-12): the card top to bottom — who it is; what is
 * done about the person (rename, mute, disappearing messages); the check
 * ([checks]); the connection ([link], TASK-691); then Block and Delete
 * contact in red at the bottom, behind the chat row's confirmations.
 */
@Composable
internal fun PeerCard(
    peerHashHex: String,
    peerName: String,
    photo: ByteArray?,
    where: String,
    verified: Boolean,
    muted: Boolean,
    onMuted: (Boolean) -> Unit,
    ttlSeconds: Int?,
    onTtl: (Int?) -> Unit,
    onRename: (String) -> Unit,
    onBlock: () -> Unit,
    onDelete: () -> Unit,
    checks: @Composable () -> Unit,
    link: @Composable () -> Unit,
    fullPhoto: ByteArray? = null,
    largePhoto: ByteArray? = null,
    onPhotoOpened: () -> Unit = {},
) {
    // TASK-830: the avatar opens the full photo full screen, as in Telegram;
    // the micro-avatar alone is a blur and opens nothing.
    var photoOpen by rememberSaveable(peerHashHex) { mutableStateOf(false) }
    if (photoOpen && fullPhoto != null) {
        LaunchedEffect(peerHashHex) { onPhotoOpened() }
        ProfilePhotoViewerDialog(peerName, fullPhoto, largePhoto, onClose = { photoOpen = false })
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(bottom = MinSpacing.s24),
    ) {
        PeerHead(peerHashHex, peerName, photo, where, verified, onOpenPhoto = fullPhoto?.let { { photoOpen = true } })
        PeerActions(peerName, muted, onMuted, ttlSeconds, onTtl, onRename)
        checks()
        link()
        PeerDanger(peerName, onBlock, onDelete)
    }
}

/** TASK-678: rename (the chat row's dialog), mute as a switch, the disappearing timer. */
@Composable
private fun PeerActions(
    peerName: String,
    muted: Boolean,
    onMuted: (Boolean) -> Unit,
    ttlSeconds: Int?,
    onTtl: (Int?) -> Unit,
    onRename: (String) -> Unit,
) {
    var renaming by remember { mutableStateOf(false) }
    if (renaming) {
        RenameContactDialog(
            currentName = peerName,
            onDismiss = { renaming = false },
            onConfirm = {
                renaming = false
                onRename(it)
            },
        )
    }
    SettingsGroup {
        SettingsRow(
            title = stringResource(R.string.chat_rename_contact),
            icon = MinIcons.Edit,
            onClick = { renaming = true },
            modifier = Modifier.placeTag(ChatsPlace.PEER_RENAME),
        )
        SettingsRow(
            title = stringResource(R.string.chat_mute_notifs),
            icon = MinIcons.BellOff,
            trailing = Trailing.Switch(muted),
            onToggle = onMuted,
            modifier = Modifier.placeTag(ChatsPlace.PEER_MUTE),
        )
        ChoiceValueRow(
            title = stringResource(R.string.chat_ephemeral),
            choices = EPHEMERAL_CHOICES.map { Choice(stringResource(ephemeralLabel(it))) },
            selected = EPHEMERAL_CHOICES.indexOf(ttlSeconds).coerceAtLeast(0),
            onSelect = { onTtl(EPHEMERAL_CHOICES[it]) },
            icon = MinIcons.Clock,
            sheetSubtitle = stringResource(R.string.chat_ephemeral_hint),
            modifier = Modifier.placeTag(ChatsPlace.PEER_EPHEMERAL),
        )
    }
}

/** TASK-678: Block and Delete contact, in red at the bottom, each asked first as on the chat row. */
@Composable
private fun PeerDanger(peerName: String, onBlock: () -> Unit, onDelete: () -> Unit) {
    var blocking by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    if (blocking) {
        BlockContactDialog(
            name = peerName,
            onConfirm = {
                blocking = false
                onBlock()
            },
            onDismiss = { blocking = false },
        )
    }
    if (deleting) {
        DeleteContactDialog(
            name = peerName,
            onConfirm = {
                deleting = false
                onDelete()
            },
            onDismiss = { deleting = false },
        )
    }
    val stop = MaterialTheme.colorScheme.error
    SettingsGroup {
        SettingsRow(
            title = stringResource(R.string.chat_block_contact),
            icon = MinIcons.Block,
            titleColor = stop,
            iconTint = stop,
            onClick = { blocking = true },
            modifier = Modifier.placeTag(ChatsPlace.PEER_BLOCK),
        )
        SettingsRow(
            title = stringResource(R.string.chat_delete_contact),
            icon = MinIcons.Trash,
            titleColor = stop,
            iconTint = stop,
            onClick = { deleting = true },
            modifier = Modifier.placeTag(ChatsPlace.PEER_DELETE),
        )
    }
}

/**
 * TASK-691: "Secure connection" and "Ask for a bug report", moved here from
 * the chat header's menu. A-S4d: a tap starts the secure session; there is
 * no "turn it off" — the 1:1 body goes through MLS without a fallback, and
 * the mark follows the real session. TASK-361: the peer gets a code and a
 * prompt; our own report opens under the same code.
 */
@Composable
private fun PeerLinkGroup(
    established: Boolean,
    pending: Boolean,
    onEstablish: () -> Unit,
    onAskBugReport: suspend () -> PairCode?,
) {
    var bugReport by remember { mutableStateOf<BugReportRequest?>(null) }
    val scope = rememberCoroutineScope()
    val resources = LocalResources.current
    BugReportHost(bugReport, onDone = { bugReport = null })
    SettingsGroup(
        label = stringResource(R.string.profile_link_label),
        footer = stringResource(R.string.profile_link_footer),
    ) {
        SettingsRow(
            title = stringResource(R.string.chat_secure_session),
            subtitle = stringResource(
                when {
                    established -> R.string.profile_secure_on
                    pending -> R.string.profile_secure_pending
                    else -> R.string.profile_secure_off
                },
            ),
            icon = MinIcons.Lock,
            end = if (established) {
                { MenuCheck() }
            } else {
                null
            },
            onClick = if (established || pending) null else onEstablish,
            modifier = Modifier.chatTag(ChatElement.SECURE_SESSION),
        )
        SettingsRow(
            title = stringResource(R.string.chat_ask_bug_report),
            icon = MinIcons.Info,
            onClick = {
                scope.launch {
                    val pair = onAskBugReport()
                    if (pair != null) {
                        bugReport = BugReportRequest(pair)
                    } else {
                        // TASK-719 (design audit №7): a Min snackbar, not a system toast.
                        MinNotices.say(resources.getString(R.string.chat_ask_bug_report_failed))
                    }
                }
            },
            modifier = Modifier.chatTag(ChatElement.ASK_BUG_REPORT),
        )
    }
}

/**
 * The top of the card: the avatar (TASK-658: the chat header's one flies
 * into it), the name, where the contact is — the words of Contacts — and
 * whether it is verified (П15: before, only the switch at the bottom said so).
 */
@Composable
private fun PeerHead(
    peerHashHex: String,
    peerName: String,
    photo: ByteArray?,
    where: String,
    verified: Boolean,
    onOpenPhoto: (() -> Unit)? = null,
) {
    Column(
        modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s24),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        val openLabel = stringResource(R.string.profile_photo_open)
        val open = if (onOpenPhoto != null) {
            Modifier.clip(CircleShape).clickable(onClickLabel = openLabel, role = Role.Button, onClick = onOpenPhoto)
        } else {
            Modifier
        }
        SharedAvatar(sharedAvatarKey(peerHashHex), Modifier.placeTag(ChatsPlace.PEER_AVATAR).then(open)) {
            Avatar(name = peerName, size = PROFILE_AVATAR, photo = photo)
        }
        Text(
            peerName,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(top = MinSpacing.s12).semantics { heading() }.placeTag(ChatsPlace.PEER_NAME),
        )
        Text(
            where,
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = MinSpacing.s2),
        )
        VerifiedChip(verified, Modifier.padding(top = MinSpacing.s12).placeTag(ChatsPlace.PEER_STATUS))
    }
}

/** "Contact verified" in a calm green with the double check, or "not verified" in the muted tone. */
@Composable
internal fun VerifiedChip(verified: Boolean, modifier: Modifier = Modifier) {
    val ink = if (verified) MaterialTheme.minColors.okInk else MaterialTheme.minColors.text2
    Row(
        modifier = modifier
            .clip(MinShapes.statusChip)
            .background(if (verified) softFill(MaterialTheme.minColors.ok) else MaterialTheme.minColors.surface2)
            .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s4),
    ) {
        // TASK-719 (design audit №33, decided 2026-12-13): "verified" is the shield.
        Icon(if (verified) MinIcons.Shield else MinIcons.Info, contentDescription = null, tint = ink, modifier = Modifier.size(16.dp))
        Text(
            stringResource(if (verified) R.string.peer_verified else R.string.peer_unverified),
            color = ink,
            style = MaterialTheme.typography.labelMedium,
        )
    }
}

/** The two ways to verify, then the addresses; split off for the 256-register limit. */
@Composable
internal fun PeerChecks(
    peerName: String,
    number: String?,
    verified: Boolean,
    onVerified: (Boolean) -> Unit,
    onScan: () -> Unit,
    addresses: @Composable () -> Unit,
    qr: @Composable () -> Unit,
) {
    SettingsGroup(
        label = stringResource(R.string.peer_meet_label),
        footer = stringResource(R.string.peer_meet_footer),
        modifier = Modifier.placeTag(ChatsPlace.PEER_MEET),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(MinSpacing.s16),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            qr()
            Text(
                stringResource(R.string.peer_meet_hint, peerName),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(top = MinSpacing.s12),
            )
            VerifyScanButton(onScan = onScan)
        }
    }
    SettingsGroup(
        label = stringResource(R.string.peer_remote_label),
        footer = stringResource(R.string.peer_remote_footer),
        modifier = Modifier.placeTag(ChatsPlace.PEER_REMOTE),
    ) {
        NumberGrid(number)
        SettingsRow(
            title = stringResource(R.string.peer_mark_verified),
            subtitle = stringResource(R.string.peer_mark_verified_sub),
            trailing = Trailing.Switch(verified),
            onToggle = onVerified,
            modifier = Modifier.placeTag(ChatsPlace.PEER_VERIFIED_SWITCH),
        )
    }
    addresses()
}

/** TASK-633 п.3: "Scan their code" — the other half of the in-person check. */
@Composable
internal fun VerifyScanButton(onScan: () -> Unit) {
    TonalButton(
        stringResource(R.string.verify_scan),
        onScan,
        wide = true,
        icon = MinIcons.Qr,
        modifier = Modifier.padding(top = MinSpacing.s12).placeTag(ChatsPlace.PEER_SCAN),
    )
}

/**
 * The 40 digits as 8 groups of 5 in a grid of four, in the text face with
 * digits of one width — not monospace (П15). Unwrapped at font 1.3.
 */
@Composable
private fun NumberGrid(number: String?) {
    val groups = number?.split(' ')?.filter { it.isNotEmpty() }
    Column(
        modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s16).placeTag(ChatsPlace.PEER_NUMBER),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        if (groups == null || groups.size != GROUPS) {
            Text(
                stringResource(R.string.verify_bad_hash),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
            return@Column
        }
        groups.chunked(GROUPS_PER_ROW).forEach { line ->
            Row(modifier = Modifier.fillMaxWidth()) {
                line.forEach { g ->
                    Text(
                        g,
                        color = MaterialTheme.colorScheme.onSurface,
                        style = MaterialTheme.typography.titleLarge.copy(fontFeatureSettings = TABULAR),
                        textAlign = TextAlign.Center,
                        maxLines = 1,
                        softWrap = false,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}

/** Groups in a safety number, and in one row of the grid. */
private const val GROUPS = 8
private const val GROUPS_PER_ROW = 4

/** The OpenType feature for digits of one width. */
private const val TABULAR = "tnum"

/** Deriving the number is safe against an invalid hash (the UI must not crash). */
@Composable
private fun rememberSafetyNumber(ownHashHex: String, peerHashHex: String): String? =
    androidx.compose.runtime.remember(ownHashHex, peerHashHex) {
        runCatching { SafetyNumber.compute(ownHashHex, peerHashHex) }.getOrNull()
    }

@Composable
private fun Centered(text: String) {
    Box(
        modifier = Modifier.fillMaxWidth().padding(MinSpacing.s32).placeTag(ChatsPlace.PEER_LOADING),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, color = MaterialTheme.minColors.text2)
    }
}

/**
 * TASK-396 AC#4: my contact card as the QR to film in person. It replaced the
 * `min://contact` QR, which carried only the address; the card carries the
 * keys, and a card filmed by the other phone marks this contact verified
 * there (the trust the old scan had, MSGR-VERIFY).
 */
@Composable
private fun VerifyCardQr(cardVm: NfcExchangeViewModel = viewModel()) {
    val card by cardVm.state.collectAsState()
    DisposableEffect(cardVm) {
        cardVm.showQr()
        onDispose { cardVm.stopQr() }
    }
    Box(
        modifier = Modifier
            .size(VERIFY_QR)
            .clip(MinShapes.qrCard)
            .background(QrPaper)
            .padding(MinSpacing.s12)
            .placeTag(ChatsPlace.PEER_QR),
    ) {
        card.qrFrames?.let { AnimatedQr(frames = it, modifier = Modifier.fillMaxSize()) }
    }
}

private val VERIFY_QR = 200.dp

/** TASK-658: the contact's avatar at the top of its card. */
private val PROFILE_AVATAR = 88.dp

/** TASK-678: the card's actions around the check (left out here): rename, mute, timer; Block, Delete. */
@MinPreviews
@Composable
private fun PeerCardActionsPreview() {
    MinPreviewSurface {
        PeerCard(
            peerHashHex = "a3f91c278e40aa01",
            peerName = "Аня",
            photo = null,
            where = "рядом · Bluetooth",
            verified = true,
            muted = true,
            onMuted = {},
            ttlSeconds = 3600,
            onTtl = {},
            onRename = {},
            onBlock = {},
            onDelete = {},
            checks = {},
            link = {},
        )
    }
}

/** 4.1 and 4.2 without a node: the checks with a QR stand-in, unverified and verified. */
@MinPreviews
@Composable
private fun PeerChecksPreview() {
    MinPreviewSurface {
        // Scrolls like the screen does, so a long render is cut at the bottom, not squeezed.
        Column(modifier = Modifier.verticalScroll(rememberScrollState()).padding(bottom = MinSpacing.s16)) {
            PeerHead("a3f91c278e40aa01", "Аня", null, "рядом · Bluetooth", verified = false)
            VerifiedChip(verified = true, Modifier.align(Alignment.CenterHorizontally).padding(top = MinSpacing.s8))
            PeerChecks(
                peerName = "Аня",
                number = "12043 88715 30962 47118 59230 06481 73359 21907",
                verified = false,
                onVerified = {},
                onScan = {},
                addresses = {
                    VerifyAddresses(peerHashHex = "c99781df2ad95eedab7f60a32fabce57e29f8d41707a895d")
                },
                qr = { Box(Modifier.size(VERIFY_QR).clip(MinShapes.qrCard).background(QrPaper)) },
            )
        }
    }
}
