// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.launch
import org.min.android.R
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
import org.min.android.ui.components.MinSegmented
import org.min.android.ui.components.MinSheet
import org.min.android.ui.identity.IdentityUi
import org.min.android.ui.identity.IdentityViewModel
import org.min.android.ui.nfc.CardSource
import org.min.android.ui.nfc.NfcExchangePage
import org.min.android.ui.nfc.NfcExchangeUi
import org.min.android.ui.nfc.NfcExchangeViewModel
import org.min.android.ui.nfc.NfcNotice
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.uri.readCardFile

/** Which half of the card sheet is open. */
enum class CardSheetMode { SHOW, SCAN }

/**
 * TASK-396 (artboards `Card`, `Scan`): the contact card in a sheet — show my
 * card as a loop of QR frames, or film a friend's. TASK-414 (artboards
 * `Show2`, `Scan2`, `Tap2`): "Show" holds the Tap and the copy of my link,
 * "Scan" the field for a friend's link and the Tap; "Tap" is a page of this
 * sheet, and Back returns to the tab it was opened from ([CardSheetState]).
 *
 * The scan page sets FLAG_SECURE on the sheet's window: a camera preview is
 * never captured (the rule of the scanner activities, TASK-213). The show
 * half carries public material — the same keys the announce sends.
 *
 * [onCardImported] gets the address and how the card came (the host decides
 * what that may write). A pasted [link] (or one opened as `min://intro`)
 * reaches the chat list and the contact list only after "Add …?"; the link
 * of somebody [knownAs] names — a saved contact — asks nothing.
 */
@Composable
internal fun ContactCardSheet(
    initial: CardSheetState,
    onDismiss: () -> Unit,
    onOpenChat: (hash: String, name: String) -> Unit,
    onCardImported: (hash: String, source: CardSource) -> Unit,
    onAddContact: (hash: String) -> Unit,
    knownAs: (hash: String) -> String?,
    link: String? = null,
    vm: NfcExchangeViewModel = viewModel(),
    identityVm: IdentityViewModel = viewModel(),
) {
    var nav by remember { mutableStateOf(initial) }
    val ui by vm.state.collectAsState()
    val me by identityVm.state.collectAsState()
    val close = {
        vm.stopQr()
        vm.resetScan()
        onDismiss()
    }
    val dispatch: (CardSheetEvent) -> Unit = { event ->
        val step = reduce(nav, event)
        nav = step.state
        when (val effect = step.effect) {
            CardSheetEffect.Close -> close()
            is CardSheetEffect.PeekLink -> vm.peekLink(effect.raw)
            is CardSheetEffect.ImportLink -> vm.importLink(effect.raw)
            is CardSheetEffect.AddContact -> {
                // A pasted link's chat row waits for its confirmed import (TASK-584).
                onCardImported(effect.hash, CardSource.LINK)
                onAddContact(effect.hash)
                effect.writeTo?.let { name ->
                    close()
                    onOpenChat(effect.hash, name)
                }
            }
            is CardSheetEffect.SeedChat -> onCardImported(effect.hash, effect.source)
            null -> Unit
        }
    }
    val added = ui.notice as? NfcNotice.Added
    LaunchedEffect(added) {
        added?.let { dispatch(CardSheetEvent.CardImported(it.hashHex, it.source)) }
    }
    // A pasted link is answered through the same notice as every carrier.
    LaunchedEffect(ui.notice) {
        if (nav.link is CardLink.Reading || nav.link is CardLink.Added) {
            linkAnswer(ui.notice, knownAs)?.let(dispatch)
        }
    }
    LaunchedEffect(nav.tab, nav.tap) {
        vm.resetScan()
        when {
            nav.tap -> {
                vm.stopQr()
                vm.another()
            }
            nav.tab == CardSheetMode.SHOW -> vm.showQr()
            else -> vm.stopQr()
        }
    }
    LaunchedEffect(Unit) {
        link?.let { dispatch(CardSheetEvent.Paste(it)) }
    }
    val openChat = { hash: String, name: String ->
        close()
        onOpenChat(hash, name)
    }
    MinSheet(onDismiss = close, secure = nav.tab == CardSheetMode.SCAN && !nav.tap) {
        // The sheet is a window of its own; this handler sits on its dispatcher.
        BackHandler(enabled = nav.tap) { dispatch(CardSheetEvent.Back) }
        val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
        Column(
            modifier = Modifier
                .fillMaxWidth()
                // TASK-806: one height for Show, Scan and Tap — the sheet's full
                // height — so a switch does not move its top edge.
                .fillMaxHeight()
                .then(
                    if (nav.tap) Modifier else Modifier.swipeBetweenTabs(nav.tab, rtl) { dispatch(CardSheetEvent.Select(it)) },
                )
                .verticalScroll(rememberScrollState())
                .padding(horizontal = MinSpacing.s8),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s16),
        ) {
            if (nav.tap) {
                NfcExchangePage(vm = vm, onBack = { dispatch(CardSheetEvent.Back) }, onOpenChat = openChat)
            } else {
                CardTabs(nav, ui, me as? IdentityUi.Ready, vm, dispatch, openChat)
            }
        }
    }
}

/** The segment and the open tab; split off for the 256-register limit. */
@Composable
private fun CardTabs(
    nav: CardSheetState,
    ui: NfcExchangeUi,
    me: IdentityUi.Ready?,
    vm: NfcExchangeViewModel,
    dispatch: (CardSheetEvent) -> Unit,
    openChat: (String, String) -> Unit,
) {
    MinSegmented(
        options = listOf(stringResource(R.string.card_tab_show), stringResource(R.string.card_tab_scan)),
        selected = nav.tab.ordinal,
        onSelect = { dispatch(CardSheetEvent.Select(CardSheetMode.entries[it])) },
        track = MaterialTheme.colorScheme.background,
        modifier = Modifier.placeTag(ChatsPlace.CARD_TABS),
    )
    // TASK-806: Show and Scan swap with the content fade of `MinMotion`.
    AnimatedContent(
        targetState = nav.tab,
        transitionSpec = { MinMotion.contentSwap() },
        label = "card tab",
    ) { tab ->
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s16),
        ) {
            CardPane(tab, nav, ui, me, vm, dispatch, openChat)
        }
    }
}

/** The pane of [tab]; split off for the 256-register limit. */
@Composable
private fun CardPane(
    tab: CardSheetMode,
    nav: CardSheetState,
    ui: NfcExchangeUi,
    me: IdentityUi.Ready?,
    vm: NfcExchangeViewModel,
    dispatch: (CardSheetEvent) -> Unit,
    openChat: (String, String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    // TASK-928: a friend's card saved as a file. A file that is not a card is
    // an empty paste: the field says so under it.
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            scope.launch { dispatch(CardSheetEvent.Paste(readCardFile(context, uri).orEmpty())) }
        }
    }
    val pickFile = { picker.launch(arrayOf("*/*")) }
    when (tab) {
        CardSheetMode.SHOW -> CardShowPane(
            frames = ui.qrFrames,
            me = me,
            notice = ui.notice,
            onTap = { dispatch(CardSheetEvent.OpenTap) },
            onLink = vm::exportLink,
            publicLink = ui.publicLink,
            onPublicLink = vm::exportPublicLink,
            onRevokePublic = vm::revokePublicLink,
            onSend = vm::exportFile,
            onSendPublic = vm::exportPublicFile,
            onSendOpened = vm::dismissNotice,
        )
        CardSheetMode.SCAN -> CardScanPane(
            scan = ui.scan,
            notice = ui.notice,
            link = nav.link,
            onFrame = vm::offerFrame,
            onWrite = openChat,
            onAnother = vm::resetScan,
            onPaste = { dispatch(CardSheetEvent.Paste(it)) },
            onClearLink = {
                // A link that reached the import left its notice; a bad one never did.
                if (nav.link !is CardLink.Bad) vm.dismissNotice()
                dispatch(CardSheetEvent.ClearLink)
            },
            onConfirmLink = { dispatch(CardSheetEvent.ConfirmLink) },
            onWriteLink = { dispatch(CardSheetEvent.WriteLink) },
            onPickFile = pickFile,
            onTap = { dispatch(CardSheetEvent.OpenTap) },
        )
    }
}

/**
 * What the import of a pasted link said, as a sheet event; `null` — nothing yet.
 * [knownAs] is the name a saved contact is shown by (`""` — it has none), `null`
 * for anybody else.
 */
internal fun linkAnswer(notice: NfcNotice?, knownAs: (String) -> String?): CardSheetEvent? = when (notice) {
    null, is NfcNotice.LinkReady, is NfcNotice.FileReady, is NfcNotice.PublicRevokeFailed, is NfcNotice.Added -> null
    // TASK-584: the peek, which wrote nothing, answers the paste.
    is NfcNotice.LinkPeeked -> {
        // TASK-863: a saved contact's card is taken in without asking, a blocked one's never;
        // TASK-865: whether or not they are a contact.
        if (notice.blocked) return CardSheetEvent.LinkRefused(NfcNotice.BlockedContact)
        val saved = knownAs(notice.hashHex)
        // TASK-632: a saved contact is named as the user sees it, not by the card.
        CardSheetEvent.LinkRead(
            notice.link,
            saved?.ifBlank { null } ?: notice.name.ifBlank { notice.hashHex.take(8) },
            notice.hashHex,
            known = saved != null,
        )
    }
    else -> CardSheetEvent.LinkRefused(notice)
}

/**
 * TASK-676 (decided 2026-12-09: "the gestures don't work here"): a sideways
 * swipe over the sheet switches "Show" ↔ "Scan", as a tap on the segment
 * does. Only a horizontal drag past the touch slop is taken, so the sheet's
 * own drag down and the scroll inside it keep theirs. A swipe toward the
 * start edge goes to the next tab; [rtl] mirrors that.
 */
internal fun Modifier.swipeBetweenTabs(
    tab: CardSheetMode,
    rtl: Boolean,
    onSelect: (CardSheetMode) -> Unit,
): Modifier = pointerInput(tab, rtl) {
    val threshold = TAB_SWIPE.toPx()
    var dx = 0f
    detectHorizontalDragGestures(
        onDragStart = { dx = 0f },
        onDragEnd = { swipeTarget(tab, dx, threshold, rtl)?.let(onSelect) },
        onDragCancel = { dx = 0f },
    ) { change, amount ->
        change.consume()
        dx += amount
    }
}

/** The tab a drag of [dx] px leads to from [tab]; `null` — too short, or already there. */
internal fun swipeTarget(tab: CardSheetMode, dx: Float, threshold: Float, rtl: Boolean): CardSheetMode? {
    if (kotlin.math.abs(dx) < threshold) return null
    val towardStart = if (rtl) dx > 0 else dx < 0
    val target = if (towardStart) CardSheetMode.SCAN else CardSheetMode.SHOW
    return target.takeIf { it != tab }
}

/** How far a sideways drag must go to switch the tab. */
private val TAB_SWIPE = 56.dp

/**
 * One dot per QR frame. Show: the frame on screen is a wide dot, the ones
 * before it are filled. Scan: the first [filled] are filled.
 */
@Composable
internal fun FrameDots(total: Int, filled: Int, current: Int?, description: String, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier.semantics { contentDescription = description },
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        repeat(total) { i ->
            val on = i < filled || i == current
            Box(
                modifier = Modifier
                    .height(6.dp)
                    .width(if (i == current) 18.dp else 6.dp)
                    .clip(CircleShape)
                    .background(if (on) MaterialTheme.minColors.accent else MaterialTheme.minColors.border),
            )
        }
    }
}

/**
 * Side of the QR card and of the viewfinder (boards `Show2`, `Scan2`: 350
 * on a 390 screen; TASK-806: a little larger, the user asked for a bigger
 * QR); each box also fills the width, so a narrow screen caps it.
 */
internal val CARD_BOX = 380.dp

/** Width the texts under the card keep to (boards `Show2`, `Scan2`). */
internal val CARD_TEXT = 310.dp
