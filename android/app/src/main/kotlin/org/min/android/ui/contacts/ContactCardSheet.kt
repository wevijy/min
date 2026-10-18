// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.ui.components.MinSegmented
import org.min.android.ui.components.MinSheet
import org.min.android.ui.identity.IdentityUi
import org.min.android.ui.identity.IdentityViewModel
import org.min.android.ui.nfc.CardSource
import org.min.android.ui.nfc.NfcExchangeViewModel
import org.min.android.ui.nfc.NfcNotice
import org.min.android.ui.theme.minColors

/** Which half of the card sheet is open. */
enum class CardSheetMode { SHOW, SCAN }

/**
 * TASK-396 (artboards `Card`, `Scan`): the contact card in a sheet — show my
 * card as a loop of QR frames, or film a friend's. The tap and the link sit
 * under the QR for when a camera is not the way.
 *
 * The scan half sets FLAG_SECURE on the sheet's window: a camera preview is
 * never captured (the rule of the scanner activities, TASK-213). The show
 * half carries public material — the same keys the announce sends.
 *
 * [onCardImported] gets the address and how the card came
 * ([CardSource.CAMERA] here; the host decides what that may write).
 */
@Composable
fun ContactCardSheet(
    initialMode: CardSheetMode,
    onDismiss: () -> Unit,
    onOpenChat: (hash: String, name: String) -> Unit,
    onOpenNfc: () -> Unit,
    onCardImported: (hash: String, source: CardSource) -> Unit,
    vm: NfcExchangeViewModel = viewModel(),
    identityVm: IdentityViewModel = viewModel(),
) {
    var mode by remember { mutableStateOf(initialMode) }
    val ui by vm.state.collectAsState()
    val me by identityVm.state.collectAsState()
    val added = ui.notice as? NfcNotice.Added
    LaunchedEffect(added) {
        added?.let { onCardImported(it.hashHex, it.source) }
    }
    LaunchedEffect(mode) {
        when (mode) {
            CardSheetMode.SHOW -> {
                vm.resetScan()
                vm.showQr()
            }
            CardSheetMode.SCAN -> {
                vm.stopQr()
                vm.resetScan()
            }
        }
    }
    val close = {
        vm.stopQr()
        vm.resetScan()
        onDismiss()
    }
    MinSheet(onDismiss = close, secure = mode == CardSheetMode.SCAN) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            MinSegmented(
                options = listOf(stringResource(R.string.card_tab_show), stringResource(R.string.card_tab_scan)),
                selected = mode.ordinal,
                onSelect = { mode = CardSheetMode.entries[it] },
                track = MaterialTheme.colorScheme.background,
            )
            when (mode) {
                CardSheetMode.SHOW -> CardShowPane(
                    frames = ui.qrFrames,
                    me = me as? IdentityUi.Ready,
                    notice = ui.notice,
                    onTap = {
                        close()
                        onOpenNfc()
                    },
                    onLink = vm::exportLink,
                )
                CardSheetMode.SCAN -> CardScanPane(
                    scan = ui.scan,
                    notice = ui.notice,
                    onFrame = vm::offerFrame,
                    onWrite = { hash, name ->
                        close()
                        onOpenChat(hash, name)
                    },
                    onAnother = vm::resetScan,
                )
            }
        }
    }
}

/**
 * One dot per QR frame. Show: the frame on screen is a wide dot, the ones
 * before it are filled. Scan: the first [filled] are filled.
 */
@Composable
internal fun FrameDots(total: Int, filled: Int, current: Int?, description: String) {
    Row(
        modifier = Modifier.semantics { contentDescription = description },
        horizontalArrangement = Arrangement.spacedBy(6.dp),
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

/** Side of the QR card and of the viewfinder (artboards `Card`, `Scan`). */
internal val CARD_BOX = 300.dp
