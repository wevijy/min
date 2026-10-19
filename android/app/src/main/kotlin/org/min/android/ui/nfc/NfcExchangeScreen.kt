// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.nfc.NfcState
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.copyPulse
import org.min.android.ui.components.rememberCopyFeedback
import org.min.android.ui.nearby.shortId
import org.min.android.ui.theme.minColors

/**
 * ONBOARD-1-NFC: the tap-to-exchange screen for contact cards. TASK-398:
 * one tap moves both cards, nobody picks a role ([ExchangePanel]).
 *
 * The screen is deliberately thin: all logic is in [NfcExchangeViewModel], here is only
 * the text. The UI is migrating in a separate branch (`ui-redesign`), and NFC state,
 * smeared across composables, would have to be rewritten after the move.
 *
 * It is split into sub-composables not for beauty: a big `@Composable` runs past the dex
 * limit of 256 registers and fails with `VerifyError` when the class loads.
 *
 * `safeDrawingPadding` / `imePadding` are NOT applied here — the root of `MainActivity`
 * already insets, and a duplicate gives an empty stripe.
 */
@Composable
fun NfcExchangeScreen(
    onBack: () -> Unit,
    onOpenChat: (hash: String, name: String) -> Unit,
    introLink: String? = null,
    onCardImported: (hash: String, source: CardSource) -> Unit = { _, _ -> },
    onAddContact: (hash: String) -> Unit = {},
    vm: NfcExchangeViewModel = viewModel(),
) {
    val ui by vm.state.collectAsState()
    // TASK-392: every import path (NFC tap, scanned QR, pasted or deep link)
    // ends in this notice; the chat row is made from it. A repeat after a
    // recreate is harmless: the row is only added when absent. TASK-396: a
    // link reaches the contact list only through the confirm below.
    val added = ui.notice as? NfcNotice.Added
    LaunchedEffect(added) {
        added?.let { onCardImported(it.hashHex, it.source) }
    }
    val activity = checkNotNull(LocalActivity.current)

    // NFC availability changes from the system settings (the user comes back
    // from them) ⇒ recompute on every resume. TASK-398: the exchange runs
    // exactly while the screen is resumed; leaving it, or pausing, cancels
    // the run, which turns reader mode off and stops handing out the card.
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            vm.refreshAvailability()
            if (vm.state.value.nfc == NfcState.READY) vm.exchange(activity)
        }
    }

    // ONBOARD-1: the `min://intro` deep link (MinNavGraph) also leads here. The same
    // `vm.importLink` as the manual paste below — we do not add a second format check
    // here. The `rememberSaveable` flag survives an Activity recreate
    // (rotation, lock/unlock): the route argument `introLink` is restored from the
    // backstack, and without the flag the import would repeat on every recreate.
    var introLinkHandled by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(introLink) {
        if (introLink != null && !introLinkHandled) {
            introLinkHandled = true
            vm.dismissNotice()
            vm.importLink(introLink)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.nfc_title), onBack = onBack)
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            when (ui.nfc) {
                NfcState.NO_HARDWARE -> NfcUnavailable(
                    message = stringResource(R.string.nfc_no_hardware),
                    action = null,
                )

                NfcState.DISABLED -> NfcUnavailable(
                    message = stringResource(R.string.nfc_disabled),
                    action = stringResource(R.string.nfc_open_settings) to {
                        activity.startActivity(Intent(Settings.ACTION_NFC_SETTINGS))
                    },
                )

                NfcState.READY -> ExchangePanel(
                    progress = ui.exchange,
                    result = ui.result,
                    peer = (ui.notice as? NfcNotice.Added)?.takeIf { it.source == CardSource.NFC },
                    onCancel = onBack,
                    onOpenChat = onOpenChat,
                    onAnother = vm::another,
                )
            }

            // A tap's own contact is on the panel's card; every other outcome is told here.
            ui.notice?.takeUnless { ui.nfc == NfcState.READY && it is NfcNotice.Added && it.source == CardSource.NFC }
                ?.let { NfcNoticeRow(notice = it, onOpenChat = onOpenChat, onAddContact = onAddContact) }

            // ONBOARD-1: the link sits OUTSIDE `when (ui.nfc)` on purpose — it is needed exactly
            // where the tap is unavailable. Gating it by NFC would make the only full carrier
            // unreachable on a device without a radio. The QR card moved to the card
            // sheet on Nearby (TASK-396). TASK-398: hidden while a tap runs or has a result.
            if (ui.exchange == null && ui.result == null) IntroLinkSection(vm = vm)
        }
    }
}

/** NFC unavailable — fall back to QR / link, not a screen refusal. */
@Composable
private fun NfcUnavailable(message: String, action: Pair<String, () -> Unit>?) {
    Text(
        message,
        color = MaterialTheme.colorScheme.onBackground,
        style = MaterialTheme.typography.bodyMedium,
    )
    if (action != null) {
        Spacer(Modifier.height(8.dp))
        OutlinedButton(onClick = action.second, modifier = Modifier.fillMaxWidth()) {
            Text(action.first)
        }
    }
}

/**
 * ONBOARD-1: the second carrier of the same card — a text link.
 *
 * A separate composable, not a block in the body of the screen: a big `@Composable`
 * runs past the dex limit of 256 registers and fails with `VerifyError` when the
 * class loads (the same reason the rest of the screen is split).
 *
 * The input field uses `remember`, NOT `rememberSaveable`: a saveable goes into the
 * activity's `Bundle`, and `PlaintextUiStatePolicyTest` enumerates each name there
 * by name. The link is public, but there is no reason to register it in the registry for a field
 * whose loss on rotation would not matter.
 */
@Composable
private fun IntroLinkSection(vm: NfcExchangeViewModel) {
    var pasted by remember { mutableStateOf("") }

    Spacer(Modifier.height(4.dp))
    Text(
        stringResource(R.string.intro_link_title),
        color = MaterialTheme.colorScheme.onBackground,
        style = MaterialTheme.typography.titleSmall,
    )
    Text(
        stringResource(R.string.intro_link_hint),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodySmall,
    )
    Spacer(Modifier.height(4.dp))
    OutlinedButton(
        onClick = {
            vm.dismissNotice()
            vm.exportLink()
        },
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(stringResource(R.string.intro_link_copy))
    }
    OutlinedTextField(
        value = pasted,
        onValueChange = { pasted = it },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        placeholder = { Text(stringResource(R.string.intro_link_paste_hint)) },
    )
    Button(
        onClick = {
            vm.dismissNotice()
            vm.importLink(pasted)
        },
        enabled = pasted.isNotBlank(),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(stringResource(R.string.intro_link_add))
    }
}

/** The outcome of the last tap. The strings are resolved here, not in the VM. */
@Composable
internal fun NfcNoticeRow(notice: NfcNotice, onOpenChat: (String, String) -> Unit, onAddContact: (String) -> Unit) {
    when (notice) {
        is NfcNotice.Added -> {
            val label = notice.name.ifBlank { notice.hashHex.take(8) }
            val fromLink = notice.source == CardSource.LINK
            if (fromLink) LinkContactConfirm(notice.hashHex, label, onAddContact)
            Button(
                onClick = { onOpenChat(notice.hashHex, label) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(if (fromLink) stringResource(R.string.btn_write) else stringResource(R.string.nfc_added, label))
            }
        }

        is NfcNotice.NotArmed -> NoticeText(stringResource(R.string.nfc_err_not_armed))
        is NfcNotice.NotOurCard -> NoticeText(stringResource(R.string.nfc_err_not_ours))
        is NfcNotice.Interrupted -> NoticeText(stringResource(R.string.nfc_err_interrupted))
        is NfcNotice.Rejected -> NoticeText(stringResource(R.string.nfc_err_rejected))
        is NfcNotice.ImportFailed -> NoticeText(stringResource(R.string.nfc_err_import))
        is NfcNotice.Expired -> NoticeText(stringResource(R.string.nfc_err_expired))
        is NfcNotice.ExportFailed -> NoticeText(stringResource(R.string.nfc_err_export))

        is NfcNotice.LinkReady -> {
            val clipboard = LocalClipboardManager.current
            // TASK-391: confirmed on the button; the link is public, so it
            // stays on the clipboard (decision 2026-10-18).
            val feedback = rememberCopyFeedback()
            Button(
                onClick = {
                    clipboard.setText(AnnotatedString(notice.link))
                    feedback.copied()
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    if (feedback.shown) {
                        stringResource(R.string.intro_link_done)
                    } else {
                        stringResource(R.string.intro_link_copied)
                    },
                    modifier = Modifier.copyPulse(feedback).semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
        }
    }
}

/**
 * TASK-396 follow-up: a card from a link (pasted or opened) can come from
 * anyone, so it gets a chat row only; the contact list waits for this
 * explicit "Add to contacts", which shows the name and the ID it adds.
 */
@Composable
private fun LinkContactConfirm(hash: String, label: String, onAdd: (String) -> Unit) {
    var added by remember(hash) { mutableStateOf(false) }
    Column(
        modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(
            if (added) {
                stringResource(R.string.intro_link_confirmed, label)
            } else {
                stringResource(R.string.intro_link_confirm, label)
            },
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleMedium,
        )
        Text(
            stringResource(R.string.intro_link_confirm_id, shortId(hash)),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
    }
    if (!added) {
        OutlinedButton(
            onClick = {
                onAdd(hash)
                added = true
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.intro_link_confirm_add))
        }
    }
}

@Composable
private fun NoticeText(text: String) {
    // TASK-190: a failed tap is announced, not only painted.
    Text(
        text,
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
}
