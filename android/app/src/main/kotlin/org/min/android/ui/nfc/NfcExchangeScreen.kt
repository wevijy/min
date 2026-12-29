// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import android.content.Intent
import org.min.android.ui.theme.MinSpacing
import android.provider.Settings
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import org.min.android.R
import org.min.android.nfc.NfcState
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.contacts.CardButton

/**
 * ONBOARD-1-NFC: the tap exchange of contact cards. TASK-398: one tap moves
 * both cards, nobody picks a role ([ExchangePanel] — the ring and the
 * stages). TASK-414 (artboards `Tap2`, `Tap2Done`): a page of the card sheet,
 * opened from "Show" or "Scan"; [onBack] returns to that tab. The card link
 * moved to those tabs: "Show" copies mine, "Scan" takes a friend's.
 *
 * The page is deliberately thin: all logic is in [NfcExchangeViewModel], here
 * is only the text. It is split into sub-composables not for beauty: a big
 * `@Composable` runs past the dex limit of 256 registers and fails with
 * `VerifyError` when the class loads.
 */
@Composable
internal fun NfcExchangePage(
    vm: NfcExchangeViewModel,
    onBack: () -> Unit,
    onOpenChat: (hash: String, name: String) -> Unit,
) {
    val ui by vm.state.collectAsState()
    val activity = checkNotNull(LocalActivity.current)

    // NFC availability changes from the system settings (the user comes back
    // from them) ⇒ recompute on every resume. TASK-398: the exchange runs
    // exactly while the page is shown and resumed; leaving it, or pausing,
    // cancels the run, which turns reader mode off and stops handing out the card.
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            vm.refreshAvailability()
            if (vm.state.value.nfc == NfcState.READY) vm.exchange(activity)
        }
    }

    ScreenHeader(title = stringResource(R.string.nfc_title), onBack = onBack)
    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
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
        // A tap's own contact is on the panel's card; a failed tap is told here.
        ui.notice?.let { TapNotice(it) }
    }
}

/** NFC unavailable — back to the QR / link tabs, not a refusal. */
@Composable
private fun NfcUnavailable(message: String, action: Pair<String, () -> Unit>?) {
    Text(
        message,
        color = MaterialTheme.colorScheme.onBackground,
        style = MaterialTheme.typography.bodyMedium,
    )
    if (action != null) {
        Spacer(Modifier.height(MinSpacing.s8))
        CardButton(null, action.first, action.second, Modifier.fillMaxWidth())
    }
}

/** How a tap failed. The strings are resolved here, not in the VM. */
@Composable
private fun TapNotice(notice: NfcNotice) {
    when (notice) {
        // The contact is on the panel; a link is not this page's business.
        is NfcNotice.Added, is NfcNotice.LinkReady, is NfcNotice.FileReady, is NfcNotice.PublicRevokeFailed, is NfcNotice.LinkPeeked -> Unit
        is NfcNotice.NotArmed -> NoticeText(stringResource(R.string.nfc_err_not_armed))
        is NfcNotice.NotOurCard -> NoticeText(stringResource(R.string.nfc_err_not_ours))
        is NfcNotice.Interrupted -> NoticeText(stringResource(R.string.nfc_err_interrupted))
        is NfcNotice.Rejected -> NoticeText(stringResource(R.string.nfc_err_rejected))
        is NfcNotice.ImportFailed -> NoticeText(stringResource(R.string.nfc_err_import))
        is NfcNotice.Expired -> NoticeText(stringResource(R.string.nfc_err_expired))
        is NfcNotice.OwnCard -> NoticeText(stringResource(R.string.nfc_err_own))
        is NfcNotice.BlockedContact -> NoticeText(stringResource(R.string.intro_link_blocked))
        is NfcNotice.NeedsNewerApp -> NoticeText(stringResource(R.string.err_needs_newer_app))
        is NfcNotice.ExportFailed -> NoticeText(stringResource(exportFailureText(notice)))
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
