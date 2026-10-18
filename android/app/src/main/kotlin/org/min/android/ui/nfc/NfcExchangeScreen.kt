// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import android.app.Activity
import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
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
import androidx.compose.runtime.DisposableEffect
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
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.qr.IntroQrScanActivity
import org.min.android.R
import org.min.android.nfc.NfcState
import org.min.android.ui.components.AnimatedQr
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.rememberCopyFeedback
import org.min.android.ui.theme.minColors

/**
 * ONBOARD-1-NFC: the tap-to-exchange screen for contact cards.
 *
 * The screen is deliberately thin: all logic is in [NfcExchangeViewModel], here are only
 * the roles and the text. The UI is migrating in a separate branch (`ui-redesign`), and NFC state,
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
    onCardImported: (hash: String) -> Unit = {},
    vm: NfcExchangeViewModel = viewModel(),
) {
    val ui by vm.state.collectAsState()
    // TASK-392: every import path (NFC tap, scanned QR, pasted or deep link)
    // ends in this notice; the chat row is made from it. A repeat after a
    // recreate is harmless: the row is only added when absent.
    val added = ui.notice as? NfcNotice.Added
    LaunchedEffect(added) {
        added?.let { onCardImported(it.hashHex) }
    }
    val activity = checkNotNull(LocalActivity.current)

    // NFC availability changes from the system settings while we are open ⇒
    // recompute on entry, not once at VM creation. Leaving the screen
    // must drop BOTH roles: otherwise the phone would keep handing out the card.
    DisposableEffect(Unit) {
        vm.refreshAvailability()
        onDispose { vm.releaseAll(activity) }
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
            Text(
                stringResource(R.string.nfc_intro),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
            )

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

                NfcState.READY -> NfcRoles(ui = ui, vm = vm, activity = activity)
            }

            // ONBOARD-1: the link sits OUTSIDE `when (ui.nfc)` on purpose — it is needed exactly
            // where the tap is unavailable. Gating it by NFC would make the only full carrier
            // unreachable on a device without a radio.
            IntroQrSection(vm = vm, frames = ui.qrFrames)
            IntroLinkSection(vm = vm)

            ui.notice?.let { NfcNoticeRow(notice = it, onOpenChat = onOpenChat) }
        }
    }
}

/** The role buttons and the gesture hint. */
@Composable
private fun NfcRoles(
    ui: NfcExchangeUi,
    vm: NfcExchangeViewModel,
    activity: Activity,
) {
    Text(
        stringResource(R.string.nfc_role_hint),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodySmall,
    )
    Spacer(Modifier.height(4.dp))

    when (ui.role) {
        NfcRole.IDLE -> Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Button(
                onClick = {
                    vm.dismissNotice()
                    vm.startShowing()
                },
                modifier = Modifier.weight(1f),
            ) {
                Text(stringResource(R.string.nfc_show))
            }
            Button(
                onClick = {
                    vm.dismissNotice()
                    vm.startReading(activity)
                },
                modifier = Modifier.weight(1f),
            ) {
                Text(stringResource(R.string.nfc_read))
            }
        }

        NfcRole.SHOWING -> NfcActiveRole(
            status = stringResource(R.string.nfc_showing),
            onStop = { vm.stopShowing() },
        )

        NfcRole.READING -> NfcActiveRole(
            status = ui.progress?.let { (received, total) ->
                stringResource(R.string.nfc_reading_progress, received, total)
            } ?: stringResource(R.string.nfc_reading),
            onStop = { vm.stopReading(activity) },
        )
    }
}

/** The active role: what to do by hand + exit from the mode. */
@Composable
private fun NfcActiveRole(status: String, onStop: () -> Unit) {
    // TASK-190: "showing", "reading", progress — announced as they change.
    Text(
        status,
        color = MaterialTheme.colorScheme.onBackground,
        style = MaterialTheme.typography.bodyLarge,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
    Spacer(Modifier.height(8.dp))
    OutlinedButton(onClick = onStop, modifier = Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.nfc_stop))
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

/**
 * The card as a loop of QR codes: a carrier that needs neither a network nor
 * NFC, so it sits outside `when (ui.nfc)` like the link. The scanner is a
 * separate activity that returns the collected bytes; their check is
 * `importScanned`, the same import as for the other carriers.
 */
@Composable
private fun IntroQrSection(vm: NfcExchangeViewModel, frames: List<String>?) {
    val activity = checkNotNull(LocalActivity.current)
    val scan = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val card = result.data?.getByteArrayExtra(IntroQrScanActivity.EXTRA_CARD)
        if (result.resultCode == Activity.RESULT_OK && card != null) vm.importScanned(card)
    }

    Spacer(Modifier.height(4.dp))
    Text(
        stringResource(R.string.intro_qr_title),
        color = MaterialTheme.colorScheme.onBackground,
        style = MaterialTheme.typography.titleSmall,
    )
    Text(
        stringResource(R.string.intro_qr_hint),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodySmall,
    )
    if (frames != null) {
        AnimatedQr(frames = frames, modifier = Modifier.fillMaxWidth().aspectRatio(1f))
        OutlinedButton(onClick = vm::stopQr, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.intro_qr_stop))
        }
    } else {
        OutlinedButton(
            onClick = {
                vm.dismissNotice()
                vm.showQr()
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.intro_qr_show))
        }
    }
    Button(
        onClick = {
            vm.dismissNotice()
            scan.launch(Intent(activity, IntroQrScanActivity::class.java))
        },
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(stringResource(R.string.intro_qr_scan))
    }
}

/** The outcome of the last tap. The strings are resolved here, not in the VM. */
@Composable
internal fun NfcNoticeRow(notice: NfcNotice, onOpenChat: (String, String) -> Unit) {
    when (notice) {
        is NfcNotice.Added -> {
            val label = notice.name.ifBlank { notice.hashHex.take(8) }
            Button(
                onClick = { onOpenChat(notice.hashHex, label) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.nfc_added, label))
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
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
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
