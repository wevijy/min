// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.verify

import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.SharedAvatar
import org.min.android.ui.components.sharedAvatarKey
import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.identity.SafetyNumber
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.AnimatedQr
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.MinIcons
import org.min.android.ui.contacts.ContactCardSheet
import org.min.android.ui.contacts.CardSheetState
import org.min.android.ui.contacts.CardSheetMode
import org.min.android.ui.contacts.CardButton
import org.min.android.ui.components.switchRow
import org.min.android.ui.nfc.NfcExchangeViewModel
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.QrPaper
import org.min.android.ui.theme.minColors

/**
 * MSGR-VERIFY: the safety verification screen with a contact.
 *
 * Shows the safety number (derived from the pair of dest-hashes, symmetric —
 * the counterpart has the same one) and our own contact QR. Scenarios (advisor):
 *  - **In person:** the counterpart scans the QR → auto-verified (UX-C
 *    scan flow, slice 2c) — no repeat manual number check is needed.
 *  - **Untrusted channel** (text/by ear): compare the number by voice or by eye,
 *    if it matches ⇒ no MITM ⇒ manually tap "Mark as verified".
 *
 * The crypto is sound even without this (announce enforces dest-hash↔pubkey); the screen
 * covers trust in the delivery channel for dest-hash + human-comparable display.
 */
@Composable
fun VerifyScreen(
    peerHashHex: String,
    peerName: String,
    onBack: () -> Unit,
    nodeVm: NodeViewModel,
) {
    val vm: VerifyViewModel = viewModel()
    val state by vm.state.collectAsState()
    var verified by rememberSaveable {
        mutableStateOf(nodeVm.contacts.isContactVerified(peerHashHex))
    }
    // TASK-633 п.3: the banner says "check via QR", so the other side's QR
    // is scanned from here; a QR scan of this contact verifies it.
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

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(
            title = stringResource(R.string.verify_title),
            subtitle = peerName,
            onBack = onBack,
        )
        // TASK-658: the contact's avatar; the chat header's one flies into it.
        val photo = nodeVm.state.collectAsStateWithLifecycle().value.peerAvatars[peerHashHex]
        SharedAvatar(
            sharedAvatarKey(peerHashHex),
            Modifier.align(Alignment.CenterHorizontally).padding(top = MinSpacing.s12),
        ) {
            Avatar(name = peerName, size = PROFILE_AVATAR, photo = photo)
        }
        when (val s = state) {
            is VerifyUi.Loading -> Centered(stringResource(R.string.verify_loading))
            is VerifyUi.Error -> Centered(stringResource(s.message))
            is VerifyUi.Ready -> {
                val number = rememberSafetyNumber(s.ownDestHashHex, peerHashHex)
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
                ) {
                    Text(
                        stringResource(R.string.verify_instruction),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(Modifier.height(MinSpacing.s16))
                    Surface(
                        shape = MinShapes.card,
                        color = MaterialTheme.colorScheme.surface,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            number ?: stringResource(R.string.verify_bad_hash),
                            color = MaterialTheme.colorScheme.onSurface,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.headlineSmall,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = MinSpacing.s20, horizontal = MinSpacing.s12),
                        )
                    }
                    // TASK-470: which node the contact is, comparable with the CLI.
                    Spacer(Modifier.height(MinSpacing.s12))
                    VerifyAddresses(peerHashHex = peerHashHex, ownHashHex = s.ownDestHashHex)
                    Spacer(Modifier.height(MinSpacing.s20))
                    Text(
                        stringResource(R.string.verify_qr_hint),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(Modifier.height(MinSpacing.s12))
                    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                        VerifyCardQr()
                    }
                    Spacer(Modifier.height(MinSpacing.s16))
                    VerifyScanButton(onScan = { scanning = true })
                    Spacer(Modifier.height(MinSpacing.s20))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .switchRow(on = verified) {
                                verified = it
                                nodeVm.contacts.setContactVerified(peerHashHex, it)
                            },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                stringResource(R.string.verify_mark_verified),
                                color = MaterialTheme.colorScheme.onSurface,
                                style = MaterialTheme.typography.bodyLarge,
                            )
                            Text(
                                stringResource(R.string.verify_mark_verified_sub),
                                color = MaterialTheme.minColors.text2,
                                style = MaterialTheme.typography.labelMedium,
                            )
                        }
                        Switch(checked = verified, onCheckedChange = null)
                    }
                }
            }
        }
    }
}

/** TASK-633 п.3: "Scan their QR" — the other half of the in-person check. */
@Composable
internal fun VerifyScanButton(onScan: () -> Unit) {
    CardButton(MinIcons.Qr, stringResource(R.string.verify_scan), onScan, Modifier.fillMaxWidth())
}

/** Deriving the number is safe against an invalid hash (the UI must not crash). */
@Composable
private fun rememberSafetyNumber(ownHashHex: String, peerHashHex: String): String? =
    androidx.compose.runtime.remember(ownHashHex, peerHashHex) {
        runCatching { SafetyNumber.compute(ownHashHex, peerHashHex) }.getOrNull()
    }

@Composable
private fun Centered(text: String) {
    Box(
        modifier = Modifier.fillMaxSize(),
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
            .padding(MinSpacing.s16),
    ) {
        card.qrFrames?.let { AnimatedQr(frames = it, modifier = Modifier.fillMaxSize()) }
    }
}

private val VERIFY_QR = 240.dp

/** TASK-658: the contact's avatar at the top of its profile. */
private val PROFILE_AVATAR = 72.dp
