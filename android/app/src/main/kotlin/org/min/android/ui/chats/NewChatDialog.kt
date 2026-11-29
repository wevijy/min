// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.rememberScrollState
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.verticalScroll
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.res.stringResource
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.min.android.identity.AddressWidth
import org.min.android.identity.ContactHash
import org.min.android.qr.PortraitCaptureActivity
import org.min.android.uri.ContactUri
import org.min.android.uri.InviteUri
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.PillButton
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * Dialog to start a new 1-on-1 chat by the contact's LXMF destination hash.
 *
 * The hash is normalised on the fly ([ContactHash]): it accepts the grouped form
 * from `IdentityScreen`, a `0x` prefix, whitespace. The button is active only with a
 * valid address. The name is optional — an empty one is filled by the caller's fallback.
 */
@Composable
fun NewChatDialog(
    onDismiss: () -> Unit,
    onConfirm: (hash: String, name: String, verified: Boolean) -> Unit,
    onAcceptInvite: (InviteUri) -> Unit = {},
    onScanCard: () -> Unit = {},
) {
    var hashInput by remember { mutableStateOf("") }
    var nameInput by remember { mutableStateOf("") }
    // MSGR-VERIFY: a hash that came from a QR scan (an in-person meeting = trusted
    // out-of-band). Manual input is NOT trusted. Editing the field after a scan breaks
    // equality → auto-verify will not fire.
    var scannedHash by remember { mutableStateOf<String?>(null) }
    // `GROUP-FABRICATED-IN-OWNERS-NAME`: an invite of the old format (without
    // `key`) is no longer parsed. Without this flag it would reach the common
    // "raw text in the field" branch and the person would read `newchat_invalid` —
    // i.e. about the address, not about what happened.
    var staleInvite by remember { mutableStateOf(false) }
    val normalized = ContactHash.normalize(hashInput)
    val showInvalid = hashInput.isNotBlank() && normalized == null && !staleInvite
    val scanPrompt = stringResource(R.string.newchat_scan_prompt)
    val scanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val scanned = result.contents ?: return@rememberLauncherForActivityResult
        when (val code = classifyScanned(scanned)) {
            // F10 S4b: an invite QR takes priority — if the scanner read an invite to a group
            // (not a contact), pass it to the host without substituting
            // hashInput (a new chat ≠ accept-invite-to-group). The host closes the dialog.
            is ScannedCode.Invite -> {
                staleInvite = false
                onAcceptInvite(code.invite)
            }
            // This is an invite, but of the wrong format: there is nothing to parse it with,
            // and the signing key must not be guessed — this check is why the field exists.
            ScannedCode.StaleInvite -> {
                staleInvite = true
                hashInput = ""
            }
            // TASK-396: one frame of a contact card; the card scanner on the
            // host collects the rest. The host closes the dialog.
            ScannedCode.CardFrame -> {
                staleInvite = false
                onScanCard()
            }
            is ScannedCode.Contact -> {
                staleInvite = false
                hashInput = code.uri.hash
                scannedHash = code.uri.hash // QR scan = trusted source
                // An empty/absent name in the QR does NOT overwrite the name the user
                // already typed (ContactUri.parse → "" for name= or no name).
                if (code.uri.name.isNotEmpty()) nameInput = code.uri.name
            }
            // Not a contact QR → raw text into the field: the existing
            // showInvalid path fires (newchat_invalid), with no new toast/string.
            is ScannedCode.Raw -> {
                staleInvite = false
                hashInput = code.text
            }
        }
    }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = MinShapes.dialog,
            color = MaterialTheme.colorScheme.surface,
        ) {
            // TASK-190: in landscape or at font scale 1.3 the dialog is taller
            // than the window; it scrolls instead of cutting off its buttons.
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(MinSpacing.s20),
            ) {
                Text(
                    stringResource(R.string.newchat_title),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                )
                Spacer(Modifier.height(MinSpacing.s16))
                OutlinedTextField(
                    value = hashInput,
                    onValueChange = { typed ->
                        // UX-D: pasting a `min://contact?...` URI extracts the hash
                        // like a scan, BUT does not make it verified (paste = manual input,
                        // not trusted out-of-band — MSGR-VERIFY).
                        val parsed = ContactUri.parse(typed)
                        if (parsed != null) {
                            hashInput = parsed.hash
                            if (parsed.name.isNotEmpty() && nameInput.isBlank()) {
                                nameInput = parsed.name
                            }
                        } else {
                            hashInput = typed
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    isError = showInvalid,
                    placeholder = { Text(stringResource(R.string.newchat_hash_hint, AddressWidth.HEX_CHARS)) },
                    textStyle = MaterialTheme.typography.bodyMedium
                        .copy(fontFamily = FontFamily.Monospace),
                    trailingIcon = {
                        IconButton(onClick = {
                            scanLauncher.launch(
                                ScanOptions()
                                    .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                    .setBeepEnabled(false)
                                    // FT-2: portrait capture + lock — otherwise the
                                    // default CaptureActivity flips the screen to landscape
                                    // (even without autorotate).
                                    .setCaptureActivity(PortraitCaptureActivity::class.java)
                                    .setOrientationLocked(true)
                                    .setPrompt(scanPrompt),
                            )
                        }) {
                            Icon(
                                MinIcons.Qr,
                                contentDescription = stringResource(R.string.newchat_scan),
                                tint = MaterialTheme.colorScheme.primary,
                            )
                        }
                    },
                )
                if (showInvalid) {
                    Spacer(Modifier.height(MinSpacing.s8))
                    Text(
                        stringResource(R.string.newchat_invalid, AddressWidth.HEX_CHARS),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (staleInvite) {
                    Spacer(Modifier.height(MinSpacing.s8))
                    Text(
                        stringResource(R.string.invite_stale_format),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Spacer(Modifier.height(MinSpacing.s12))
                OutlinedTextField(
                    value = nameInput,
                    onValueChange = { nameInput = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text(stringResource(R.string.newchat_name_hint)) },
                )
                Spacer(Modifier.height(MinSpacing.s20))
                PillButton(
                    text = stringResource(R.string.newchat_start),
                    onClick = {
                        normalized?.let {
                            // verified only if the confirmed hash is exactly
                            // equal to the scanned one (not edited).
                            onConfirm(it, nameInput.trim(), scannedHash == it)
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    primary = true,
                    enabled = normalized != null,
                )
                Spacer(Modifier.height(MinSpacing.s4))
                TextButton(
                    onClick = onDismiss,
                    modifier = Modifier.align(Alignment.CenterHorizontally),
                ) {
                    Text(
                        stringResource(R.string.close),
                        color = MaterialTheme.minColors.text2,
                    )
                }
            }
        }
    }
}
