// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Context
import android.text.format.Formatter
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import org.min.android.media.ImageAttachment
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog

/**
 * MEDIA-IMAGE-RECOMPRESS: ask whether to send the recompressed photo or the original.
 *
 * **Why a dialog, not silent recompression** (decision 2026-08-22).
 * Silently degrading picture quality is the same dishonesty as silently degrading
 * delivery: the person sees in the chat something other than what they sent, and has no
 * way to learn that. So the recompression is named in numbers, and the original stays
 * available with one tap.
 *
 * The cost of the original is named **in packets, not megabytes**: megabytes tell the user
 * nothing about the mesh network, while "29 000 packets instead of 170" does.
 * The divisor is `min-packet::LINK_MDU` (414 B), the payload of one packet
 * on the Link path.
 */
@Composable
fun ImageSendDialog(
    original: ByteArray,
    encoded: ImageAttachment.Encoded,
    // TASK-708: `isOriginal` — the person chose the original; only it may go as the picked file.
    onSend: (type: String, bytes: ByteArray, isOriginal: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    val ctx = LocalContext.current
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.image_send_title)) },
        text = {
            Text(
                stringResource(
                    R.string.image_send_body,
                    humanSize(ctx, original.size.toLong()),
                    humanSize(ctx, encoded.bytes.size.toLong()),
                    packetsFor(encoded.bytes.size),
                    packetsFor(original.size),
                ),
            )
        },
        confirmButton = {
            DialogPrimaryButton(onClick = { onSend(encoded.type, encoded.bytes, false) }) {
                Text(stringResource(R.string.image_send_compressed))
            }
        },
        dismissButton = {
            DialogGhostButton(
                onClick = { onSend(ImageAttachment.typeOf(original), original, true) },
            ) {
                Text(stringResource(R.string.image_send_original))
            }
        },
    )
}

/**
 * The payload of one packet on the Link path — `min-packet::LINK_MDU`.
 *
 * The number is a literal here on purpose and with a limit: it participates only in
 * the text for the person, not in the chunking. If it were routed through FFI, the constant
 * would have to cross the boundary for the sake of a dialog string; if it drifts from
 * Rust, the estimate will lie, but not the protocol. The order of magnitude
 * ("thousands of packets vs a hundred") does not depend on byte units.
 */
private const val LINK_MDU_BYTES = 414

internal fun packetsFor(bytes: Int): Int = (bytes + LINK_MDU_BYTES - 1) / LINK_MDU_BYTES

/** A size with units in the language of the device (TASK-190: units were fixed in code). */
internal fun humanSize(context: Context, bytes: Long): String = Formatter.formatShortFileSize(context, bytes)
