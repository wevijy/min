// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Context
import android.text.format.Formatter

/**
 * The payload of one packet on the Link path — `min-packet::LINK_MDU`.
 *
 * MEDIA-IMAGE-RECOMPRESS: the cost of a picture is named in packets, not
 * megabytes — megabytes tell the user nothing about the mesh network. Since
 * TASK-691 the photo preview names it as "N times more packets"
 * ([originalCostRatio]); the dialog that stood here is gone.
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
