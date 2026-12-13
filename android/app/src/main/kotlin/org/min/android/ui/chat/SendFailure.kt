// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.annotation.StringRes
import org.min.android.R

/**
 * TASK-711: why the node gave up on one of our 1:1 sends, as a person reads
 * it. The node names the reason in `SendStatus::Failed { reason }`, a
 * free-form string meant for logs; the bubble and «Подробнее о сообщении»
 * show [words] instead, never the string itself.
 *
 * The kinds are the refusals the node can send for a 1:1 message today,
 * each read from its emitting site in `crates/min-node/src` (the table in
 * `SendFailureTest` names them). Group, roster and channel sends have their
 * own receipts and are not listed.
 */
enum class SendFailure(@StringRes val words: Int) {
    NO_PATH(R.string.send_failure_no_path),
    EXPIRED(R.string.send_failure_expired),
    NO_SECURE_SESSION(R.string.send_failure_no_secure_session),
    TOO_LARGE(R.string.send_failure_too_large),
    ATTACHMENT_TOO_LARGE(R.string.send_failure_attachment_too_large),
    FILE_OVER_LIMIT(R.string.send_failure_file_over_limit),
    ONE_FILE_PER_MESSAGE(R.string.send_failure_one_file_per_message),
    FILE_MISSING(R.string.send_failure_file_missing),
    FILE_UNREADABLE(R.string.send_failure_file_unreadable),
    FILE_NAME_REFUSED(R.string.send_failure_file_name_refused),
    INTERRUPTED_BY_RESTART(R.string.send_failure_interrupted_by_restart),
    OLD_FORMAT(R.string.send_failure_old_format),
    TOO_MANY_WAITING(R.string.send_failure_too_many_waiting),
    CONNECTION_LOST(R.string.send_failure_connection_lost),
    PEER_SILENT(R.string.send_failure_peer_silent),
    PEER_GAVE_UP(R.string.send_failure_peer_gave_up),
    TRANSFER_NOT_STARTED(R.string.send_failure_transfer_not_started),
    NODE_UNREACHABLE(R.string.send_failure_node_unreachable),
    NODE_MALFORMED(R.string.send_failure_node_malformed),
    NODE_NO_STAMP(R.string.send_failure_node_no_stamp),
    NODE_FULL(R.string.send_failure_node_full),
    NODE_NOT_ADMITTED(R.string.send_failure_node_not_admitted),
    NODE_THROTTLED(R.string.send_failure_node_throttled),
    DEVICE_ERROR(R.string.send_failure_device_error),

    /** A reason this version does not know: still said, never left blank. */
    UNKNOWN(R.string.send_failure_unknown),
}

/**
 * The node's words in [reason] as a [SendFailure]. Exact strings where the
 * node sends a fixed text, the fixed head where it appends a detail (an
 * error, a link id). The strings are the node's, as it sends them: one
 * changed there falls to [SendFailure.UNKNOWN] here, which still says
 * something, and `SendFailureTest` names every one.
 */
fun sendFailureOf(reason: String): SendFailure {
    val r = reason.trim()
    EXACT[r]?.let { return it }
    // secure_send.rs: "link <hex> session is not active (teardown?)".
    if (r.startsWith("link ") && r.endsWith(LINK_NOT_ACTIVE_TAIL)) return SendFailure.CONNECTION_LOST
    return PREFIXES.firstOrNull { (head, _) -> r.startsWith(head) }?.second ?: SendFailure.UNKNOWN
}

private val EXACT: Map<String, SendFailure> = mapOf(
    // path_retry.rs: the pathfinder ran out of tries.
    "NoPath" to SendFailure.NO_PATH,
    // delivery.rs DELIVERY_EXPIRED_REASON: the queue term ran out.
    "not delivered: wait period expired" to SendFailure.EXPIRED,
    // node.rs, the refusals before the queue row.
    "body exceeds Resource MAX_EFFICIENT_SIZE (1 MiB-1)" to SendFailure.TOO_LARGE,
    "attachment over the inline cap: send it as a file" to SendFailure.ATTACHMENT_TOO_LARGE,
    "file over this device's send limit" to SendFailure.FILE_OVER_LIMIT,
    "long-term queue stores one file attachment: send them one per message" to SendFailure.ONE_FILE_PER_MESSAGE,
    "file not found: import it again" to SendFailure.FILE_MISSING,
    "file record unreadable" to SendFailure.FILE_UNREADABLE,
    "file name or type cannot be sent: rename it" to SendFailure.FILE_NAME_REFUSED,
    // held_queues.rs: a queue row the restart left without its wire.
    "lost-during-resolution" to SendFailure.INTERRUPTED_BY_RESTART,
    "resource-transfer-interrupted" to SendFailure.INTERRUPTED_BY_RESTART,
    "classic-envelope-retired" to SendFailure.OLD_FORMAT,
    // outgoing_rows.rs: the wait for the peer's keys is full.
    "bundle-wait-full" to SendFailure.TOO_MANY_WAITING,
    // fail_upload_attempt (delivery.rs) callers: one transfer attempt ended.
    "Resource-Link torn down before delivery" to SendFailure.CONNECTION_LOST,
    "Link vanished right after upgrade" to SendFailure.CONNECTION_LOST,
    "Resource transfer timed out (no proof)" to SendFailure.PEER_SILENT,
    "Receiver gave up on the transfer" to SendFailure.PEER_GAVE_UP,
    "resource init failed" to SendFailure.TRANSFER_NOT_STARTED,
    "secure resource start_send failed" to SendFailure.TRANSFER_NOT_STARTED,
    "PQ channel to the node did not come up" to SendFailure.NODE_UNREACHABLE,
    // propagation.rs UploadReject::reason: the node's verdict on an upload.
    "propagation node rejected the upload: malformed envelope" to SendFailure.NODE_MALFORMED,
    "propagation node rejected the upload: envelope stamp not paid" to SendFailure.NODE_NO_STAMP,
    "propagation node dropped the upload: its queue is full" to SendFailure.NODE_FULL,
    "propagation node rejected the upload: this node does not admit you" to SendFailure.NODE_NOT_ADMITTED,
    "propagation node throttled the upload: too many rejects, try later" to SendFailure.NODE_THROTTLED,
)

private const val LINK_NOT_ACTIVE_TAIL = "session is not active (teardown?)"

private val PREFIXES: List<Pair<String, SendFailure>> = listOf(
    // secure_send.rs: "… (call EstablishSecureSession)".
    "no secure session to recipient" to SendFailure.NO_SECURE_SESSION,
    // secure_send.rs, message.rs, outgoing_rows.rs: "<step>: <error>".
    "store: " to SendFailure.DEVICE_ERROR,
    "ratchet encrypt: " to SendFailure.DEVICE_ERROR,
)
