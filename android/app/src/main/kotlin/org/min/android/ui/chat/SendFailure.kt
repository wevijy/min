// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.annotation.StringRes
import org.min.android.R
import uniffi.min_ffi.SendFailReason

/**
 * TASK-711: why the node gave up on one of our 1:1 sends, as a person reads
 * it. TASK-728: the node names the reason ([SendFailReason], one list, owned
 * by `min-node`) and the app only gives the words here; the bubble and
 * «Подробнее о сообщении» show [words].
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

    /** A reason of a group, channel or roster send: not shown on a 1:1 bubble. */
    UNKNOWN(R.string.send_failure_unknown),
}

/**
 * The words for the node's [reason]. Exhaustive: a reason the node adds does
 * not compile here until it is given words. The last five belong to group,
 * channel and roster sends, whose bubbles show no reason.
 */
fun sendFailureOf(reason: SendFailReason): SendFailure = when (reason) {
    SendFailReason.NO_PATH -> SendFailure.NO_PATH
    SendFailReason.EXPIRED -> SendFailure.EXPIRED
    SendFailReason.NO_SECURE_SESSION -> SendFailure.NO_SECURE_SESSION
    SendFailReason.TOO_LARGE -> SendFailure.TOO_LARGE
    SendFailReason.ATTACHMENT_TOO_LARGE -> SendFailure.ATTACHMENT_TOO_LARGE
    SendFailReason.FILE_OVER_LIMIT -> SendFailure.FILE_OVER_LIMIT
    SendFailReason.ONE_FILE_PER_MESSAGE -> SendFailure.ONE_FILE_PER_MESSAGE
    SendFailReason.FILE_MISSING -> SendFailure.FILE_MISSING
    SendFailReason.FILE_UNREADABLE -> SendFailure.FILE_UNREADABLE
    SendFailReason.FILE_NAME_REFUSED -> SendFailure.FILE_NAME_REFUSED
    SendFailReason.INTERRUPTED_BY_RESTART -> SendFailure.INTERRUPTED_BY_RESTART
    SendFailReason.OLD_FORMAT -> SendFailure.OLD_FORMAT
    SendFailReason.TOO_MANY_WAITING -> SendFailure.TOO_MANY_WAITING
    SendFailReason.CONNECTION_LOST -> SendFailure.CONNECTION_LOST
    SendFailReason.PEER_SILENT -> SendFailure.PEER_SILENT
    SendFailReason.PEER_GAVE_UP -> SendFailure.PEER_GAVE_UP
    SendFailReason.TRANSFER_NOT_STARTED -> SendFailure.TRANSFER_NOT_STARTED
    SendFailReason.NODE_UNREACHABLE -> SendFailure.NODE_UNREACHABLE
    SendFailReason.NODE_MALFORMED -> SendFailure.NODE_MALFORMED
    SendFailReason.NODE_NO_STAMP -> SendFailure.NODE_NO_STAMP
    SendFailReason.NODE_FULL -> SendFailure.NODE_FULL
    SendFailReason.NODE_NOT_ADMITTED -> SendFailure.NODE_NOT_ADMITTED
    SendFailReason.NODE_THROTTLED -> SendFailure.NODE_THROTTLED
    SendFailReason.DEVICE_ERROR -> SendFailure.DEVICE_ERROR
    SendFailReason.NOT_A_CHANNEL_POST,
    SendFailReason.GROUP_UNKNOWN,
    SendFailReason.NO_GROUP_MEMBERS,
    SendFailReason.ROSTER_UNKNOWN,
    SendFailReason.NOT_ROSTER_OWNER,
    -> SendFailure.UNKNOWN
}
