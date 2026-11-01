// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import androidx.annotation.StringRes
import org.min.android.R
import uniffi.min_ffi.FfiException

/**
 * TASK-502: the notice for a node call the user started and the core
 * refused. `NotRunning` means no transport is on, and the words say so;
 * any other refusal is the action's own [failed] notice.
 */
@StringRes
internal fun refusalNotice(e: Throwable, @StringRes failed: Int): Int =
    if (e is FfiException.NotRunning) R.string.err_needs_network else failed
