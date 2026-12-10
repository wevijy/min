// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import androidx.annotation.StringRes
import org.min.android.R
import org.min.android.store.NewerContactSnapshotException
import uniffi.min_ffi.FfiException

/**
 * TASK-502: the notice for a node call the user started and the core
 * refused. `NotRunning` means no transport is on, and the words say so;
 * data of a newer Min asks to update it (TASK-697, [newerAppNotice]); any
 * other refusal is the action's own [failed] notice.
 */
@StringRes
internal fun refusalNotice(e: Throwable, @StringRes failed: Int): Int =
    if (e is FfiException.NotRunning) R.string.err_needs_network else newerAppNotice(e, failed)

/**
 * TASK-683: whether [e] says the data was written by a newer Min — the
 * core's `NeedsNewerApp` (a database schema, a backup, a sealed key) or the
 * address book's snapshot. One text for all: [R.string.err_needs_newer_app].
 */
internal fun needsNewerApp(e: Throwable?): Boolean =
    e is FfiException.NeedsNewerApp || e is NewerContactSnapshotException

/** TASK-683: [R.string.err_needs_newer_app] when [e] is [needsNewerApp], else [otherwise]. */
@StringRes
internal fun newerAppNotice(e: Throwable?, @StringRes otherwise: Int): Int =
    if (needsNewerApp(e)) R.string.err_needs_newer_app else otherwise
