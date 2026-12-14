// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.R
import uniffi.min_ffi.NameRefusal

/**
 * TASK-731: the words for why an account name is refused. The rule is the
 * core's (`identity_name_refusal`, the one `identity_create` and
 * `identity_rename` apply); the app keeps no copy of it, it only says it.
 */
@Composable
internal fun nameRefusalText(refusal: NameRefusal): String = when (refusal) {
    NameRefusal.Empty -> stringResource(R.string.form_name_required)
    NameRefusal.Separator -> stringResource(R.string.name_refused_separator)
    is NameRefusal.TooLong -> stringResource(R.string.name_refused_too_long)
    NameRefusal.LeadingDot -> stringResource(R.string.name_refused_leading_dot)
    is NameRefusal.ReservedEnding -> stringResource(R.string.name_refused_ending, refusal.ending)
    NameRefusal.AppFile -> stringResource(R.string.name_refused_app_file)
}

/**
 * TASK-731: what [rule] says of [name] trimmed, as create and rename trim
 * it; `null` for a blank name, which the form says itself. Asked off the
 * main thread: the first touch of the core loads its library (TASK-213).
 */
@Composable
internal fun rememberNameRefusal(name: String, rule: (String) -> NameRefusal?): NameRefusal? {
    val trimmed = name.trim()
    val refusal by produceState<NameRefusal?>(null, trimmed) {
        value = if (trimmed.isEmpty()) null else withContext(Dispatchers.Default) { rule(trimmed) }
    }
    return refusal
}
