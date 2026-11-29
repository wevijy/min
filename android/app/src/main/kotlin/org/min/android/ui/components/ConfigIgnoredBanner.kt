// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.node.ConfigFallbackReason
import org.min.android.R
import org.min.android.node.configFallbackReason
import uniffi.min_ffi.ConfigFallback

/**
 * `FFI-CONFIG-ERRORS-SWALLOWED`: "the node works, but not on your settings".
 *
 * The form was chosen by the decision of 2026-09-01 (option 3), and by its same boundary:
 * one cannot stay silent, but a modal dialog that cannot be closed is also wrong,
 * because the node IS working, just not the way it was asked. Hence a strip that can be
 * hidden, not a blocking window.
 *
 * Hiding lives in [remember], bound to the [fallback] itself: the same reason is
 * hidden until the screen is left, and a NEW one (the user fixed the file and got it wrong
 * differently) will show again. Keeping "hidden forever" in prefs would be exactly
 * the silence that this line was introduced to lift.
 */
@Composable
fun ConfigIgnoredBanner(fallback: ConfigFallback, modifier: Modifier = Modifier) {
    var hidden by remember(fallback) { mutableStateOf(false) }
    var detailOpen by remember(fallback) { mutableStateOf(false) }
    if (hidden) return

    val body = when (configFallbackReason(fallback.kind)) {
        ConfigFallbackReason.READ -> R.string.cfg_ignored_read
        ConfigFallbackReason.MALFORMED -> R.string.cfg_ignored_malformed
        ConfigFallbackReason.UNSUPPORTED -> R.string.cfg_ignored_unsupported
        ConfigFallbackReason.UNKNOWN -> R.string.cfg_ignored_unknown
    }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.error.copy(alpha = 0.14f))
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s2),
    ) {
        Text(
            text = stringResource(R.string.cfg_ignored_title),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleSmall,
        )
        Text(
            text = stringResource(body),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodySmall,
        )
        if (detailOpen) {
            // The technical reason from the loader. It carries no secrets: the `Display`
            // of `ConfigError` prints the path and (for `unsupported`) the list of
            // segments by name — a passphrase does not get there by construction
            // (`min-node/src/config.rs`, `IfacUnsupported`).
            Text(
                text = fallback.detail,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 6,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = MinSpacing.s4),
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s4),
        ) {
            // TASK-190: a button (role, 48 dp target), not bare clickable text.
            TextButton(onClick = { detailOpen = !detailOpen }) {
                Text(
                    text = stringResource(R.string.cfg_ignored_detail),
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            TextButton(onClick = { hidden = true }) {
                Text(stringResource(R.string.cfg_ignored_dismiss), style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}
