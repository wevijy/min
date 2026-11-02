// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role

/**
 * TASK-190: makes a whole row the switch — role, on/off state and one focus
 * stop. The M3 `Switch` inside the row is then display-only
 * (`onCheckedChange = null`). TASK-559: the M3 `Switch` is the only switch.
 */
fun Modifier.switchRow(on: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit): Modifier =
    toggleable(value = on, enabled = enabled, role = Role.Switch, onValueChange = onChange)
