// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.ui.unit.Dp
import org.min.android.ui.theme.MinDimens

/**
 * Bottom content padding for a list under a floating action button: a 56 dp
 * FAB, its 20 dp margin and a 12 dp gap. Without it the last row stays
 * under the FAB with no way to scroll it out (TASK-190).
 */
val FabClearance = PaddingValues(bottom = MinDimens.fabClearance)

/** TASK-644: [FabClearance] for a list that also runs under a floating bar [below] tall. */
fun fabClearance(below: Dp): PaddingValues = PaddingValues(bottom = MinDimens.fabClearance + below)
