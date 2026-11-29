// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.ui.unit.dp

/**
 * TASK-606: the spacing scale — padding, `spacedBy` gaps and `Spacer`s.
 * A 4 dp grid plus 2 dp for the small things (decision 2026-11-26);
 * the off-grid values went to the nearest step (3→4, 6→8, 10→12, 14→16,
 * 18→20; 1→2, 5→4, 7→8, 9→8, 11→12, 13→12, 22→24). Each name is its value,
 * so a reader sees the size; a value off the scale has no name, and
 * `SpacingPolicyTest` keeps literals out of spacing calls outside this
 * package. Sizes of things (icons, rows, touch targets) are not spacing:
 * they live in [MinDimens] or at their call.
 */
object MinSpacing {
    val s2 = 2.dp
    val s4 = 4.dp
    val s8 = 8.dp
    val s12 = 12.dp
    val s16 = 16.dp
    val s20 = 20.dp
    val s24 = 24.dp
    val s28 = 28.dp
    val s32 = 32.dp
}
