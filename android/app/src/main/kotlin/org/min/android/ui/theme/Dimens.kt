// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.ui.unit.dp

/**
 * TASK-186: sizes that carry a rule rather than a look. A call site that
 * means one of these takes it from here, so the rule has one owner.
 *
 * Plain spacing (padding, gaps) stays at the call site for now: the values
 * follow `site/prototype/app.css` screen by screen and do not yet form a
 * scale worth naming.
 */
object MinDimens {
    /**
     * Smallest side of anything the user taps: Material's 48 dp minimum.
     * Taken as `heightIn(min = …)` by rows and as `size(…)` by round controls.
     */
    val touchTarget = 48.dp

    /** Icon tile at the start of a settings row (`.row-tile`), shaped by [MinShapes.rowTile]. */
    val rowTile = 40.dp

    /**
     * Bottom padding of a list under a floating action button: the 56 dp FAB,
     * its 20 dp margin and a 12 dp gap (TASK-190). A size, not a spacing step.
     */
    val fabClearance = 88.dp
}
