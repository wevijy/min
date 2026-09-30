// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.layout.width
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.height
import androidx.compose.foundation.layout.Box
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner

/**
 * TASK-190: server rows were a fixed 64 dp around two lines of text, so at
 * a large font the status line was cut off. The row now grows with its text.
 */
@RunWith(RobolectricTestRunner::class)
class NodeRowHeightTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun server_row_grows_with_a_large_font() {
        val addr = "relay.example.org:4242"
        compose.setContent {
            val base = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(base.density, fontScale = 2f)) {
                MinTheme {
                    Box(Modifier.width(320.dp)) {
                        NodeRow(
                            addr = addr,
                            verified = false,
                            active = false,
                            linked = false,
                            onConnect = {},
                            onDelete = {},
                        )
                    }
                }
            }
        }
        // The clickable row merges its texts, so this node is the whole row.
        val height = compose.onNodeWithText(addr, substring = true).getUnclippedBoundsInRoot().height
        assertTrue("row is $height, two lines at fontScale 2 need more than 64 dp", height > 64.dp)
    }
}
