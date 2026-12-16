// SPDX-License-Identifier: Apache-2.0
package org.min.android.navigation

import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.unit.Dp
import kotlinx.coroutines.flow.drop
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinTab
import org.min.android.ui.components.UnderGlassBar
import org.min.android.ui.theme.MinMotion

/**
 * TASK-656: the three tabs side by side in a pager — a horizontal swipe moves
 * between Chats, Contacts and Settings, the tab bar stays put over them, and
 * every page runs under its glass. [tab] is the saved route: the pager
 * follows it (a tap on the bar, Back to Chats, a deep link) and sets it when a
 * swipe settles.
 *
 * Who gets which horizontal drag (TASK-656 notes):
 * - the screen edges are the system's back gesture: nothing here excludes
 *   them, so an edge swipe is Back (on Contacts and Settings: to Chats);
 * - a chat row takes only drags toward the end edge, which the pager never
 *   wants on Chats, its first page; the rest go to the pager;
 * - the folder tabs above the list scroll first and hand the pager what they
 *   cannot use (nested scroll).
 */
@Composable
internal fun MainTabs(
    tab: String,
    onTab: (String) -> Unit,
    page: @Composable (tab: MinTab, barHeight: Dp) -> Unit,
) {
    val tabs = MinTab.entries
    val index = tabs.indexOfFirst { it.route == tab }.coerceAtLeast(0)
    val pager = rememberPagerState(initialPage = index) { tabs.size }
    val setTab by rememberUpdatedState(onTab)
    LaunchedEffect(pager) {
        // TASK-734: only a page the pager settles on later is news. Its first
        // value is the page restored with the pager, and coming back to the
        // tabs it would undo a tab set while they were away (a deep link).
        snapshotFlow { pager.settledPage }.drop(1).collect { setTab(tabs[it].route) }
    }
    LaunchedEffect(index) {
        if (pager.settledPage != index) pager.animateScrollToPage(index, animationSpec = MinMotion.enterSpec())
    }
    UnderGlassBar(
        ground = MaterialTheme.colorScheme.background,
        modifier = Modifier.fillMaxSize(),
        content = { barHeight ->
            HorizontalPager(
                state = pager,
                modifier = Modifier.fillMaxSize(),
                key = { tabs[it].route },
            ) { i ->
                page(tabs[i], barHeight)
            }
        },
    ) { backdrop ->
        // TASK-808: the bar's indicator stands where the pager is, between pages mid-swipe.
        BottomTabBar(
            current = tabs[pager.currentPage].route,
            onTab = onTab,
            backdrop = backdrop,
            position = { pager.currentPage + pager.currentPageOffsetFraction },
        )
    }
}
