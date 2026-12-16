// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.testTag
import kotlin.math.abs
import kotlin.math.floor
import kotlin.math.roundToInt
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.ui.chats.unreadBadge
import com.kyant.backdrop.Backdrop
import org.min.android.ui.theme.MinGlass
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes

/** Bottom navigation routes (Min.html TabBar): chats / nearby / settings. */
enum class MinTab(val route: String, val icon: ImageVector, val labelRes: Int) {
    Chats("chats", MinIcons.Chat, R.string.tab_chats),
    Nearby("nearby", MinIcons.User, R.string.tab_nearby),
    Settings("settings", MinIcons.Settings, R.string.tab_settings),
}

/**
 * UI-REDESIGN M1: liquid-glass bottom bar (design track) — a floating
 * rounded panel with a thin border and an active pill under the icon.
 *
 * TASK-644: the panel is [glassPanel] — blur over [backdrop] (the chat list
 * passes one from [UnderGlassBar]), the translucent backing without it; its
 * captions carry the [glassInk] halo. Labels take the glass inks, as in
 * Material's navigation bar: the active one `ink`, the rest `ink2`. The active
 * icon sits on a solid accent pill in `onPrimary`, so it reads the same over
 * any photo; the inactive icons take `ink2`.
 *
 * TASK-808 (decided 2026-12-16): the pill is one indicator for the whole bar and
 * stands at [position] — the pager's page plus its offset, so a swipe drags
 * it between the tabs and it stretches on the way, as in Telegram; inks blend
 * by how close the pill is. Without [position] it rests on [current]. A tap
 * lights no ripple over the tab: the moving pill is its answer.
 */
@Composable
fun BottomTabBar(
    current: String,
    onTab: (String) -> Unit,
    modifier: Modifier = Modifier,
    backdrop: Backdrop? = null,
    position: (() -> Float)? = null,
    // TASK-581: the open requests for a conversation, on the Contacts tab.
    contactsBadge: Int = AppContainer.requests.peers.collectAsState().value.size,
) {
    val currentIndex = MinTab.entries.indexOfFirst { it.route == current }.coerceAtLeast(0).toFloat()
    val at = position ?: { currentIndex }
    val stretch = if (rememberReduceMotion()) 0f else TAB_INDICATOR_STRETCH
    Box(
        modifier = modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s12, end = MinSpacing.s12, top = MinSpacing.s8, bottom = MinSpacing.s12),
    ) {
        val glass = currentGlass()
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .glassPanel(glass, backdrop, MinShapes.tabBar)
                .glassInk(glass, backdrop)
                .testTag(TAB_BAR_TAG),
        ) {
            Box(Modifier.matchParentSize()) {
                Box(
                    Modifier
                        .tabIndicator(at, MinTab.entries.size, stretch)
                        .testTag(TAB_INDICATOR_TAG)
                        .clip(MinShapes.tabPill)
                        .background(MaterialTheme.colorScheme.primary),
                )
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = MinSpacing.s8, bottom = MinSpacing.s8)
                    .selectableGroup(),
            ) {
                MinTab.entries.forEachIndexed { i, tab ->
                    TabItem(
                        tab = tab,
                        active = current == tab.route,
                        share = tabActiveShare(at(), i),
                        badge = if (tab == MinTab.Nearby) contactsBadge else 0,
                        glass = glass,
                        onClick = { onTab(tab.route) },
                    )
                }
            }
        }
    }
}

/**
 * One tab: icon over label, inks blended by [share] (how close the pill
 * is). Split off the bar for the 256-register limit
 * (`scripts/check-compose-registers.py`).
 */
@Composable
private fun RowScope.TabItem(
    tab: MinTab,
    active: Boolean,
    share: Float,
    badge: Int,
    glass: MinGlass,
    onClick: () -> Unit,
) {
    Column(
        modifier = Modifier
            .weight(1f)
            // TASK-190: a tab with its selected state; the label below
            // is the only name (the icon stays silent). TASK-808: no
            // ripple — the indicator moving here answers the tap.
            .selectable(
                selected = active,
                interactionSource = null,
                indication = null,
                role = Role.Tab,
                onClick = onClick,
            )
            .padding(top = MinSpacing.s2, bottom = MinSpacing.s2),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
    ) {
        Box(modifier = Modifier.padding(horizontal = MinSpacing.s20, vertical = MinSpacing.s4)) {
            Icon(
                imageVector = tab.icon,
                contentDescription = null,
                tint = lerp(glass.ink2, MaterialTheme.colorScheme.onPrimary, share),
                modifier = Modifier.size(TabIconSize),
            )
            if (badge > 0) TabBadge(badge, onPill = share > 0.5f, Modifier.align(Alignment.TopEnd))
        }
        Text(
            text = stringResource(tab.labelRes),
            color = lerp(glass.ink2, glass.ink, share),
            style = MaterialTheme.typography.labelSmall,
        )
    }
}

internal const val TAB_BAR_TAG = "tab_bar"
internal const val TAB_INDICATOR_TAG = "tab_indicator"

private val TabIconSize = 22.dp

/** The indicator pill: the icon with [MinSpacing.s20] at its sides and [MinSpacing.s4] above and below. */
private val TabPillWidth = TabIconSize + MinSpacing.s20 * 2
private val TabPillHeight = TabIconSize + MinSpacing.s4 * 2

/** Its top in the panel: the row's top padding plus the tab's. */
private val TabPillTop = MinSpacing.s8 + MinSpacing.s2

/** How much of a tab's width the pill gains halfway between two tabs (TASK-808). */
private const val TAB_INDICATOR_STRETCH = 0.4f

/** Where the indicator stands on a bar: its start edge and width, in the bar's pixels. */
internal data class TabIndicatorSpan(val start: Float, val width: Float)

/**
 * TASK-808: the indicator's span on a bar [barWidth] wide with [count] equal
 * tabs, at [position] (a tab index plus the pager's offset; clamped to the
 * bar). It is centred under the position and [pillWidth] wide on a tab;
 * between two tabs it gains up to [stretch] of a tab's width, most halfway.
 * In [rtl] the tabs run from the right edge.
 */
internal fun tabIndicatorSpan(
    position: Float,
    count: Int,
    barWidth: Float,
    pillWidth: Float,
    stretch: Float,
    rtl: Boolean,
): TabIndicatorSpan {
    val slot = barWidth / count
    val p = position.coerceIn(0f, (count - 1).toFloat())
    val f = p - floor(p)
    val width = pillWidth + stretch * slot * 4f * f * (1f - f)
    val center = (p + 0.5f) * slot
    val start = center - width / 2
    return TabIndicatorSpan(if (rtl) barWidth - start - width else start, width)
}

/** TASK-808: how much tab [index] is lit with the indicator at [position]: 1 on it, 0 a tab away. */
internal fun tabActiveShare(position: Float, index: Int): Float = (1f - abs(position - index)).coerceIn(0f, 1f)

/**
 * Lays the indicator out over the whole panel: [tabIndicatorSpan] for the
 * panel's width. [position] is read here, in layout, so a swipe moves the
 * pill without recomposing the bar for it.
 */
private fun Modifier.tabIndicator(position: () -> Float, count: Int, stretch: Float): Modifier =
    layout { measurable, constraints ->
        val span = tabIndicatorSpan(
            position(),
            count,
            constraints.maxWidth.toFloat(),
            TabPillWidth.toPx(),
            stretch,
            rtl = layoutDirection == LayoutDirection.Rtl,
        )
        val pill = measurable.measure(Constraints.fixed(span.width.roundToInt(), TabPillHeight.roundToPx()))
        layout(constraints.maxWidth, constraints.maxHeight) {
            pill.place(span.start.roundToInt(), TabPillTop.roundToPx())
        }
    }

/**
 * TASK-581: a count on a tab's icon, read out in words. On the active tab's
 * solid accent pill ([onPill]) the colours swap, or the badge would vanish.
 */
@Composable
private fun TabBadge(count: Int, onPill: Boolean, modifier: Modifier = Modifier) {
    val description = pluralStringResource(R.plurals.tab_requests_cd, count, count)
    val scheme = MaterialTheme.colorScheme
    Box(
        modifier = modifier
            .clip(CircleShape)
            .background(if (onPill) scheme.onPrimary else scheme.primary)
            .padding(horizontal = MinSpacing.s4)
            .clearAndSetSemantics { contentDescription = description },
    ) {
        Text(
            unreadBadge(count),
            color = if (onPill) scheme.primary else scheme.onPrimary,
            style = MaterialTheme.typography.labelSmall,
        )
    }
}

/**
 * TASK-808: the bar on Chats, on Settings, and mid-swipe between Chats and
 * Contacts — the pill stretched between them.
 */
@MinPreviews
@Composable
private fun BottomTabBarStatesPreview() {
    MinPreviewSurface {
        Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
            BottomTabBar(current = MinTab.Chats.route, onTab = {}, contactsBadge = 2)
            BottomTabBar(current = MinTab.Settings.route, onTab = {}, contactsBadge = 2)
            BottomTabBar(current = MinTab.Chats.route, onTab = {}, position = { 0.5f }, contactsBadge = 2)
        }
    }
}
