// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.ui.chats.unreadBadge
import com.kyant.backdrop.Backdrop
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
 */
@Composable
fun BottomTabBar(
    current: String,
    onTab: (String) -> Unit,
    modifier: Modifier = Modifier,
    backdrop: Backdrop? = null,
    // TASK-581: the open requests for a conversation, on the Contacts tab.
    contactsBadge: Int = AppContainer.requests.peers.collectAsState().value.size,
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s12, end = MinSpacing.s12, top = MinSpacing.s8, bottom = MinSpacing.s12),
    ) {
        val glass = currentGlass()
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .glassPanel(glass, backdrop, MinShapes.tabBar)
                .glassInk(glass, backdrop)
                .padding(top = MinSpacing.s8, bottom = MinSpacing.s8)
                .selectableGroup(),
        ) {
            MinTab.entries.forEach { tab ->
                val active = current == tab.route
                val tint = if (active) MaterialTheme.colorScheme.onPrimary else glass.ink2
                Column(
                    modifier = Modifier
                        .weight(1f)
                        // TASK-190: a tab with its selected state and a press ripple;
                        // the label below is the only name (the icon stays silent).
                        .selectable(selected = active, role = Role.Tab, onClick = { onTab(tab.route) })
                        .padding(top = MinSpacing.s2, bottom = MinSpacing.s2),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
                ) {
                    val badge = if (tab == MinTab.Nearby) contactsBadge else 0
                    Box(
                        modifier = Modifier
                            .clip(MinShapes.tabPill)
                            .background(
                                if (active) MaterialTheme.colorScheme.primary else Color.Transparent,
                            )
                            .padding(horizontal = MinSpacing.s20, vertical = MinSpacing.s4),
                    ) {
                        Icon(
                            imageVector = tab.icon,
                            contentDescription = null,
                            tint = tint,
                            modifier = Modifier.size(22.dp),
                        )
                        if (badge > 0) TabBadge(badge, onPill = active, Modifier.align(Alignment.TopEnd))
                    }
                    Text(
                        text = stringResource(tab.labelRes),
                        color = if (active) glass.ink else glass.ink2,
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
            }
        }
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
