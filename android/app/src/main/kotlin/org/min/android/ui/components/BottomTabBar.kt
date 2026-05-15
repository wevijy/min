package org.min.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.stringResource
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.runtime.remember
import org.min.android.R
import org.min.android.ui.theme.minColors

/** Маршруты нижней навигации (Min.html TabBar): chats / nearby / settings. */
enum class MinTab(val route: String, val icon: ImageVector, val labelRes: Int) {
    Chats("chats", MinIcons.Chat, R.string.tab_chats),
    Nearby("nearby", MinIcons.Nearby, R.string.tab_nearby),
    Settings("settings", MinIcons.Settings, R.string.tab_settings),
}

@Composable
fun BottomTabBar(current: String, onTab: (String) -> Unit, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(top = 8.dp, bottom = 18.dp),
    ) {
        MinTab.entries.forEach { tab ->
            val active = current == tab.route
            val tint =
                if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2
            Column(
                modifier = Modifier
                    .weight(1f)
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                    ) { onTab(tab.route) }
                    .padding(top = 8.dp, bottom = 4.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Icon(
                    imageVector = tab.icon,
                    contentDescription = stringResource(tab.labelRes),
                    tint = tint,
                    modifier = Modifier.size(24.dp),
                )
                Text(
                    text = stringResource(tab.labelRes),
                    color = tint,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
        }
    }
}
