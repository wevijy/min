package org.min.android.ui.chats

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.stringResource
import org.min.android.R

/**
 * Заглушка списка чатов (Phase 4c). Реальный список + NetworkBanner + TabBar —
 * Phase 4d/4e. Временная кнопка «Профиль» — единственный вход в Identity до
 * появления Settings (4d).
 */
@Composable
fun ChatsPlaceholder(onOpenProfile: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.chats_title),
            color = MaterialTheme.colorScheme.onBackground,
            fontSize = 26.sp,
            fontWeight = FontWeight.Bold,
        )
        TextButton(onClick = onOpenProfile) {
            Text(
                stringResource(R.string.nav_profile),
                color = MaterialTheme.colorScheme.primary,
                fontSize = 15.sp,
            )
        }
    }
}
