// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.node.RelayConditions
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.PillButton
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors

/**
 * TASK-435: the onboarding question "help the network?". It says what relay
 * gives, what it costs and under which conditions, and that the phone cannot
 * read what it passes on; the answer sets the relay toggle of Settings →
 * Network. The default conditions are named because they are what the user
 * agrees to.
 */
@Composable
internal fun OnboardingRelayStep() {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            modifier = Modifier
                .size(72.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                MinIcons.ViaRelay,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(32.dp),
            )
        }
        Spacer(Modifier.height(24.dp))
        Text(
            text = stringResource(R.string.onb_relay_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(12.dp))
        Text(
            text = stringResource(R.string.onb_relay_body),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(12.dp))
        Text(
            text = stringResource(R.string.onb_relay_cost, RelayConditions.DEFAULT_THRESHOLD),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(12.dp))
        Text(
            text = stringResource(R.string.onb_relay_private),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
    }
}

/** The answer buttons under [OnboardingRelayStep]; [onAnswer] gets the wish to relay. */
@Composable
internal fun OnboardingRelayButtons(onAnswer: (Boolean) -> Unit) {
    PillButton(
        text = stringResource(R.string.onb_relay_yes),
        onClick = { onAnswer(true) },
        modifier = Modifier.fillMaxWidth(),
        primary = true,
    )
    PillButton(
        text = stringResource(R.string.onb_relay_no),
        onClick = { onAnswer(false) },
        modifier = Modifier.fillMaxWidth(),
    )
    Text(
        text = stringResource(R.string.onb_relay_hint),
        color = MaterialTheme.minColors.text3,
        style = MaterialTheme.typography.bodySmall,
        textAlign = TextAlign.Center,
        modifier = Modifier.fillMaxWidth(),
    )
}

@MinPreviews
@Composable
private fun OnboardingRelayPreview() {
    MinPreviewSurface {
        Column(
            modifier = Modifier.padding(horizontal = 24.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Box(modifier = Modifier.padding(horizontal = 8.dp)) { OnboardingRelayStep() }
            Spacer(Modifier.height(16.dp))
            OnboardingRelayButtons(onAnswer = {})
        }
    }
}
