// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import org.min.android.ui.components.MinIcons
import androidx.compose.material3.Icon
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.ui.components.MinLogo
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.SecretCopyButton
import org.min.android.ui.components.SecretOnScreen
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * Onboarding (simplified in M6 — 2 steps instead of 4; TASK-435 added the third):
 *  0 — logo/tag/pitch + name + opt-in of the 24-word security → creating the identity;
 *  1 — the backup phrase (mandatory for a new identity) → "I saved it";
 *  2 — "help the network?": the answer sets the relay toggle → onComplete.
 *
 * A repeated entry without a mnemonic skips both 1 and 2: the relay setting
 * stays what it was (default off). Should the process die on step 2, the
 * account is already onboarded and the app starts in the main screen with
 * relay off — the side that needs consent.
 *
 * The former decorative steps "identity ready" (NodesArt) and the fake "scan QR"
 * (FakeQr; both buttons led to onComplete anyway) were removed as filler — adding
 * contacts is done in the app (Nearby/QR), not in onboarding.
 */
@Composable
fun OnboardingScreen(
    onComplete: () -> Unit,
    vm: OnboardingViewModel = viewModel(),
) {
    val ui by vm.state.collectAsState()
    var step by rememberSaveable { mutableIntStateOf(0) }
    var name by rememberSaveable { mutableStateOf("") }

    // A freshly created identity (a mnemonic exists) → the mandatory backup step (1).
    // A repeated entry without a mnemonic → onboarding is not needed, we finish at once.
    LaunchedEffect(ui.done) {
        if (ui.done) {
            if (ui.mnemonic != null) step = 1 else onComplete()
        }
    }
    // TASK-190: the phrase step is mandatory. The account is already marked
    // onboarded, so Back here would leave without ever showing the phrase.
    BackHandler(enabled = step == 1) {}
    BackHandler(enabled = step == 2) { step = 1 }
    // TASK-190: after process death the step is restored but the phrase is
    // not; read it again, and leave if it cannot be read.
    LaunchedEffect(step, ui.mnemonic) {
        if (step == 1 && ui.mnemonic == null) vm.restorePhrase()
    }
    LaunchedEffect(ui.phraseLost) {
        if (ui.phraseLost) onComplete()
    }
    LaunchedEffect(ui.relayAnswered) {
        if (ui.relayAnswered) onComplete()
    }

    OnboardingContent(
        step = step,
        name = name,
        ui = ui,
        onName = { name = it },
        onStart = { vm.complete(name.trim()) },
        onSaved = { step = 2 },
        onRelayAnswer = vm::answerRelay,
    )
}

/**
 * TASK-560: what [OnboardingScreen] draws for [step] and [ui], without its
 * state, so a JVM screenshot can show any step without creating an identity.
 */
@Composable
internal fun OnboardingContent(
    step: Int,
    name: String,
    ui: OnboardingState,
    onName: (String) -> Unit,
    onStart: () -> Unit,
    onSaved: () -> Unit,
    onRelayAnswer: (Boolean) -> Unit,
) {
    // TASK-558: the button stays live; an empty name is said at the field
    // after the press, not by a grey button with no reason.
    var tried by rememberSaveable { mutableStateOf(false) }
    val submit = { if (name.isBlank()) tried = true else onStart() }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        // TASK-190: the 24-word phrase at font scale 1.3, a landscape phone or
        // step 0 under the keyboard outgrow this box. The scroll keeps the
        // weight's minimum height, so content that fits stays centred.
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 32.dp),
            contentAlignment = Alignment.Center,
        ) {
            when (step) {
                0 -> Step0(
                    name = name,
                    onName = onName,
                    nameMissing = tried && name.isBlank(),
                    onDone = submit,
                )
                2 -> OnboardingRelayStep()
                else -> ui.mnemonic?.let { StepBackup(phrase = it) }
                    ?: CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
            }
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 24.dp, end = 24.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            when (step) {
                0 -> {
                    if (ui.creating) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Text(
                                text = stringResource(R.string.onb_gen_keys),
                                color = MaterialTheme.minColors.text2,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    } else {
                        PillButton(
                            text = stringResource(R.string.onb_start),
                            onClick = submit,
                            modifier = Modifier.fillMaxWidth(),
                            primary = true,
                        )
                    }
                    ui.error?.let {
                        Text(
                            stringResource(it),
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                2 -> OnboardingRelayButtons(onAnswer = onRelayAnswer)
                else -> {
                    // TASK-193: marked sensitive on every API level and cleared
                    // after a timeout; TASK-391: the copy is confirmed in place.
                    SecretCopyButton(
                        secret = ui.mnemonic.orEmpty(),
                        enabled = ui.mnemonic != null,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    PillButton(
                        text = stringResource(R.string.onb_backup_saved),
                        onClick = onSaved,
                        modifier = Modifier.fillMaxWidth(),
                        primary = true,
                        enabled = ui.mnemonic != null,
                    )
                }
            }
        }
    }
}

@Composable
private fun Step0(name: String, onName: (String) -> Unit, nameMissing: Boolean, onDone: () -> Unit) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        MinLogo(size = 80.dp)
        Spacer(Modifier.height(28.dp))
        Text(
            text = stringResource(R.string.onb_tag),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.displaySmall,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.onb_pitch),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(24.dp))
        OutlinedTextField(
            value = name,
            onValueChange = onName,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text(stringResource(R.string.onb_name_label)) },
            placeholder = { Text(stringResource(R.string.onb_name_hint)) },
            isError = nameMissing,
            supportingText = if (nameMissing) {
                { Text(stringResource(R.string.onb_name_required), modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
            } else {
                null
            },
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { onDone() }),
        )
    }
}

/** M4: showing the 24-word backup phrase after creation (TASK-390). */
@Composable
private fun StepBackup(phrase: String) {
    SecretOnScreen() // TASK-194
    val words = phrase.split(" ").filter { it.isNotBlank() }
    val half = (words.size + 1) / 2
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.onb_backup_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = stringResource(R.string.onb_backup_hint),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(18.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(MinShapes.card)
                .background(MaterialTheme.colorScheme.surface)
                .padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            listOf(words.take(half), words.drop(half)).forEachIndexed { col, group ->
                Column(modifier = Modifier.weight(1f)) {
                    group.forEachIndexed { i, w ->
                        Text(
                            text = "${col * half + i + 1}. $w",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontFamily = FontFamily.Monospace,
                            // SEC-17 UI: 24 words = a slightly smaller size so that it fits without
                            // scrolling.
                            style = if (words.size > 12) MaterialTheme.typography.bodyMedium
                                    else MaterialTheme.typography.bodyLarge,
                            modifier = Modifier.padding(vertical = 3.dp),
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            // TASK-190: an icon, not an emoji; the text next to it says it all.
            Icon(
                MinIcons.Warning,
                contentDescription = null,
                tint = MaterialTheme.minColors.warn,
                modifier = Modifier.size(16.dp),
            )
            Text(
                stringResource(R.string.id_backup_warn),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
