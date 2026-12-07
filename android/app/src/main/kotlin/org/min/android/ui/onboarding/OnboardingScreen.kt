// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinSpacing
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
import androidx.compose.material3.TextButton
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import org.min.android.MinApp
import org.min.android.ui.backup.BackupNote
import org.min.android.ui.backup.BackupNoteText
import org.min.android.ui.backup.rememberRestoreFlow
import org.min.android.ui.components.MinLogo
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.SecretCopyButton
import org.min.android.ui.components.SecretOnScreen
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/** The onboarding steps; the numbers are saved state, so they stay as they were. */
internal object OnboardingStep {
    const val NAME = 0
    const val PHRASE = 1
    const val RELAY = 2

    /** TASK-561: three words of the phrase asked back. */
    const val CHECK = 3

    /** How many steps a new account goes through. */
    const val TOTAL = 4

    /** The 1-based place of [step] in the order the user sees. */
    fun ordinal(step: Int): Int = when (step) {
        NAME -> 1
        PHRASE -> 2
        CHECK -> 3
        else -> 4
    }
}

/**
 * Onboarding (simplified in M6 — 2 steps instead of 4; TASK-435 added the
 * relay question, TASK-561 the phrase check):
 *  NAME — logo/tag/pitch + name → creating the identity; or a restore from a
 *         backup file, which creates nothing;
 *  PHRASE — the backup phrase (mandatory for a new identity) → "I saved it";
 *  CHECK — three words of it asked back, or "Check later" (the reminder
 *         stays in Settings until a check passes);
 *  RELAY — "help the network?": the answer sets the relay toggle → onComplete.
 *
 * A repeated entry without a mnemonic skips the rest: the relay setting
 * stays what it was (default on since TASK-579). Should the process die
 * after the account exists, it is already onboarded and the app starts in
 * the main screen with relay on, as a restore from a copy does (decided
 * 2026-12-07: a fresh account helps the network).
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
    val context = LocalContext.current
    val phraseCheck = remember { PhraseCheckFlag(MinApp.from(context).prefs) }
    var step by rememberSaveable { mutableIntStateOf(OnboardingStep.NAME) }
    var name by rememberSaveable { mutableStateOf("") }
    // The words typed back are words of the phrase: memory only, never saved state.
    var check by remember { mutableStateOf<PhraseCheckState?>(null) }
    var restoreNote by remember { mutableStateOf<BackupNote?>(null) }
    val restore = rememberRestoreFlow(onNote = { restoreNote = it }, onRestored = onComplete)

    // A freshly created identity (a mnemonic exists) → the mandatory backup step.
    // A repeated entry without a mnemonic → onboarding is not needed, we finish at once.
    LaunchedEffect(ui.done) {
        if (ui.done) {
            if (ui.mnemonic != null) {
                // TASK-561: the check is owed from this moment, whichever way
                // the user leaves onboarding.
                phraseCheck.pending = true
                step = OnboardingStep.PHRASE
            } else {
                onComplete()
            }
        }
    }
    // TASK-190: after process death the step is restored but the phrase is
    // not; read it again, and leave if it cannot be read.
    LaunchedEffect(step, ui.mnemonic) {
        if ((step == OnboardingStep.PHRASE || step == OnboardingStep.CHECK) && ui.mnemonic == null) vm.restorePhrase()
    }
    LaunchedEffect(ui.phraseLost) {
        if (ui.phraseLost) onComplete()
    }
    LaunchedEffect(ui.relayAnswered) {
        if (ui.relayAnswered) onComplete()
    }
    // A fresh check each time the step opens; after process death too.
    LaunchedEffect(step, ui.mnemonic) {
        val phrase = ui.mnemonic ?: return@LaunchedEffect
        if (step == OnboardingStep.CHECK && check == null) check = PhraseCheckState.of(phrase)
    }

    OnboardingContent(
        step = step,
        name = name,
        ui = ui,
        onName = { name = it },
        onStart = {
            // The account exists already (Back from the phrase): go forward, create nothing.
            if (ui.done && ui.mnemonic != null) step = OnboardingStep.PHRASE else vm.complete(name.trim())
        },
        onSaved = {
            check = null
            step = OnboardingStep.CHECK
        },
        onRelayAnswer = vm::answerRelay,
        onRestore = {
            restoreNote = null
            restore.start()
        },
        restoring = restore.busy,
        restoreNote = restoreNote,
        check = check,
        onCheckPassed = {
            phraseCheck.pending = false
            check?.clear()
            step = OnboardingStep.RELAY
        },
        onCheckLater = {
            // The flag set at creation stays: the reminder waits in Settings.
            check?.clear()
            step = OnboardingStep.RELAY
        },
        onStep = { step = it },
    )
}

/** Where Back leads from [step]; null leaves Back to the system. */
internal fun onboardingBackTarget(step: Int): Int? = when (step) {
    OnboardingStep.PHRASE -> OnboardingStep.NAME
    OnboardingStep.CHECK -> OnboardingStep.PHRASE
    OnboardingStep.RELAY -> OnboardingStep.PHRASE
    else -> null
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
    onRestore: () -> Unit = {},
    restoring: Boolean = false,
    restoreNote: BackupNote? = null,
    check: PhraseCheckState? = null,
    onCheckPassed: () -> Unit = {},
    onCheckLater: () -> Unit = {},
    onStep: (Int) -> Unit = {},
) {
    // TASK-561: Back walks the steps back instead of being swallowed. The
    // account already exists by the phrase step, so the name step it returns
    // to only leads forward again ([created] below).
    val back = onboardingBackTarget(step)
    BackHandler(enabled = back != null) { back?.let(onStep) }
    // TASK-558: the button stays live; an empty name is said at the field
    // after the press, not by a grey button with no reason.
    var tried by rememberSaveable { mutableStateOf(false) }
    // TASK-561: Back from the phrase returns here with the account made.
    val created = ui.done && ui.mnemonic != null
    val submit = { if (!created && name.isBlank()) tried = true else onStart() }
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
                .padding(horizontal = MinSpacing.s32),
            contentAlignment = Alignment.Center,
        ) {
            when (step) {
                OnboardingStep.NAME -> Step0(
                    name = name,
                    onName = onName,
                    nameMissing = tried && name.isBlank(),
                    onDone = submit,
                    created = created,
                )
                OnboardingStep.RELAY -> OnboardingRelayStep()
                OnboardingStep.CHECK -> if (check != null) {
                    PhraseCheckStep(check)
                } else {
                    CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                }
                else -> ui.mnemonic?.let { StepBackup(phrase = it) }
                    ?: CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
            }
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = MinSpacing.s24, end = MinSpacing.s24, bottom = MinSpacing.s32),
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        ) {
            // TASK-561: how far along the user is, once there is more than one step ahead.
            if (step != OnboardingStep.NAME || created) {
                Text(
                    stringResource(R.string.onb_step, OnboardingStep.ordinal(step), OnboardingStep.TOTAL),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.align(Alignment.CenterHorizontally),
                )
            }
            when (step) {
                OnboardingStep.NAME -> {
                    if (ui.creating || restoring) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
                        ) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Text(
                                text = stringResource(if (restoring) R.string.backup_checking else R.string.onb_gen_keys),
                                color = MaterialTheme.minColors.text2,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    } else {
                        PillButton(
                            text = stringResource(if (created) R.string.onb_next else R.string.onb_start),
                            onClick = submit,
                            modifier = Modifier.fillMaxWidth(),
                            primary = true,
                        )
                        // TASK-561: an account from a backup file, without
                        // creating a throwaway one first.
                        if (!created) {
                            TextButton(onClick = onRestore, modifier = Modifier.fillMaxWidth()) {
                                Text(stringResource(R.string.onb_restore))
                            }
                        }
                    }
                    ui.error?.let {
                        Text(
                            stringResource(it),
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    restoreNote?.let { BackupNoteText(it) }
                }
                OnboardingStep.RELAY -> OnboardingRelayButtons(onAnswer = onRelayAnswer)
                OnboardingStep.CHECK -> {
                    PillButton(
                        text = stringResource(R.string.onb_check_ok),
                        onClick = { if (check?.check() == true) onCheckPassed() },
                        modifier = Modifier.fillMaxWidth(),
                        primary = true,
                    )
                    TextButton(onClick = onCheckLater, modifier = Modifier.fillMaxWidth()) {
                        Text(stringResource(R.string.onb_check_later))
                    }
                }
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
private fun Step0(
    name: String,
    onName: (String) -> Unit,
    nameMissing: Boolean,
    onDone: () -> Unit,
    created: Boolean = false,
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        MinLogo(size = 80.dp)
        Spacer(Modifier.height(MinSpacing.s28))
        Text(
            text = stringResource(R.string.onb_tag),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.displaySmall,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(MinSpacing.s16))
        Text(
            text = stringResource(R.string.onb_pitch),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(MinSpacing.s24))
        OutlinedTextField(
            value = name,
            onValueChange = onName,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text(stringResource(R.string.onb_name_label)) },
            // TASK-561: once the account exists, the name is changed in Settings.
            readOnly = created,
            isError = nameMissing,
            supportingText = when {
                nameMissing -> {
                    { Text(stringResource(R.string.onb_name_required), modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
                }
                created -> {
                    { Text(stringResource(R.string.onb_name_fixed)) }
                }
                // TASK-556: the hint stays under the field instead of vanishing on the first letter.
                else -> {
                    { Text(stringResource(R.string.onb_name_hint)) }
                }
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
        Spacer(Modifier.height(MinSpacing.s12))
        Text(
            text = stringResource(R.string.onb_backup_hint),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(MinSpacing.s20))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(MinShapes.card)
                .background(MaterialTheme.colorScheme.surface)
                .padding(MinSpacing.s16),
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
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
                            modifier = Modifier.padding(vertical = MinSpacing.s4),
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(MinSpacing.s16))
        Row(horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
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
