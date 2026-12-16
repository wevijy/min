// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinSpacing
import androidx.compose.material3.Icon
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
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
import androidx.compose.foundation.layout.width
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.heading
import androidx.annotation.StringRes
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import androidx.compose.material3.TextButton
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.ui.backup.BackupNote
import org.min.android.ui.backup.BackupNoteText
import org.min.android.ui.backup.rememberRestoreFlow
import org.min.android.ui.components.MinLogo
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SecretCopyButton
import org.min.android.ui.components.SecretOnScreen
import org.min.android.ui.components.TonalButton
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import org.min.android.ui.identity.rememberNameRefusal
import org.min.android.ui.identity.nameRefusalText
import uniffi.min_ffi.NameRefusal
import uniffi.min_ffi.identityNameRefusal

/** The onboarding steps; the numbers are saved state, so they stay as they were. */
internal object OnboardingStep {
    const val NAME = 0
    const val PHRASE = 1

    /** TASK-690: «Связь рядом»; the number of TASK-435's relay step it replaced. */
    const val CONNECT = 2

    /** TASK-561: three words of the phrase asked back. */
    const val CHECK = 3

    /**
     * TASK-804: before the file manager, what the backup file is, where it
     * usually lives and what opens it. Off screen 1, outside the count.
     */
    const val RESTORE = 4

    /** How many screens a new account goes through: name, connection, phrase. */
    const val TOTAL = 3

    /** A restore from a copy skips the phrase: name, connection. */
    const val TOTAL_RESTORED = 2

    /** The 1-based place of [step] in the order the user sees; the check is part of the phrase. */
    fun ordinal(step: Int): Int = when (step) {
        NAME -> 1
        CONNECT -> 2
        else -> 3
    }
}

/**
 * Onboarding, TASK-690 (design page `onboarding-v1`, decisions
 * 2026-12-12/13):
 *  NAME — logo, tagline, pitch and name → the identity is created; or
 *         "I already have an account" → RESTORE;
 *  RESTORE — TASK-804: what the backup file is, where it lives, what opens
 *         it, then "Choose the file": a restore from it, which creates
 *         nothing;
 *  CONNECT — how Min works and the system questions it needs, asked by its
 *         button ([MainActivity.askConnectQuestions]); the relay statement
 *         of TASK-435 lives here. TASK-804: no internet choice until
 *         TASK-659 gives the answer something to do;
 *  PHRASE — the recovery phrase, hidden until "Show", with "Copy";
 *  CHECK — three words of it asked back, or "Check later" (the reminder
 *         stays in Settings until a check passes) → onComplete.
 * A restore goes NAME → CONNECT → onComplete. The battery question stays
 * where it was: at the end of the first start, over the Chats.
 *
 * A repeated entry without a mnemonic skips the rest after the questions.
 * Should the process die after the account exists, it is already onboarded
 * and the app starts in the main screen, where the start asks the questions.
 */
@Composable
fun OnboardingScreen(
    onComplete: () -> Unit,
    vm: OnboardingViewModel = viewModel(),
) {
    val ui by vm.state.collectAsState()
    val context = LocalContext.current
    val phraseCheck = remember { PhraseCheckFlag(MinApp.from(context).prefs) }
    // TASK-690: the start questions are screen 2's while onboarding is on
    // screen; without the activity (a JVM test) there is nothing to ask.
    val activity = LocalActivity.current as? MainActivity
    DisposableEffect(activity) {
        activity?.holdStartQuestions(true)
        onDispose { activity?.holdStartQuestions(false) }
    }
    val askQuestions: (() -> Unit) -> Unit = { then -> activity?.askConnectQuestions(then) ?: then() }
    var step by rememberSaveable { mutableIntStateOf(OnboardingStep.NAME) }
    var name by rememberSaveable { mutableStateOf("") }
    // The identity came from a backup file: no phrase step, and no way back to the name.
    var restored by rememberSaveable { mutableStateOf(false) }
    // The account's creation moved the steps on once; a recreated screen does not again.
    var advanced by rememberSaveable { mutableStateOf(false) }
    // The words typed back are words of the phrase: memory only, never saved state.
    var check by remember { mutableStateOf<PhraseCheckState?>(null) }
    var restoreNote by remember { mutableStateOf<BackupNote?>(null) }
    val restore = rememberRestoreFlow(
        onNote = { restoreNote = it },
        onRestored = {
            restored = true
            step = OnboardingStep.CONNECT
        },
    )

    // A freshly created identity (a mnemonic exists) → screen 2, then the phrase.
    // A repeated entry without a mnemonic → only the questions are still owed.
    LaunchedEffect(ui.done) {
        if (ui.done && !advanced) {
            advanced = true
            if (ui.mnemonic != null) {
                // TASK-561: the check is owed from this moment, whichever way
                // the user leaves onboarding.
                phraseCheck.pending = true
                step = OnboardingStep.CONNECT
            } else {
                askQuestions(onComplete)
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
            // The account exists already (Back from screen 2): go forward, create nothing.
            if (ui.done && ui.mnemonic != null) step = OnboardingStep.CONNECT else vm.complete(name.trim())
        },
        onSaved = {
            check = null
            step = OnboardingStep.CHECK
        },
        onConnect = {
            askQuestions {
                if (restored) onComplete() else step = OnboardingStep.PHRASE
            }
        },
        asks = rememberConnectAsks(),
        restored = restored,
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
            onComplete()
        },
        onCheckLater = {
            // The flag set at creation stays: the reminder waits in Settings.
            check?.clear()
            onComplete()
        },
        onStep = { step = it },
        nameRule = ::identityNameRefusal,
    )
}

/** Where Back leads from [step]; null leaves Back to the system. */
internal fun onboardingBackTarget(step: Int, restored: Boolean = false): Int? = when (step) {
    OnboardingStep.RESTORE -> OnboardingStep.NAME
    OnboardingStep.CONNECT -> if (restored) null else OnboardingStep.NAME
    OnboardingStep.PHRASE -> OnboardingStep.CONNECT
    OnboardingStep.CHECK -> OnboardingStep.PHRASE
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
    onConnect: () -> Unit,
    asks: List<ConnectAsk> = emptyList(),
    restored: Boolean = false,
    onRestore: () -> Unit = {},
    restoring: Boolean = false,
    restoreNote: BackupNote? = null,
    check: PhraseCheckState? = null,
    onCheckPassed: () -> Unit = {},
    onCheckLater: () -> Unit = {},
    onStep: (Int) -> Unit = {},
    // TASK-731: the core's name rule; the screen passes it, a JVM render
    // (no `libmin_ffi`) keeps the default that refuses nothing.
    nameRule: (String) -> NameRefusal? = { null },
) {
    // TASK-561: Back walks the steps back instead of being swallowed. The
    // account already exists by screen 2, so the name step it returns to
    // only leads forward again ([created] below).
    val back = onboardingBackTarget(step, restored)
    BackHandler(enabled = back != null) { back?.let(onStep) }
    // TASK-558: the button stays live; an empty name is said at the field
    // after the press, not by a grey button with no reason.
    var tried by rememberSaveable { mutableStateOf(false) }
    // TASK-561: Back from screen 2 returns here with the account made.
    val created = ui.done && ui.mnemonic != null
    // TASK-731: why the core would refuse the name, said while it is typed.
    val refusal = rememberNameRefusal(name, nameRule).takeUnless { created }
    // A refused name is said at the field already; the press makes nothing.
    val submit = {
        when {
            !created && name.isBlank() -> tried = true
            refusal != null -> Unit
            else -> onStart()
        }
    }
    // TASK-690: the phrase is hidden until "Show"; not saved state, so a
    // recreated screen hides it again.
    var phraseShown by remember { mutableStateOf(false) }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        // TASK-690 (2.1): Back and "N of 3" in a bar over every step after the name.
        if (step != OnboardingStep.NAME) {
            ScreenHeader(
                title = "",
                onBack = back?.let { target -> { onStep(target) } },
                right = if (step == OnboardingStep.RESTORE) null else {
                    {
                    Text(
                        stringResource(
                            R.string.onb_step,
                            OnboardingStep.ordinal(step),
                            if (restored) OnboardingStep.TOTAL_RESTORED else OnboardingStep.TOTAL,
                        ),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.labelMedium,
                        modifier = Modifier.padding(end = MinSpacing.s8).onboardingTag(OnboardingElement.STEP_COUNTER),
                    )
                    }
                },
            )
        }
        // TASK-190: the 24-word phrase at font scale 1.3, a landscape phone or
        // step 0 under the keyboard outgrow this box. The scroll keeps the
        // weight's minimum height, so content that fits stays centred.
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = MinSpacing.s24),
            contentAlignment = Alignment.Center,
        ) {
            when (step) {
                OnboardingStep.NAME -> Step0(
                    name = name,
                    onName = onName,
                    nameMissing = tried && name.isBlank(),
                    refusal = refusal,
                    onDone = submit,
                    created = created,
                )
                OnboardingStep.RESTORE -> RestoreExplainer()
                OnboardingStep.CONNECT -> OnboardingConnectStep(asks)
                OnboardingStep.CHECK -> if (check != null) {
                    PhraseCheckStep(check, Modifier.onboardingTag(OnboardingElement.CHECK_FIELDS))
                } else {
                    CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                }
                else -> ui.mnemonic?.let {
                    StepBackup(phrase = it, shown = phraseShown, onToggle = { phraseShown = !phraseShown })
                } ?: CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
            }
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = MinSpacing.s24, end = MinSpacing.s24, top = MinSpacing.s12, bottom = MinSpacing.s32),
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        ) {
            when (step) {
                OnboardingStep.NAME -> NameButtons(
                    busy = ui.creating,
                    created = created,
                    onSubmit = submit,
                    onHaveAccount = { onStep(OnboardingStep.RESTORE) },
                    error = ui.error,
                )
                OnboardingStep.RESTORE -> RestoreButtons(busy = restoring, onPick = onRestore, note = restoreNote)
                OnboardingStep.CONNECT -> OnboardingConnectButtons(asks = asks, onContinue = onConnect)
                OnboardingStep.CHECK -> {
                    PillButton(
                        text = stringResource(R.string.onb_check_ok),
                        onClick = { if (check?.check() == true) onCheckPassed() },
                        modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.CHECK_OK),
                        primary = true,
                    )
                    TextButton(
                        onClick = onCheckLater,
                        modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.CHECK_LATER),
                    ) {
                        Text(stringResource(R.string.onb_check_later))
                    }
                }
                else -> PillButton(
                    text = stringResource(R.string.onb_backup_saved),
                    onClick = onSaved,
                    modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.PHRASE_SAVED),
                    primary = true,
                    enabled = ui.mnemonic != null,
                )
            }
        }
    }
}

/** Screen 1's actions: "Get started" and "I already have an account", or the spinner in their place. */
@Composable
private fun NameButtons(
    busy: Boolean,
    created: Boolean,
    onSubmit: () -> Unit,
    onHaveAccount: () -> Unit,
    error: Int?,
) {
    if (busy) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
            modifier = Modifier.onboardingTag(OnboardingElement.BUSY),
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
            text = stringResource(if (created) R.string.onb_next else R.string.onb_start),
            onClick = onSubmit,
            modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.START),
            primary = true,
        )
        // TASK-561: an account from a backup file, without creating a
        // throwaway one first; TASK-690: said as a person says it; TASK-804:
        // the file is explained before the file manager opens.
        if (!created) {
            TextButton(
                onClick = onHaveAccount,
                modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.HAVE_ACCOUNT),
            ) {
                Text(stringResource(R.string.onb_restore))
            }
        }
    }
    error?.let {
        Text(
            stringResource(it),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.onboardingTag(OnboardingElement.CREATE_ERROR),
        )
    }
}

/**
 * TASK-804 (decided 2026-12-16): the restore explained before the file
 * manager — what the file is, where it usually lives, what opens it. There
 * is no restore by the phrase alone (no such FFI call; the copy opens with
 * the account password and the 24 words together), so the screen says the
 * file is needed rather than offering a path that does not exist.
 */
@Composable
private fun RestoreExplainer() {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = stringResource(R.string.onb_restore_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() }.onboardingTag(OnboardingElement.RESTORE_TITLE),
        )
        Spacer(Modifier.height(MinSpacing.s20))
        Column(
            modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.RESTORE_FACTS),
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        ) {
            RestoreFact(MinIcons.File, R.string.onb_restore_file_label, R.string.onb_restore_file)
            RestoreFact(MinIcons.Folder, R.string.onb_restore_where_label, R.string.onb_restore_where)
            RestoreFact(MinIcons.Key, R.string.onb_restore_opens_label, R.string.onb_restore_opens)
        }
    }
}

/** One fact about the backup file: a glyph, what it is about, and the fact. */
@Composable
private fun RestoreFact(icon: androidx.compose.ui.graphics.vector.ImageVector, @StringRes label: Int, @StringRes body: Int) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12)
            .semantics(mergeDescendants = true) {},
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(stringResource(label), color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.labelLarge)
            Text(
                stringResource(body),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(top = MinSpacing.s2),
            )
        }
    }
}

/** The explainer's action: "Choose the file", or the spinner while the copy is read, and what the pick said. */
@Composable
private fun RestoreButtons(busy: Boolean, onPick: () -> Unit, note: BackupNote?) {
    if (busy) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
            modifier = Modifier.onboardingTag(OnboardingElement.BUSY),
        ) {
            CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.primary)
            Text(
                text = stringResource(R.string.backup_checking),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    } else {
        PillButton(
            text = stringResource(R.string.onb_restore_pick),
            onClick = onPick,
            modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.RESTORE_PICK),
            primary = true,
        )
    }
    note?.let { Box(Modifier.onboardingTag(OnboardingElement.RESTORE_NOTE)) { BackupNoteText(it) } }
}

@Composable
private fun Step0(
    name: String,
    onName: (String) -> Unit,
    nameMissing: Boolean,
    onDone: () -> Unit,
    created: Boolean = false,
    refusal: NameRefusal? = null,
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        MinLogo(size = 80.dp, modifier = Modifier.onboardingTag(OnboardingElement.LOGO))
        Spacer(Modifier.height(MinSpacing.s28))
        Text(
            text = stringResource(R.string.onb_tag),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.displaySmall,
            textAlign = TextAlign.Center,
            modifier = Modifier.onboardingTag(OnboardingElement.TAGLINE),
        )
        Spacer(Modifier.height(MinSpacing.s16))
        Text(
            text = stringResource(R.string.onb_pitch),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.onboardingTag(OnboardingElement.PITCH),
        )
        Spacer(Modifier.height(MinSpacing.s24))
        OutlinedTextField(
            value = name,
            onValueChange = onName,
            modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.NAME_FIELD),
            singleLine = true,
            label = { Text(stringResource(R.string.onb_name_label)) },
            // TASK-561: once the account exists, the name is changed in Settings.
            readOnly = created,
            isError = nameMissing || refusal != null,
            supportingText = when {
                nameMissing -> {
                    {
                        Text(
                            stringResource(R.string.onb_name_required),
                            modifier = Modifier
                                .semantics { liveRegion = LiveRegionMode.Polite }
                                .onboardingTag(OnboardingElement.NAME_REQUIRED),
                        )
                    }
                }
                // TASK-731: why the core refuses the name, before «Create».
                refusal != null -> {
                    {
                        Text(
                            nameRefusalText(refusal),
                            modifier = Modifier
                                .semantics { liveRegion = LiveRegionMode.Polite }
                                .onboardingTag(OnboardingElement.NAME_REFUSED),
                        )
                    }
                }
                created -> {
                    { Text(stringResource(R.string.onb_name_fixed), modifier = Modifier.onboardingTag(OnboardingElement.NAME_FIXED)) }
                }
                // TASK-556: the hint stays under the field instead of vanishing on the first letter.
                else -> {
                    { Text(stringResource(R.string.onb_name_hint), modifier = Modifier.onboardingTag(OnboardingElement.NAME_HINT)) }
                }
            },
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { onDone() }),
        )
    }
}

/**
 * M4: the 24-word backup phrase after creation (TASK-390). TASK-690 (decided
 * 2026-12-12): hidden until "Show", with "Copy" beside it; the words in
 * the text face with tabular numbers, not monospace (min-ui).
 */
@Composable
private fun StepBackup(phrase: String, shown: Boolean, onToggle: () -> Unit) {
    SecretOnScreen() // TASK-194
    val words = phrase.split(" ").filter { it.isNotBlank() }
    val half = (words.size + 1) / 2
    val hiddenText = stringResource(R.string.onb_phrase_hidden)
    // The same for every word, so its length tells nothing.
    val mask = stringResource(R.string.onb_phrase_mask)
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.onb_backup_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
            modifier = Modifier.onboardingTag(OnboardingElement.PHRASE_TITLE),
        )
        Spacer(Modifier.height(MinSpacing.s12))
        Text(
            text = stringResource(R.string.onb_backup_hint),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.onboardingTag(OnboardingElement.PHRASE_HINT),
        )
        Spacer(Modifier.height(MinSpacing.s20))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(MinShapes.card)
                .background(MaterialTheme.colorScheme.surface)
                .padding(MinSpacing.s16)
                .onboardingTag(OnboardingElement.PHRASE_WORDS)
                // Hidden, the grid reads as one sentence, not 24 masks.
                .then(if (shown) Modifier else Modifier.semantics(mergeDescendants = true) { contentDescription = hiddenText }),
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
        ) {
            listOf(words.take(half), words.drop(half)).forEachIndexed { col, group ->
                Column(modifier = Modifier.weight(1f)) {
                    group.forEachIndexed { i, w -> PhraseWord(number = col * half + i + 1, word = if (shown) w else mask) }
                }
            }
        }
        Spacer(Modifier.height(MinSpacing.s8))
        Row(horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8), verticalAlignment = Alignment.CenterVertically) {
            TonalButton(
                text = stringResource(if (shown) R.string.onb_phrase_hide else R.string.onb_phrase_show),
                onClick = onToggle,
                icon = if (shown) MinIcons.EyeOff else MinIcons.Eye,
                modifier = Modifier.onboardingTag(OnboardingElement.PHRASE_SHOW),
            )
            // TASK-193: marked sensitive on every API level and cleared
            // after a timeout; TASK-391: the copy is confirmed in place.
            SecretCopyButton(secret = phrase, modifier = Modifier.onboardingTag(OnboardingElement.PHRASE_COPY))
        }
        Spacer(Modifier.height(MinSpacing.s12))
        Row(
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
            modifier = Modifier.onboardingTag(OnboardingElement.PHRASE_WARNING),
        ) {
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

/** One word of the phrase: its number in tabular figures, then the word or the mask. */
@Composable
private fun PhraseWord(number: Int, word: String) {
    Row(modifier = Modifier.padding(vertical = MinSpacing.s4)) {
        Text(
            text = number.toString(),
            color = MaterialTheme.minColors.text3,
            style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = TABULAR),
            textAlign = TextAlign.End,
            modifier = Modifier.width(NumberColumn),
        )
        Spacer(Modifier.width(MinSpacing.s8))
        Text(text = word, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyMedium)
    }
}


private const val TABULAR = "tnum"
private val NumberColumn = 24.dp
