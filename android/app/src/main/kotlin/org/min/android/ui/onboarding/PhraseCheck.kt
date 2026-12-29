// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import android.content.SharedPreferences
import org.min.android.ui.components.MinTextField
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.SecretOnScreen
import org.min.android.ui.theme.minColors
import java.security.SecureRandom

/**
 * TASK-561: the phrase check is owed until it passes. Set when the account is
 * created, so every way out of onboarding — "Check later", Back, a killed
 * process — leaves the reminder in Settings; cleared only by a passed check.
 */
class PhraseCheckFlag(private val prefs: SharedPreferences) {
    /** The check has not passed yet. */
    var pending: Boolean
        get() = prefs.getBoolean(KEY, false)
        set(value) = prefs.edit().putBoolean(KEY, value).apply()

    private companion object {
        const val KEY = "phrase_check_pending"
    }
}

/**
 * TASK-925: whether a backup file was ever saved or sent from this phone. The
 * phrase alone returns nothing, so Settings reminds of the file once the
 * phrase is checked.
 */
class BackupMadeFlag(private val prefs: SharedPreferences) {
    var made: Boolean
        get() = prefs.getBoolean(KEY, false)
        set(value) = prefs.edit().putBoolean(KEY, value).apply()

    private companion object {
        const val KEY = "backup_made"
    }
}

/** How many words of the phrase the check asks for (decision of the decided 2026-11-02). */
internal const val PHRASE_CHECK_WORDS = 3

/** [PHRASE_CHECK_WORDS] distinct positions out of [size], in ascending order. */
internal fun phraseCheckPositions(size: Int, random: java.util.Random = SecureRandom()): List<Int> =
    (0 until size).shuffled(random).take(PHRASE_CHECK_WORDS.coerceAtMost(size)).sorted()

/**
 * The first position whose answer is not the word there, or null when all
 * match. Case and surrounding spaces do not count: the phrase is lower-case
 * BIP39 words and a keyboard capitalises the first letter.
 */
internal fun firstWrongPosition(words: List<String>, positions: List<Int>, answers: List<String>): Int? =
    positions.zip(answers).firstOrNull { (at, typed) ->
        !typed.trim().equals(words[at], ignoreCase = true)
    }?.first

/**
 * TASK-561: three words of [words] asked back, so "I saved it" is checked
 * before the user relies on it. The answers are words of the phrase: this
 * lives in memory only. [wrongAt] is the position said wrong by the last
 * [check], null before one or after an edit.
 */
@Stable
internal class PhraseCheckState(private val words: List<String>, val positions: List<Int>) {
    val answers = mutableStateListOf<String>().apply { repeat(positions.size) { add("") } }
    var wrongAt by mutableStateOf<Int?>(null)
        private set

    fun answer(index: Int, word: String) {
        if (index in answers.indices) answers[index] = word.trim().take(MAX_WORD)
        wrongAt = null
    }

    /** True when every answer is its word; otherwise [wrongAt] names the first that is not. */
    fun check(): Boolean {
        wrongAt = firstWrongPosition(words, positions, answers)
        return wrongAt == null
    }

    /** Drops the typed words once the check is over. */
    fun clear() {
        for (i in answers.indices) answers[i] = ""
    }

    companion object {
        /** A check of [phrase] at fresh random positions. */
        fun of(phrase: String): PhraseCheckState {
            val words = phrase.split(" ").filter { it.isNotBlank() }
            return PhraseCheckState(words, phraseCheckPositions(words.size))
        }
    }
}

/** The fields of a [PhraseCheckState]: one per asked word, the wrong one marked. */
@Composable
internal fun PhraseCheckStep(state: PhraseCheckState, modifier: Modifier = Modifier) {
    SecretOnScreen() // TASK-194: the answers are words of the phrase.
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Text(
            stringResource(R.string.onb_check_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
        )
        Text(
            stringResource(R.string.onb_check_hint),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        state.positions.forEachIndexed { i, at ->
            val wrong = state.wrongAt == at
            MinTextField(
                value = state.answers.getOrElse(i) { "" },
                onValueChange = { state.answer(i, it) },
                label = { Text(stringResource(R.string.onb_check_word, at + 1)) },
                singleLine = true,
                isError = wrong,
                supportingText = if (wrong) {
                    {
                        Text(
                            stringResource(R.string.onb_check_wrong, at + 1),
                            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                        )
                    }
                } else {
                    null
                },
                // Words of the phrase are key material: no IME learning.
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

private const val MAX_WORD = 16

/**
 * TASK-561: the put-off check, outside onboarding. Opened only after the
 * same gate that shows the phrase, so it tells nothing the gate would not.
 */
@Composable
internal fun PhraseCheckDialog(phrase: String, onPassed: () -> Unit, onDismiss: () -> Unit) {
    val state = remember(phrase) { PhraseCheckState.of(phrase) }
    MinDialog(
        onDismissRequest = {
            state.clear()
            onDismiss()
        },
        secure = true, // TASK-194: words of the phrase are typed here.
        text = { PhraseCheckStep(state) },
        confirmButton = {
            DialogPrimaryButton(onClick = {
                if (state.check()) {
                    state.clear()
                    onPassed()
                }
            }) { Text(stringResource(R.string.onb_check_ok)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = {
                state.clear()
                onDismiss()
            }) { Text(stringResource(R.string.onb_check_later)) }
        },
    )
}
