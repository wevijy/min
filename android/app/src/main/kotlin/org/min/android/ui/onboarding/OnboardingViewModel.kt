// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import android.app.Application
import androidx.annotation.StringRes
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import timber.log.Timber

data class OnboardingState(
    val creating: Boolean = false,
    val done: Boolean = false,
    /** TASK-190: a string resource; the technical cause goes to the log. */
    @StringRes val error: Int? = null,
    /** M4: 12-словная backup-фраза. Non-null ТОЛЬКО при свежем
     * `identityCreate` (модель A) — UI обязан показать до выхода из
     * онбординга. Null при повторном входе (загружена существующая). */
    val mnemonic: String? = null,
    /** TASK-190: the phrase step came back without its phrase (the process
     * died on it) and the phrase could not be read again. */
    val phraseLost: Boolean = false,
)

/**
 * TASK-190: reads the backup phrase of [name] again with [read]. Null when
 * there is no active identity or the read fails; the cause goes to the log.
 */
internal suspend fun readPhraseAgain(name: String?, read: suspend (String) -> String): String? {
    if (name == null) return null
    return runCatching { read(name) }
        .onFailure { Timber.w(it, "onboarding: phrase re-read failed") }
        .getOrNull()
}

/**
 * Создание identity при завершении step0. Реальные X25519+Ed25519+I/O —
 * сотни мс, поэтому показываем «Создаём ваши ключи…» (genKeys) пока `creating`.
 * Если identity с таким именем уже есть — загружаем существующую (повторный
 * вход в онбординг до выставления флага).
 */
class OnboardingViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(OnboardingState())
    val state: StateFlow<OnboardingState> = _state.asStateFlow()
    private var restoring = false

    /**
     * TASK-190: the phrase step is saved state and outlives the process, the
     * phrase in this view model does not. The account is already marked
     * onboarded, so read the phrase again from the sealed entropy instead of
     * showing an empty grid.
     */
    fun restorePhrase() {
        if (_state.value.mnemonic != null || restoring) return
        restoring = true
        val app = getApplication<MinApp>()
        viewModelScope.launch {
            val phrase = withContext(Dispatchers.IO) {
                readPhraseAgain(app.activeIdentity) { app.nodeRepository.identityMnemonic(it) }
            }
            restoring = false
            _state.update { if (phrase != null) it.copy(mnemonic = phrase) else it.copy(phraseLost = true) }
        }
    }

    fun complete(name: String, highSecurity: Boolean = false) {
        if (_state.value.creating) return
        val app = getApplication<MinApp>()
        _state.update { it.copy(creating = true, error = null) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                // SEC-17 UI: highSecurity=true → 256-бит entropy (24 слова BIP39).
                // Если identity с этим name уже существует — fallback на load
                // (повторный вход в онбординг), флаг игнорируется.
                runCatching { app.nodeRepository.identityCreate(name, false, highSecurity) }
                    .recoverCatching { app.nodeRepository.identityLoad(name) }
            }
            result.fold(
                onSuccess = { info ->
                    app.activeIdentity = name
                    app.isOnboarded = true
                    _state.update {
                        it.copy(creating = false, done = true, mnemonic = info.mnemonic)
                    }
                },
                onFailure = { e ->
                    Timber.w(e, "onboarding: identity create/load failed")
                    _state.update { it.copy(creating = false, error = R.string.onb_err_create) }
                },
            )
        }
    }
}
