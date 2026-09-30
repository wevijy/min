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
)

/**
 * Создание identity при завершении step0. Реальные X25519+Ed25519+I/O —
 * сотни мс, поэтому показываем «Создаём ваши ключи…» (genKeys) пока `creating`.
 * Если identity с таким именем уже есть — загружаем существующую (повторный
 * вход в онбординг до выставления флага).
 */
class OnboardingViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(OnboardingState())
    val state: StateFlow<OnboardingState> = _state.asStateFlow()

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
