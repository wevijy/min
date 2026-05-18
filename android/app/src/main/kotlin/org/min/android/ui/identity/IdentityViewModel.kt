package org.min.android.ui.identity

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp

sealed interface IdentityUi {
    data object Loading : IdentityUi
    data class Ready(val name: String, val hashGrouped: String) : IdentityUi
    data class Error(val message: String) : IdentityUi
}

/** Состояние повторного показа backup-фразы (IDEXPORT base-3). */
sealed interface MnemonicUi {
    data object Hidden : MnemonicUi
    data object Loading : MnemonicUi
    data class Shown(val phrase: String) : MnemonicUi
    data class Unavailable(val message: String) : MnemonicUi
}

/** Грузит активную identity (имя из prefs → `identityLoad` → destination hash). */
class IdentityViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow<IdentityUi>(IdentityUi.Loading)
    val state: StateFlow<IdentityUi> = _state.asStateFlow()

    private val _mnemonic = MutableStateFlow<MnemonicUi>(MnemonicUi.Hidden)
    val mnemonic: StateFlow<MnemonicUi> = _mnemonic.asStateFlow()
    private val activeName: String? = getApplication<MinApp>().activeIdentity

    /** Повторно показать backup-фразу из sealed-entropy (FFI identityMnemonic).
     * Legacy/imported identity (нет `.seed`) → Unavailable. */
    fun revealMnemonic() {
        val name = activeName ?: return
        if (_mnemonic.value is MnemonicUi.Shown || _mnemonic.value is MnemonicUi.Loading) return
        _mnemonic.value = MnemonicUi.Loading
        val app = getApplication<MinApp>()
        viewModelScope.launch {
            val r = withContext(Dispatchers.IO) {
                runCatching { app.nodeApi.identityMnemonic(name) }
            }
            _mnemonic.value = r.fold(
                onSuccess = { MnemonicUi.Shown(it) },
                onFailure = { e -> MnemonicUi.Unavailable(e.message ?: "unavailable") },
            )
        }
    }

    fun hideMnemonic() {
        _mnemonic.value = MnemonicUi.Hidden
    }

    init {
        val app = getApplication<MinApp>()
        val name = app.activeIdentity
        if (name == null) {
            _state.value = IdentityUi.Error("no active identity")
        } else {
            viewModelScope.launch {
                val info = withContext(Dispatchers.IO) {
                    runCatching { app.nodeApi.identityLoad(name) }
                }
                info.fold(
                    onSuccess = {
                        val grouped = it.destinationHashHex.chunked(4).joinToString(" ")
                        _state.value = IdentityUi.Ready(it.name, grouped)
                    },
                    onFailure = { e ->
                        _state.value = IdentityUi.Error(e.message ?: "load error")
                    },
                )
            }
        }
    }
}
