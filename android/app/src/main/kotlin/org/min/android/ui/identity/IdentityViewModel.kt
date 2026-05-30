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

/**
 * FT-4: состояние смены имени профиля. Имя — первичный ключ identity в FFI
 * (`identity_load`/`identity_mnemonic` ищут по нему, `<name>.identity`
 * запечатан DEK'ом). FFI-метода переименования (`identity_rename`) нет —
 * пока он не появится, `Blocked` честно сообщает, что сохранение недоступно
 * (не делаем оптимистичную мутацию имени без персиста — это и есть баг FT-4).
 */
sealed interface RenameUi {
    data object Idle : RenameUi
    data object Saving : RenameUi
    data class Blocked(val message: String) : RenameUi
}

/** Грузит активную identity (имя из prefs → `identityLoad` → destination hash). */
class IdentityViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow<IdentityUi>(IdentityUi.Loading)
    val state: StateFlow<IdentityUi> = _state.asStateFlow()

    private val _mnemonic = MutableStateFlow<MnemonicUi>(MnemonicUi.Hidden)
    val mnemonic: StateFlow<MnemonicUi> = _mnemonic.asStateFlow()

    private val _rename = MutableStateFlow<RenameUi>(RenameUi.Idle)
    val rename: StateFlow<RenameUi> = _rename.asStateFlow()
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

    /**
     * FT-4: переименовать профиль. Аватар выводится из имени (см. `Avatar`),
     * отдельного icon-хранилища нет — смена имени = смена и иконки.
     *
     * БЛОКЕР (вне worktree): в FFI (`NodeApi`) нет `identity_rename`. Имя —
     * первичный ключ запечатанной DEK'ом identity (`<name>.identity`), его
     * нельзя поменять Kotlin-side, не рискуя сделать identity нечитаемой и не
     * рассинхронив `activeIdentity`-pref + QR + исходящий адрес. Поэтому здесь
     * НЕ мутируем имя оптимистично, а честно отдаём `Blocked`. Ожидаемый
     * core-API: `identityRename(oldName, newName): IdentityInfo` (rename+reseal
     * + обновление внутреннего поля name), после чего Kotlin перепишет
     * `activeIdentity`-pref.
     */
    fun renameProfile(@Suppress("UNUSED_PARAMETER") newName: String) {
        if (activeName == null) return
        _rename.value = RenameUi.Saving
        // TODO(core/FFI): _rename = ... app.nodeApi.identityRename(activeName, newName)
        //                 → on success: app.activeIdentity = newName; reload state.
        _rename.value = RenameUi.Blocked("rename_unsupported")
    }

    fun dismissRename() {
        _rename.value = RenameUi.Idle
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
