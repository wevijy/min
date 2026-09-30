// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import android.app.Application
import android.content.Intent
import androidx.annotation.StringRes
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.MinService
import timber.log.Timber

sealed interface IdentityUi {
    data object Loading : IdentityUi
    data class Ready(val name: String, val hashGrouped: String) : IdentityUi
    /** TASK-190: a string resource; the technical cause goes to the log. */
    data class Error(@StringRes val message: Int) : IdentityUi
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
 * (`identity_load`/`identity_mnemonic` ищут по нему). Переименование идёт через
 * `identity_rename` (rename `.identity`+`.seed`+`<name>/messages.db`), после
 * чего переписывается `activeIdentity`-pref. `Blocked` теперь = реальная ошибка
 * FFI (например коллизия имени), а не «метода нет».
 */
sealed interface RenameUi {
    data object Idle : RenameUi
    data object Saving : RenameUi
    data object Saved : RenameUi
    data object Blocked : RenameUi
}

/** Грузит активную identity (имя из prefs → `identityLoad` → destination hash). */
class IdentityViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow<IdentityUi>(IdentityUi.Loading)
    val state: StateFlow<IdentityUi> = _state.asStateFlow()

    private val _mnemonic = MutableStateFlow<MnemonicUi>(MnemonicUi.Hidden)
    val mnemonic: StateFlow<MnemonicUi> = _mnemonic.asStateFlow()

    private val _rename = MutableStateFlow<RenameUi>(RenameUi.Idle)
    val rename: StateFlow<RenameUi> = _rename.asStateFlow()
    private var activeName: String? = getApplication<MinApp>().activeIdentity

    /** Повторно показать backup-фразу из sealed-entropy (FFI identityMnemonic).
     * Legacy/imported identity (нет `.seed`) → Unavailable. */
    fun revealMnemonic() {
        val name = activeName ?: return
        if (_mnemonic.value is MnemonicUi.Shown || _mnemonic.value is MnemonicUi.Loading) return
        _mnemonic.value = MnemonicUi.Loading
        val app = getApplication<MinApp>()
        viewModelScope.launch {
            val r = withContext(Dispatchers.IO) {
                runCatching { app.nodeRepository.identityMnemonic(name) }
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
     * FT-4: переименовать профиль через FFI `identityRename`. MSGR-PROFILE:
     * статус/акцент/фото хранятся в [ProfileStore] по ключу-имени и
     * переносятся на новое имя ([MinApp.migrateProfile]); авто-цвет/инициал
     * аватара (без override) деривится из нового имени (см. `Avatar`).
     *
     * Имя — первичный ключ identity: `identityRename` переносит `.identity`,
     * `.seed` и каталог `<name>/messages.db` под hashed-стем нового имени
     * (sealed-blob name-agnostic, без reseal). Перед переименованием квисним
     * node (`ACTION_STOP`) — он держит `messages.db` под старым именем
     * открытым; после успеха переписываем `activeIdentity`-pref, и node
     * перезапустится под новым именем штатным reconnect-флоу.
     *
     * Граница (pending-device): on-device-проверка живого rename активной
     * identity (узкая гонка «сообщение пришло в окно rename» на одной ФС не
     * корраптит данные — каталог переезжает атомарно/inode-preserving).
     */
    fun renameProfile(newName: String) {
        val old = activeName ?: return
        val trimmed = newName.trim()
        if (trimmed.isEmpty() || trimmed == old) return
        _rename.value = RenameUi.Saving
        val app = getApplication<MinApp>()
        viewModelScope.launch {
            app.startService(
                Intent(app, MinService::class.java).setAction(MinService.ACTION_STOP),
            )
            val r = withContext(Dispatchers.IO) {
                runCatching { app.nodeRepository.identityRename(old, trimmed) }
            }
            r.fold(
                onSuccess = { info ->
                    // MSGR-PROFILE: перенести профиль на новое имя ДО обновления
                    // activeIdentity/рестарта узла — иначе статус/акцент/фото
                    // (ключи по имени) «пропадут» при переименовании.
                    app.migrateProfile(old, info.name)
                    app.activeIdentity = info.name
                    activeName = info.name
                    val grouped = info.destinationHashHex.chunked(4).joinToString(" ")
                    _state.value = IdentityUi.Ready(info.name, grouped)
                    _rename.value = RenameUi.Saved
                },
                onFailure = { e ->
                    Timber.w(e, "identity rename failed")
                    _rename.value = RenameUi.Blocked
                },
            )
        }
    }

    fun dismissRename() {
        _rename.value = RenameUi.Idle
    }

    init {
        val app = getApplication<MinApp>()
        val name = app.activeIdentity
        if (name == null) {
            _state.value = IdentityUi.Error(R.string.id_err_no_profile)
        } else {
            viewModelScope.launch {
                val info = withContext(Dispatchers.IO) {
                    runCatching { app.nodeRepository.identityLoad(name) }
                }
                info.fold(
                    onSuccess = {
                        val grouped = it.destinationHashHex.chunked(4).joinToString(" ")
                        _state.value = IdentityUi.Ready(it.name, grouped)
                    },
                    onFailure = { e ->
                        Timber.w(e, "identity load failed")
                        _state.value = IdentityUi.Error(R.string.id_err_load)
                    },
                )
            }
        }
    }
}
