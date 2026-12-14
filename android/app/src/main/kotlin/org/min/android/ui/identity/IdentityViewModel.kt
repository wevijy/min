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
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.service.MinService
import org.min.android.service.newerAppNotice
import timber.log.Timber
import uniffi.min_ffi.FfiException

sealed interface IdentityUi {
    data object Loading : IdentityUi
    data class Ready(val name: String, val hashGrouped: String) : IdentityUi
    /** TASK-190: a string resource; the technical cause goes to the log. */
    data class Error(@StringRes val message: Int) : IdentityUi
}

/** State of re-showing the backup phrase (IDEXPORT base-3). */
sealed interface MnemonicUi {
    data object Hidden : MnemonicUi
    data object Loading : MnemonicUi
    data class Shown(val phrase: String) : MnemonicUi
    /** There is no phrase to show: a legacy or imported identity (`NotFound`). */
    data object Unavailable : MnemonicUi

    /** TASK-518 (2): there is a phrase, but it could not be read now. */
    data class Failed(@StringRes val reason: Int) : MnemonicUi
}

/**
 * TASK-518 (2): what a failed `identityMnemonic` tells the user. Only
 * `NotFound` means there is no phrase (a legacy or imported identity);
 * every failure used to say so, and a person whose phrase was only locked
 * away for the moment read that there was nothing to restore from.
 */
internal fun mnemonicFailure(e: Throwable): MnemonicUi = when (e) {
    is FfiException.NotFound -> MnemonicUi.Unavailable
    is FfiException.DekLocked -> MnemonicUi.Failed(R.string.id_backup_locked)
    else -> MnemonicUi.Failed(newerAppNotice(e, R.string.id_backup_failed))
}

/**
 * FT-4: state of changing the profile name. The name is the primary key of the identity in the FFI
 * (`identity_load`/`identity_mnemonic` look it up by it). Renaming goes through
 * `identity_rename` (renames the account directory `<name>/`), after
 * which the `activeIdentity` pref is rewritten. `Blocked` now means a real error of the
 * FFI (for example a name collision), not "no such method".
 */
sealed interface RenameUi {
    data object Idle : RenameUi
    data object Saving : RenameUi
    data object Saved : RenameUi
    data object Blocked : RenameUi
}

/** Loads the active identity (name from prefs → `identityLoad` → destination hash). */
class IdentityViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow<IdentityUi>(IdentityUi.Loading)
    val state: StateFlow<IdentityUi> = _state.asStateFlow()

    private val _mnemonic = MutableStateFlow<MnemonicUi>(MnemonicUi.Hidden)
    val mnemonic: StateFlow<MnemonicUi> = _mnemonic.asStateFlow()

    private val _rename = MutableStateFlow<RenameUi>(RenameUi.Idle)
    val rename: StateFlow<RenameUi> = _rename.asStateFlow()
    private var activeName: String? = getApplication<MinApp>().activeIdentity

    /** Re-show the backup phrase from sealed entropy (FFI identityMnemonic).
     * Legacy/imported identity (no `.seed`) → Unavailable. */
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
                onFailure = { e ->
                    Timber.w(e, "identityMnemonic failed")
                    mnemonicFailure(e)
                },
            )
        }
    }

    fun hideMnemonic() {
        _mnemonic.value = MnemonicUi.Hidden
    }

    /**
     * FT-4: rename the profile via the FFI `identityRename`. MSGR-PROFILE:
     * status/accent/photo are stored in [ProfileStore] under the name key and
     * transferred to the new name ([MinApp.migrateProfile]); the auto color/initial
     * of the avatar (without override) is derived from the new name (see `Avatar`).
     *
     * The name is the identity's primary key: `identityRename` renames the account
     * directory `<name>/` (key, seed and `messages.db` in it, TASK-699) to the new name
     * (the sealed blob is name-agnostic, no reseal). Before renaming we quiesce the
     * node (`ACTION_STOP`) — it holds `messages.db` open under the old name;
     * after success we rewrite the `activeIdentity` pref, and the node
     * restarts under the new name via the standard reconnect flow.
     *
     * Boundary (pending device): an on-device check of a live rename of the active
     * identity (a narrow race "a message arrived in the rename window" on one filesystem does not
     * corrupt data — the directory moves atomically, inode-preserving).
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
                    // MSGR-PROFILE: move the profile to the new name BEFORE updating
                    // activeIdentity/restarting the node — otherwise the status/accent/photo
                    // (keyed by name) would "disappear" on rename.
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
        load()
        // TASK-733: a restore of another account from the backup screen,
        // where this model lives, puts another name in place.
        viewModelScope.launch {
            AppContainer.accountSwaps.drop(1).collect {
                activeName = getApplication<MinApp>().activeIdentity
                _mnemonic.value = MnemonicUi.Hidden
                _rename.value = RenameUi.Idle
                _state.value = IdentityUi.Loading
                load()
            }
        }
    }

    /** The active account's name and address, read into [state]. */
    private fun load() {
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
                        _state.value = IdentityUi.Error(newerAppNotice(e, R.string.id_err_load))
                    },
                )
            }
        }
    }
}
