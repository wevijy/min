// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.verify

import android.app.Application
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
import org.min.android.service.newerAppNotice
import timber.log.Timber

sealed interface VerifyUi {
    data object Loading : VerifyUi
    data class Ready(val ownDestHashHex: String) : VerifyUi
    /** TASK-190: a string resource; the technical cause goes to the log. */
    data class Error(@StringRes val message: Int) : VerifyUi
}

/**
 * MSGR-VERIFY: loads the active identity (name + own destination hash via
 * `identityLoad` on IO) — needed to derive the safety number with the peer.
 * Mirrors the `IdentityViewModel` pattern (config-change survival).
 */
class VerifyViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow<VerifyUi>(VerifyUi.Loading)
    val state: StateFlow<VerifyUi> = _state.asStateFlow()

    init {
        val a = getApplication<MinApp>()
        val name = a.activeIdentity
        if (name == null) {
            _state.value = VerifyUi.Error(R.string.id_err_no_profile)
        } else {
            viewModelScope.launch {
                val info = withContext(Dispatchers.IO) {
                    runCatching { a.nodeRepository.identityLoad(name) }
                }
                info.fold(
                    onSuccess = { _state.value = VerifyUi.Ready(it.destinationHashHex) },
                    onFailure = { e ->
                        Timber.w(e, "verify: identity load failed")
                        _state.value = VerifyUi.Error(newerAppNotice(e, R.string.id_err_load))
                    },
                )
            }
        }
    }
}
