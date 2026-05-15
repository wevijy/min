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

/** Грузит активную identity (имя из prefs → `identityLoad` → destination hash). */
class IdentityViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow<IdentityUi>(IdentityUi.Loading)
    val state: StateFlow<IdentityUi> = _state.asStateFlow()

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
