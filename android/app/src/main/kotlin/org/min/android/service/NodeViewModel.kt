package org.min.android.service

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.min.android.MinApp
import org.min.android.di.AppContainer
import uniffi.min_ffi.NodeEvent

data class NearbyPeer(val hashHex: String, val name: String)

data class NodeUiState(
    val running: Boolean = false,
    val peers: Set<String> = emptySet(),
    val nearby: List<NearbyPeer> = emptyList(),
    val error: String? = null,
)

/**
 * Активити-scoped VM: реактивно подписан на [AppContainer.binder]; пока binder
 * есть — собирает `binder.events` (единственный consumer — MinService). Сводит
 * Peer-события и AnnounceReceived в [NodeUiState]. Действия — через binder.nodeApi.
 */
class NodeViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(NodeUiState())
    val state: StateFlow<NodeUiState> = _state.asStateFlow()

    private val nearbyMap = linkedMapOf<String, NearbyPeer>()

    init {
        viewModelScope.launch {
            AppContainer.binder.collectLatest { binder ->
                if (binder == null) return@collectLatest
                binder.events.collect { ev -> reduce(ev) }
            }
        }
    }

    private fun reduce(ev: NodeEvent) {
        when (ev) {
            is NodeEvent.PeerConnected ->
                _state.update { it.copy(running = true, peers = it.peers + ev.addr) }
            is NodeEvent.PeerDisconnected ->
                _state.update { it.copy(peers = it.peers - ev.addr) }
            is NodeEvent.AnnounceReceived -> {
                nearbyMap[ev.destinationHashHex] =
                    NearbyPeer(ev.destinationHashHex, ev.appData.ifBlank { ev.destinationHashHex.take(8) })
                _state.update { it.copy(nearby = nearbyMap.values.toList()) }
            }
            else -> {}
        }
    }

    fun connect(peerAddr: String) {
        val binder = AppContainer.binder.value
        val identity = getApplication<MinApp>().activeIdentity
        if (binder == null || identity == null) {
            _state.update { it.copy(error = "service/identity not ready") }
            return
        }
        viewModelScope.launch {
            runCatching { binder.nodeApi.startClient(identity, peerAddr, ASPECT) }
                .onFailure { e -> _state.update { it.copy(error = e.message) } }
        }
    }

    fun disconnect() {
        val binder = AppContainer.binder.value ?: return
        viewModelScope.launch {
            runCatching { binder.nodeApi.stop() }
            nearbyMap.clear()
            _state.value = NodeUiState()
        }
    }

    private companion object {
        const val ASPECT = "delivery"
    }
}
