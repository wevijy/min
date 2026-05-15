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
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.MsgStatus
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.SendStatus

data class NearbyPeer(val hashHex: String, val name: String)

data class NodeUiState(
    val running: Boolean = false,
    val peers: Set<String> = emptySet(),
    val nearby: List<NearbyPeer> = emptyList(),
    val chats: List<ChatPreview> = emptyList(),
    val messages: Map<String, List<ChatMsg>> = emptyMap(),
    val error: String? = null,
)

/**
 * Активити-scoped event-hub. Единственный consumer `binder.events` (MinService
 * — fan-out). Сводит Peer-события / AnnounceReceived / LxmfReceived /
 * SendReceipt в [NodeUiState]: peers, nearby, chats, messages(per-peer).
 * Сообщения in-memory — не персистятся между запусками app (Phase 4e limit).
 */
class NodeViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(NodeUiState())
    val state: StateFlow<NodeUiState> = _state.asStateFlow()

    private val nearbyMap = linkedMapOf<String, NearbyPeer>()
    private val msgMap = linkedMapOf<String, MutableList<ChatMsg>>()
    private val chatMap = linkedMapOf<String, ChatPreview>()

    init {
        viewModelScope.launch {
            AppContainer.binder.collectLatest { binder ->
                if (binder == null) return@collectLatest
                binder.events.collect { ev -> reduce(ev) }
            }
        }
    }

    private fun nameFor(hash: String): String =
        nearbyMap[hash]?.name ?: chatMap[hash]?.name ?: hash.take(8)

    private fun publish() {
        _state.update {
            it.copy(
                nearby = nearbyMap.values.toList(),
                chats = chatMap.values.sortedByDescending { c -> c.lastMs },
                messages = msgMap.mapValues { e -> e.value.toList() },
            )
        }
    }

    private fun reduce(ev: NodeEvent) {
        when (ev) {
            is NodeEvent.PeerConnected ->
                _state.update { it.copy(running = true, peers = it.peers + ev.addr) }
            is NodeEvent.PeerDisconnected ->
                _state.update { it.copy(peers = it.peers - ev.addr) }
            is NodeEvent.AnnounceReceived -> {
                val name = ev.appData.ifBlank { ev.destinationHashHex.take(8) }
                nearbyMap[ev.destinationHashHex] = NearbyPeer(ev.destinationHashHex, name)
                chatMap.putIfAbsent(
                    ev.destinationHashHex,
                    ChatPreview(ev.destinationHashHex, name, "", 0L, 0),
                )
                publish()
            }
            is NodeEvent.LxmfReceived -> {
                val now = System.currentTimeMillis()
                val list = msgMap.getOrPut(ev.sourceHashHex) { mutableListOf() }
                list.add(
                    ChatMsg(
                        id = "rx-$now-${list.size}",
                        mine = false,
                        text = ev.content,
                        timeMs = now,
                        verified = ev.verified,
                    ),
                )
                val prev = chatMap[ev.sourceHashHex]
                chatMap[ev.sourceHashHex] = ChatPreview(
                    peerHashHex = ev.sourceHashHex,
                    name = nameFor(ev.sourceHashHex),
                    lastText = ev.content,
                    lastMs = now,
                    unread = (prev?.unread ?: 0) + 1,
                )
                publish()
            }
            is NodeEvent.SendReceipt -> {
                val st = when (ev.status) {
                    is SendStatus.Delivered -> MsgStatus.DELIVERED
                    is SendStatus.Failed -> MsgStatus.FAILED
                    else -> MsgStatus.SENDING
                }
                msgMap.values.forEach { list ->
                    val i = list.indexOfFirst { it.sendId == ev.sendId }
                    if (i >= 0) list[i] = list[i].copy(status = st)
                }
                publish()
            }
            else -> {}
        }
    }

    fun send(peerHashHex: String, content: String) {
        if (content.isBlank()) return
        val binder = AppContainer.binder.value
        if (binder == null) {
            _state.update { it.copy(error = "Сервис подключается, повторите") }
            return
        }
        viewModelScope.launch {
            runCatching { binder.nodeApi.sendLxmf(null, peerHashHex, "", content) }
                .onSuccess { sendId ->
                    val now = System.currentTimeMillis()
                    val list = msgMap.getOrPut(peerHashHex) { mutableListOf() }
                    list.add(
                        ChatMsg(
                            id = sendId,
                            mine = true,
                            text = content,
                            timeMs = now,
                            sendId = sendId,
                            status = MsgStatus.SENDING,
                        ),
                    )
                    chatMap[peerHashHex] = ChatPreview(
                        peerHashHex, nameFor(peerHashHex), content, now,
                        chatMap[peerHashHex]?.unread ?: 0,
                    )
                    publish()
                }
                .onFailure { e -> _state.update { it.copy(error = e.message) } }
        }
    }

    fun markRead(peerHashHex: String) {
        val c = chatMap[peerHashHex] ?: return
        if (c.unread == 0) return
        chatMap[peerHashHex] = c.copy(unread = 0)
        publish()
    }

    fun clearError() = _state.update { it.copy(error = null) }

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
