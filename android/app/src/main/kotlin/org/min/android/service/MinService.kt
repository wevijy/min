// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.min.android.AddressWidth
import org.min.android.AppLockVault
import org.min.android.ChatMuteStore
import org.min.android.ContactPrefs
import org.min.android.ContactStore
import org.min.android.GroupStore
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.nodeEndpointOf
import org.min.android.nodeExpectIdOf
import org.min.android.nodePinOf
import org.min.android.nodeSniOf
import org.min.android.nodeWrapperOf
import org.min.android.pickWifiInterface
import org.min.android.PrefSealer
import org.min.android.R
import org.min.android.sealedContactPrefs
import org.min.android.coroutine.launchFfi
import org.min.android.security.KeystoreAnchorKeys
import org.min.android.security.NodeAnchorFile
import org.min.android.security.RollbackAnchor
import org.min.android.di.AppContainer
import org.min.android.ui.chats.FeedItem
import timber.log.Timber
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.TcpPeer

/**
 * Foreground Service — драйвер node lifecycle (Phase 4d). Владелец NodeApi —
 * MinApp (app-scoped singleton, decision A): Service ссылается, НЕ создаёт/не
 * `destroy()`'ит. Отклонение от blueprint-sketch осознанное: tokio-рантайм
 * внутри `NodeApi` живёт всё время работы процесса, поэтому владение
 * app-scoped, а не привязано к жизни Service'а (см. `MinApp.kt`).
 * Единственный consumer `recvEvent` → fan-out в SharedFlow для UI.
 */
class MinService : Service() {

    private lateinit var nodeApi: NodeApi
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    // GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND (Kotlin-половина): раньше здесь
    // стоял голый MutableSharedFlow(replay = 0) — без подписчика эмиты молча
    // пропадали, а подписчика нет всё время, пока Activity в onStop.
    private val eventFanout = EventFanout(EVENT_BACKLOG_CAPACITY, ::parkingKeyOf)
    private val events = eventFanout.flow

    // NET-RENDEZVOUS item 3: fail-closed отказ start_combined (например
    // "узел не подтверждён") ловится ДО того, как у узла появляется
    // NodeEvent-канал (тот заводится внутри finalize_start, которого при
    // такой ошибке не достигаем) — отдельный fan-out строк, та же парковка
    // на случай отсутствия подписчика, что у eventFanout.
    private val transportErrorFanout = EventFanout<String>(TRANSPORT_ERROR_BACKLOG_CAPACITY)
    private val transportErrors = transportErrorFanout.flow
    private val peers = mutableSetOf<String>()
    private val missed = MissedTracker()

    // Шаг 6 S4: BLE-радио (Kotlin GATT central+peripheral). Живёт пока
    // узел в BLE-режиме; teardown в shutdown() ДО nodeApi.stop().
    private var bleRadio: BleRadioManager? = null

    // FT-net2 bug-2-discovery: Wi-Fi link-local multicast приём аппаратно
    // фильтруется Wi-Fi-чипом без удержанного MulticastLock (отправка — нет).
    // Lock держит СЕРВИС (FGS), а НЕ Activity-scoped NodeViewModel: узел живёт
    // в FGS и переживает уничтожение Activity. Раньше lock освобождался в
    // ViewModel.onCleared при destroy фоновой Activity → FGS-узел продолжал
    // АНОНСИТЬ (lock не нужен), но переставал ПРИНИМАТЬ multicast → асимметрия
    // «меня видят, я никого». Теперь lifetime(lock) = lifetime(wifi-транспорт).
    private var multicastLock: WifiManager.MulticastLock? = null

    // MSGR-NOTIFY N3: service-side read-only lookup имени контакта по
    // dest-hash для per-sender нотифа. Тот же prefs-файл (MinApp.PREFS) +
    // тот же [PrefSealer], что [NodeViewModel] → те же SEC-1c-sealed
    // значения; имена совпадают с чат-листом, второй sealing-ключ НЕ
    // плодим. `by lazy`: Service base-context отсутствует во
    // field-инициализаторе (нет AndroidViewModel.getApplication) —
    // строим при первом обращении (onInboundLxmf, после onCreate).
    // MSGR-NOTIFY lock-redaction: read-only lock-state probe. `by lazy`
    // по той же причине, что [contacts] (Service base-context).
    private val appLock: AppLockVault by lazy {
        AppLockVault.real(MinApp.from(this).prefs)
    }

    private val sealedPrefs: ContactPrefs by lazy {
        sealedContactPrefs(getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE))
    }

    private val contacts: ContactStore by lazy { ContactStore(sealedPrefs) }

    // TASK-182 п. 13: group names for the notification lines and the
    // group/channel mutes — same sealed prefs as [NodeViewModel]'s stores.
    private val groups: GroupStore by lazy { GroupStore(sealedPrefs) }
    private val chatMutes: ChatMuteStore by lazy { ChatMuteStore(sealedPrefs) }

    // FT-net bug-2: сериализует смену транспорта — быстрые флипы тогглов
    // (ACTION_SET_TRANSPORT) не должны гонять stop/start одного node_loop'а.
    private val transportMutex = Mutex()

    @Volatile
    private var shuttingDown = false

    @Volatile
    private var reconnecting = false

    /** FT-net4 bug-3: гард от дубль-reapply на серию actionless-intent'ов. */
    @Volatile
    private var transportArmed = false

    /**
     * Идемпотентная graceful-остановка node-loop. nodeApi app-scoped (decision A)
     * — НЕ destroy(), только stop(). Защищён [shuttingDown] от double-stop из
     * ACTION_STOP + onDestroy.
     */
    private suspend fun shutdown() {
        if (shuttingDown) return
        shuttingDown = true
        // BLE-радио ДО nodeApi.stop(): прекращаем pump'ить в закрывающийся
        // FFI-канал (recvBleOutbound вернёт None по node-stop в любом случае).
        runCatching { bleRadio?.stop() }
            .onFailure { Timber.w(it, "ble radio stop failed") }
        bleRadio = null
        runCatching { nodeApi.stop() }
            .onFailure { Timber.w(it, "node stop failed") }
        // Узел остановлен — приём multicast не нужен; не течём lock'ом за
        // остановленным узлом (battery/Wi-Fi-помеха другим приложениям).
        releaseMulticast()
    }

    /**
     * FT-net2 bug-2-discovery: взять device-level MulticastLock (idempotent).
     * Зовётся когда РЕАЛЬНО стартует wifi-содержащая комбинация
     * (`start_combined` с wifi=true — см. [applyTransport]). `applicationContext` —
     * Service base-context жив весь lifetime FGS.
     * setReferenceCounted(false): один логический держатель.
     */
    private fun acquireMulticast() {
        if (multicastLock?.isHeld == true) return
        val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        multicastLock = wifi.createMulticastLock("min-mcast").apply {
            setReferenceCounted(false)
            acquire()
        }
        Timber.i("MulticastLock acquired (wifi transport up)")
    }

    /** FT-net2 bug-2-discovery: отпустить MulticastLock (idempotent, no-op если нет). */
    private fun releaseMulticast() {
        multicastLock?.let {
            if (it.isHeld) {
                it.release()
                Timber.i("MulticastLock released (wifi transport down)")
            }
        }
        multicastLock = null
    }

    /**
     * `ble://<hex>` → identity-hash ширины [AddressWidth.BYTES]; `null` если
     * формат не тот.
     *
     * WIDTH-DRIFT S1: здесь стояли `!= 32` и `ByteArray(16)`, а FFI отдаёт
     * `hex::encode(me.public().hash())` = `ADDRESS_LEN`×2 символов ⇒ парс
     * возвращал `null` ВСЕГДА, [spawnBleRadio] уходил в ранний return и
     * BLE-радио не поднималось вовсе (ни advertise, ни scan, ни GATT-сервер).
     */
    private fun parseBleUrlId(url: String): ByteArray? {
        val hex = url.removePrefix("ble://")
        if (hex.length != AddressWidth.HEX_CHARS) return null
        return runCatching {
            ByteArray(AddressWidth.BYTES) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        }.getOrNull()
    }

    /**
     * TASK-177: compare and move the rollback anchor of `messages.db` before
     * the node starts. A failure leaves the node to start anyway: a peer
     * still ends a rolled-back session at its first reused key.
     */
    private suspend fun checkRollbackAnchor(identity: String) {
        try {
            RollbackAnchor.check(NodeAnchorFile(nodeApi, identity), KeystoreAnchorKeys(identity))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "rollback anchor not checked")
        }
    }

    /**
     * Поднять [BleRadioManager] по `ble://<hex>` из `start_ble`
     * (BLE-only ветка [onStartCommand]) либо `start_combined` (ветка
     * [applyTransport]) — общий хвост двух живых путей (DRY).
     * Радио живёт в Service (FGS) — переживает бэкграунд.
     */
    private fun spawnBleRadio(url: String) {
        // `BLE-IDENTITY-CHAR-WORLD-READABLE`: `ble://<hex>` только валидируется
        // (диагностика неожиданного `start_ble*`), сам адрес больше некуда
        // передавать — радио его не принимает и по GATT не гоняет.
        if (parseBleUrlId(url) == null) {
            Timber.w("start_ble* вернул неожиданный url: %s", url)
            return
        }
        val pm = runCatching { nodeApi.blePowerMode() }.getOrDefault("balanced")
        val radio = BleRadioManager(this, nodeApi, scope, pm)
        bleRadio = radio
        radio.start()
    }

    /**
     * FT-net bug-2: применить целевой набор транспортов (независимые тогглы
     * Wi-Fi/BLE). Маппинг на единственный FFI node_loop:
     * off→stop · любая непустая комбинация (tcp/wifi/ble)→`start_combined`
     * с независимыми флагами.
     *
     * Switch = **bare-stop** текущего режима (`bleRadio.stop` + `nodeApi.stop`)
     * затем старт целевого. НЕ через [shutdown] — он ставит `shuttingDown=true`
     * и [superviseEvents] вышел бы; bare-stop оставляет event-loop живым
     * (`recv_event` вернёт `None` на закрытый канал → idle-poll 250ms до
     * нового канала). Сериализуется [transportMutex] от гонок быстрых флипов.
     * Multicast-lock держит САМ сервис (FT-net2): release на каждом переходе,
     * re-acquire только если реально стартовал wifi-содержащий режим.
     */
    private suspend fun applyTransport(
        identity: String,
        wifi: Boolean,
        ble: Boolean,
        device: String?,
        tcpPeers: List<TcpPeer>,
    ) = transportMutex.withLock {
        // 1. bare-stop текущего (любого) режима. NotRunning = уже стоит → ок.
        runCatching { bleRadio?.stop() }.onFailure { Timber.w(it, "ble radio stop (switch)") }
        bleRadio = null
        runCatching { nodeApi.stop() }
            .onFailure { Timber.d(it, "node stop (switch) — вероятно NotRunning") }
        peers.clear()
        // Любой переход сначала отпускает lock; wifi-ветка ниже заберёт заново.
        // Гарантирует: lock держится ⟺ wifi-режим реально запущен (не течёт на
        // ble-only/off и на failed-start с device==null).
        releaseMulticast()
        updateNotification()
        // 2. старт целевого режима — АДДИТИВНАЯ комбинация транспортов в одном
        // node_loop (start_combined: TCP-client + Wi-Fi + BLE независимо).
        // TCP больше не гасит wifi/ble — «автотранспорт при полном включении».
        // Wi-Fi требует device (имя интерфейса); без него гасим только Wi-Fi-
        // половину, TCP/BLE поднимаем. MulticastLock держим только когда Wi-Fi
        // реально стартовал. НЕ используем device для TCP (host:port ≠ интерфейс).
        if (wifi && device == null) {
            Timber.w("applyTransport wifi без device — пропуск Wi-Fi половины")
        }
        val effectiveWifi = wifi && device != null
        // Every active node at once; a node that is down does not
        // stop the start, its client keeps reconnecting in the background.
        if (tcpPeers.isNotEmpty() || effectiveWifi || ble) {
            checkRollbackAnchor(identity)
            val result =
                nodeApi.startCombined(identity, tcpPeers, effectiveWifi, ble, device, ASPECT)
            // Возврат "ble://<hex>" нужен только BLE-стороне (advertise).
            if (ble) spawnBleRadio(result)
            if (effectiveWifi) acquireMulticast()
        }
        // else off: остаёмся остановленными
        // PROD-ANDROID-FGS: тип FGS = активная работа (BLE ⇒ +connectedDevice).
        updateForegroundType(ble)
        // FT-net4 bug-2/7: re-push тогла «Доставка в фоне» после (ре)старта
        // транспорта. Rust-дефолт ON, но без re-push выбор OFF не пережил бы
        // рестарт узла. No-op для off-ветки (узел стоит → NotRunning best-effort).
        MinApp.from(this).setBackgroundDeliveryAsync(MinApp.from(this).backgroundDelivery)
        // MSGR-DELIVERY: та же логика для исходящей половины («Досылка в фоне»).
        MinApp.from(this).setBackgroundResendAsync(MinApp.from(this).backgroundResend)
        // MSGR-PROFILE: re-push self-статуса активной identity после (ре)старта
        // узла (иначе announce нёс бы пустой статус до ручного edit).
        MinApp.from(this).pushProfileStatusAsync()
        // `TRANSPORT-BATTERY-AWARE`: та же причина, что у соседних re-push'ей —
        // (ре)старт узла обнуляет loop-local `power_state` (fail-closed, no
        // reading), а [pushPowerStateLoop] дошёл бы до него только со
        // следующим тиком (до [POWER_PUSH_INTERVAL_MS]). Без этой строки
        // каждый переключатель транспорта открывал бы окно ложного
        // fail-closed на чужой трафик.
        runCatching { PowerStateReader.read(this) }
            .onFailure { Timber.w(it, "PowerStateReader.read failed (transport switch)") }
            .getOrNull()
            ?.let { MinApp.from(this).setPowerStateAsync(it.charging, it.batteryPercent, it.onWifi) }
    }

    /**
     * NET-RENDEZVOUS item 3: обёртка над [applyTransport] для обоих
     * launch-сайтов (`ACTION_SET_TRANSPORT` и actionless-реаплай) — при
     * исключении публикует его текст в [transportErrorFanout] (UI-видимая
     * причина, например "узел не подтверждён: dest_hash … не ответил за …"
     * из `start_combined`), затем перебрасывает исключение дальше —
     * `launchFfi`/`reapplyTransport`'ов `try/finally` работают как раньше.
     * `CancellationException` не перехватываем: это отмена coroutine
     * (shutdown/scope.cancel), а не отказ применения транспорта.
     */
    private suspend fun applyTransportReportingFailure(
        identity: String,
        wifi: Boolean,
        ble: Boolean,
        device: String?,
        tcpNodes: List<String>,
    ) {
        try {
            applyTransport(identity, wifi, ble, device, tcpPeersOf(tcpNodes))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            transportErrorFanout.emit(e.message ?: "подключение к узлу не удалось")
            throw e
        }
    }

    override fun onCreate() {
        super.onCreate()
        nodeApi = MinApp.from(this).nodeApi
        createChannel()
        ServiceCompat.startForeground(
            this,
            NOTIF_ID,
            buildNotification(getString(R.string.svc_notif_idle)),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
        )
        scope.launch { superviseEvents() }
        scope.launch { observeForegroundClear() }
        scope.launch { pushPowerStateLoop() }
    }

    /**
     * `TRANSPORT-BATTERY-AWARE`: periodic push of a fresh
     * [PowerStateReader] reading into the node (gentle-relay gate). Runs for
     * the FGS's whole lifetime, independent of [applyTransport] — the node
     * fail-closes on a stale/missing reading regardless of which transport
     * is active, so this loop must not stop when relay is off. First push is
     * immediate (no fail-closed window on process start beyond node-start
     * time); interval — see [POWER_PUSH_INTERVAL_MS].
     */
    private suspend fun pushPowerStateLoop() {
        while (scope.isActive) {
            val reading = runCatching { PowerStateReader.read(this) }
                .onFailure { Timber.w(it, "PowerStateReader.read failed") }
                .getOrNull()
            if (reading != null) {
                MinApp.from(this).setPowerStateAsync(
                    reading.charging,
                    reading.batteryPercent,
                    reading.onWifi,
                )
            }
            delay(POWER_PUSH_INTERVAL_MS)
        }
    }

    /**
     * MSGR-NOTIFY: возврат в foreground (binder != null) = нотификация
     * «пропущено» отслужила → сброс счётчика + снятие нотификации.
     * Идемпотентно (повторные non-null значения безвредны). Граница:
     * `binder` ≈ видимость UI (MainActivity.onStop обнуляет), не точная
     * visibility — `ProcessLifecycleOwner` точнее, но это новая dep
     * (carry); для v1 binder-прокси достаточно.
     */
    private suspend fun observeForegroundClear() {
        AppContainer.binder.collect { b ->
            if (b != null) {
                missed.reset()
                getSystemService(NotificationManager::class.java).cancel(MSGR_NOTIF_ID)
            }
        }
    }

    /**
     * Супервизор event-loop'а: при терминальном сбое recvEvent (узел/линк упал)
     * пытается авто-reconnect с экспоненциальным backoff, иначе завершает.
     */
    private suspend fun superviseEvents() {
        while (scope.isActive && !shuttingDown) {
            val terminal = runEventLoop()
            if (shuttingDown || !scope.isActive || !terminal) return
            if (!reconnectWithBackoff()) return
            // reconnect успешен → пере-входим в runEventLoop.
        }
    }

    /**
     * @return true — выход из-за терминального сбоя recvEvent (нужен reconnect);
     *   false — чистый выход (shutdown / scope cancelled).
     */
    private suspend fun runEventLoop(): Boolean {
        while (scope.isActive) {
            // null = узел не запущен / событий пока нет (idle-poll). Бросок =
            // терминальный FFI-сбой (канал закрыт / panic).
            val ev = try {
                nodeApi.recvEvent()
            } catch (e: CancellationException) {
                // Чистая отмена scope (onDestroy/stop) — не сбой; пробрасываем.
                throw e
            } catch (e: Exception) {
                Timber.w(e, "recvEvent terminated")
                return true
            }
            if (ev == null) {
                if (shuttingDown) return false
                delay(250)
                continue
            }
            when (ev) {
                is NodeEvent.PeerConnected -> peers.add(ev.addr)
                is NodeEvent.PeerDisconnected -> peers.remove(ev.addr)
                else -> {}
            }
            // LxmfReceived / BackgroundMessageSpooled (FT-net4 bug-2/7: DEK
            // залочен, контент доедет на drain после unlock) — по отправителю;
            // TASK-182 п. 13: сообщение группы и пост канала — по чату, со
            // своим «Без уведомлений». Снимается на возврат в foreground
            // (observeForegroundClear → cancel).
            if (AppContainer.binder.value == null) {
                MissedSource.keyFor(ev, contacts::isMuted, chatMutes::isMuted)
                    ?.let(::notifyMissed)
            }
            updateNotification()
            eventFanout.emit(ev)
        }
        return false
    }

    /**
     * Backoff-reconnect для client-сценария: `startClient(lastNodeAddress)`.
     * Гейт = есть identity + last-addr + canRunNode (NodeViewModel.connect идёт
     * мимо onStartCommand, поэтому не трекаем «режим» флагом — addr-эвристика).
     * `AlreadyRunning` = узел жив → resume без повторного старта (no-op).
     * Known limits: (a) фичится ТОЛЬКО на терминальный бросок recvEvent
     * (FFI-катастрофа: канал закрыт/panic), НЕ на обычный `PeerDisconnected`
     * при живом узле — reconnect по «отвалился единственный пир» = backlog (B);
     * (b) в listen/auto-режиме при stale last-addr попытка client-reconnect
     * зафейлится и сдастся (без вреда/потери данных).
     * @return true — узел переподнят (можно re-enter loop); false — сдались.
     */
    private suspend fun reconnectWithBackoff(): Boolean {
        val app = MinApp.from(this)
        val identity = app.activeIdentity
        val addr = app.lastNodeAddress
        if (identity == null || addr == null || !app.canRunNode()) return false
        reconnecting = true
        // Сбрасываем peers: link умер, старые записи stale; после reconnect
        // PeerConnected наполнит набор заново (иначе notif-счётчик врёт, если
        // новое соединение придёт с другого addr — NAT/смена хоста).
        peers.clear()
        updateNotification()
        for (attempt in 1..MAX_RECONNECT) {
            if (shuttingDown || !scope.isActive) return false
            val backoffMs = backoffDelayMs(attempt)
            Timber.i("node lost; reconnect %d/%d in %dms", attempt, MAX_RECONNECT, backoffMs)
            delay(backoffMs)
            // delay не прерывается флагом shuttingDown — закрываем окно «STOP
            // пришёл во время backoff → startClient уже после stop()/stopSelf».
            if (shuttingDown || !scope.isActive) return false
            val ok = try {
                nodeApi.startClient(identity, addr, ASPECT)
                true
            } catch (e: FfiException.AlreadyRunning) {
                true
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Timber.w(e, "reconnect attempt %d failed", attempt)
                false
            }
            if (ok) {
                reconnecting = false
                updateNotification()
                return true
            }
        }
        Timber.w("auto-reconnect gave up after %d attempts", MAX_RECONNECT)
        reconnecting = false
        updateNotification()
        return false
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val identity = MinApp.from(this).activeIdentity
        when (intent?.action) {
            ACTION_START_LISTEN -> {
                val addr = intent.getStringExtra(EXTRA_ADDR) ?: DEFAULT_LISTEN
                if (identity != null) {
                    scope.launchFfi("startListen") {
                        checkRollbackAnchor(identity)
                        nodeApi.startListen(identity, addr, ASPECT)
                    }
                }
            }
            ACTION_START_CLIENT -> {
                val addr = intent.getStringExtra(EXTRA_ADDR)
                if (identity != null && addr != null) {
                    scope.launchFfi("startClient") {
                        checkRollbackAnchor(identity)
                        nodeApi.startClient(identity, addr, ASPECT)
                    }
                }
            }
            ACTION_START_BLE -> {
                // Шаг 6 S4: BLE-only режим. startBle → "ble://<hex>".
                if (identity != null) {
                    scope.launchFfi("startBle") {
                        checkRollbackAnchor(identity)
                        spawnBleRadio(nodeApi.startBle(identity, ASPECT))
                    }
                }
            }
            ACTION_SET_TRANSPORT -> {
                // FT-net bug-2: независимые тогглы Wi-Fi/BLE. Любая комбинация
                // → applyTransport (bare-stop + старт целевого режима).
                // EXTRA_TCP_NODES — the saved entries (link or
                // host:port) the TCP client holds at once; empty = TCP off.
                // Each carries its own `id` (NET-RENDEZVOUS item 3), so the
                // fail-closed check goes to the node the link named.
                val tcpNodes = intent.getStringArrayExtra(EXTRA_TCP_NODES)
                    ?.filter { it.isNotBlank() }.orEmpty()
                val wifi = intent.getBooleanExtra(EXTRA_WIFI, false)
                val ble = intent.getBooleanExtra(EXTRA_BLE, false)
                val device = intent.getStringExtra(EXTRA_DEVICE)
                // FT-net4 bug-3 / ANDROID-TCP-CLIENT (additive): персистим ПОЛНЫЙ
                // набор режимов — переживает process-kill (reapply в else-ветке на
                // null-intent). Режимы НЕЗАВИСИМЫ (combo в одном node_loop через
                // start_combined): VM шлёт полную комбинацию каждый раз, сервис —
                // stateless-зеркало. tcpOn = есть ли активные узлы.
                // lastNodeAddress/lastNodeExpectIdHex keep the first active
                // node only for [reconnectWithBackoff]; they are written
                // together so a node without `id` never inherits another's.
                MinApp.from(this).let { app ->
                    app.wifiOn = wifi
                    app.bleOn = ble
                    app.tcpOn = tcpNodes.isNotEmpty()
                    app.activeNodes = tcpNodes
                    tcpNodes.firstOrNull()?.let { first ->
                        app.lastNodeAddress = nodeEndpointOf(first)
                        app.lastNodeExpectIdHex = nodeExpectIdOf(first)
                    }
                }
                if (identity != null) {
                    scope.launchFfi("setTransport") {
                        applyTransportReportingFailure(identity, wifi, ble, device, tcpNodes)
                    }
                }
            }
            ACTION_STOP -> {
                peers.clear()
                // Единый teardown: ждём shutdown(), затем снимаем foreground и
                // stopSelf — без гонки async-stop vs onDestroy scope.cancel().
                scope.launch {
                    shutdown()
                    withContext(Dispatchers.Main) {
                        ServiceCompat.stopForeground(
                            this@MinService,
                            ServiceCompat.STOP_FOREGROUND_REMOVE,
                        )
                        stopSelf()
                    }
                }
            }
            else -> {
                // FT-net4 bug-3: null intent = START_STICKY-рестарт после kill,
                // плюс штатный actionless startNodeService (cold-start/onboarding).
                // Пере-армируем последний персистнутый набор транспортов; гард
                // [transportArmed] гасит дубль-заходы (несколько actionless
                // intent'ов подряд), сам applyTransport идемпотентен.
                val app = MinApp.from(this)
                val wifi = app.wifiOn
                val ble = app.bleOn
                // ANDROID-TCP-CLIENT (additive): пере-армируем ВЕСЬ персистнутый
                // набор разом (TCP + wifi + ble в одном node_loop), не выбирая один.
                // NET-RENDEZVOUS item 3: entries carry their `id`, so the
                // reapply after a service restart runs the same fail-closed check.
                val tcpNodes = if (app.tcpOn) app.activeNodes else emptyList()
                if ((wifi || ble || tcpNodes.isNotEmpty()) && identity != null && !transportArmed) {
                    transportArmed = true
                    val device = if (wifi) pickWifiInterface() else null
                    if (wifi && device == null) {
                        Timber.w("transport reapply: wifi без интерфейса — пропуск Wi-Fi половины")
                    }
                    // applyTransport сам гасит Wi-Fi-половину при device==null и
                    // поднимает остальные; пустой набор туда не дойдёт (гард выше).
                    scope.launchFfi("reapplyTransport") {
                        try {
                            applyTransportReportingFailure(identity, wifi, ble, device, tcpNodes)
                        } finally {
                            transportArmed = false
                        }
                    }
                }
            }
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder = MinBinder(nodeApi, events, transportErrors, this)

    override fun onDestroy() {
        // onDestroy на main-thread с ANR-бюджетом ~5s. Best-effort graceful stop
        // с жёстким timeout << бюджета (не unbounded runBlocking). При ACTION_STOP
        // shutdown() уже прошёл — shuttingDown делает это no-op. nodeApi app-scoped
        // (decision A) — НЕ destroy().
        runBlocking { withTimeoutOrNull(2_500) { shutdown() } }
        scope.cancel()
        super.onDestroy()
    }

    private fun createChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.svc_channel),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
        // MSGR-NOTIFY: отдельный канал для пропущенных — DEFAULT (heads-up),
        // в отличие от тихого FGS-ongoing min_fg (LOW).
        nm.createNotificationChannel(
            NotificationChannel(
                MSGR_CHANNEL_ID,
                getString(R.string.msgs_channel),
                NotificationManager.IMPORTANCE_DEFAULT,
            ),
        )
    }

    /**
     * MSGR-NOTIFY N3/N2: входящий LXMF. Нотификация только если app в
     * фоне (`binder == null`) — на переднем плане in-app unread-бейдж
     * ([ChatPreview.unread]) уже несёт сигнал. Per-sender `InboxStyle`:
     * строка «имя (N)» на отправителя (имя из [ContactStore], fallback
     * `dest-hash[:8]` — паттерн [NodeViewModel]); collapsed contentText
     * = summary «пропущено N всего». `notify()` при отозванном
     * POST_NOTIFICATIONS (Android 13+) = тихий no-op (не падаем; лог для
     * диагностики). NB (advisor): тела сообщений в нотиф НЕ кладём
     * (InboxStyle, не MessagingStyle). lock-redaction: при включённом
     * app-lock и заблокированном UI имена/счётчики НЕ раскрываются
     * (generic «новые сообщения»). N2: один отправитель → tap deep-
     * link'ит прямо в его чат (intent-extra → nav-arg), несколько → app.
     */
    private fun notifyMissed(missedKey: String) {
        // MSGR-BLOCK (mute-only): сообщение принимается обычным путём
        // (event-loop → NodeViewModel reduce), но missed-нотификация от
        // заглушённого отправителя (TASK-182 п. 13: или чата) подавляется
        // ещё в [MissedSource.keyFor] — сюда не доходит, НЕ record'им.
        missed.record(missedKey)
        val perSender = missed.bySender()
        // N2 atomicity: summary «N» из ТОГО ЖЕ снимка, что и строки —
        // без второго @Synchronized-вызова (race reset() между bySender()
        // и total() мог рассинхронить summary с суммой строк).
        val total = perSender.values.sum()
        // MSGR-NOTIFY lock-redaction: app-lock включён И UI заблокирован
        // → НЕ раскрываем «кто/сколько» на lock-screen/shade (иначе
        // app-lock+FLAG_SECURE обходятся через нотиф-shade). Generic
        // «новые сообщения». Deep-link extra (ниже) сохраняется: lock-
        // gate перехватит тап и потребует PIN до показа чата (N2-дизайн).
        val locked = appLock.isEnabled() && !AppContainer.unlocked.value
        Timber.i(
            "MSGR-NOTIFY: missed=%d from %d sender(s), locked=%b (app backgrounded)",
            total,
            perSender.size,
            locked,
        )
        // MSGR-NOTIFY N2: один отправитель → deep-link прямо в его чат
        // (intent-extra → nav-arg в MainActivity); несколько → открыть
        // app (chat-list) — у summary-нотифа нет одного «того» чата.
        // FLAG_UPDATE_CURRENT обязателен: extras не входят в filterEquals
        // → без него повторный нотиф от другого отправителя переиспользует
        // устаревший PendingIntent. SINGLE_TOP → onNewIntent на тёплом app.
        val tapIntent = Intent(this, MainActivity::class.java).addFlags(
            Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP,
        )
        // TASK-182 п. 13: deep-link ведёт только в 1:1-чат; группа или
        // канал открывают приложение (nav-arg у них другой).
        val soleKey = perSender.keys.singleOrNull()
        if (soleKey != null && MissedSource.isDirect(soleKey)) {
            tapIntent
                .putExtra(EXTRA_OPEN_CHAT_HASH, soleKey)
                .putExtra(EXTRA_OPEN_CHAT_NAME, missedName(soleKey))
        }
        val tap = PendingIntent.getActivity(
            this,
            0,
            tapIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = NotificationCompat.Builder(this, MSGR_CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setAutoCancel(true)
            .setContentIntent(tap)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            // MSGR-NOTIFY N2: system lockscreen redaction. VISIBILITY_PRIVATE
            // = на lockscreen Android показывает только название канала +
            // счётчик, БЕЗ контента/имени отправителя. Signal-стиль privacy-
            // first дефолт (зеркало MSGR-SCRSEC FLAG_SECURE для recents).
            // App-lock-сценарий уже redact'ит builder.setContentText выше
            // (`locked → msgs_notif_locked`); этот флаг покрывает ОТДЕЛЬНУЮ
            // поверхность — phone lockscreen, когда app не lock'нут, но
            // экран заблокирован.
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
        if (locked) {
            // Никакого InboxStyle/имён/числа — только generic-строка.
            builder.setContentText(getString(R.string.msgs_notif_locked))
        } else {
            val summary = getString(R.string.msgs_notif_text, total)
            val style = NotificationCompat.InboxStyle().setSummaryText(summary)
            for ((key, count) in perSender) {
                style.addLine(getString(R.string.msgs_notif_line, missedName(key), count))
            }
            builder.setContentText(summary).setStyle(style)
        }
        getSystemService(NotificationManager::class.java)
            .notify(MSGR_NOTIF_ID, builder.build())
    }

    /**
     * Line name for a [MissedTracker] key: contact alias, group name, or
     * channel name; fallback — the id's first 8 hex chars, as before.
     */
    private fun missedName(key: String): String {
        val id = key.substringAfter(':')
        val name = when {
            MissedSource.isDirect(key) -> contacts.nameFor(key)
            key == FeedItem.groupKey(id) -> groups.nameFor(id)
            else -> channelName(id)
        }
        return name ?: id.take(8)
    }

    /** Channel names live in the node store, not in prefs; a miss falls back. */
    private fun channelName(rosterIdHex: String): String? {
        val identity = MinApp.from(this).activeIdentity ?: return null
        return runCatching { nodeApi.rosterList(identity) }
            .getOrNull()
            ?.firstOrNull { it.rosterIdHex.equals(rosterIdHex, ignoreCase = true) }
            ?.name
    }

    private fun notifText(): String = when {
        reconnecting -> getString(R.string.svc_reconnecting)
        peers.isEmpty() -> getString(R.string.svc_notif_idle)
        else -> getString(R.string.svc_peers, peers.size)
    }

    private fun updateNotification() {
        getSystemService(NotificationManager::class.java)
            .notify(NOTIF_ID, buildNotification(notifText()))
    }

    /**
     * PROD-ANDROID-FGS: привести FGS-тип в соответствие активной работе.
     * `dataSync` держим всегда (сетевой узел качает данные); `connectedDevice`
     * добавляем когда активен BLE — иначе API34+ может убить FGS как не
     * соответствующий заявленной работе (манифест декларирует
     * `dataSync|connectedDevice` + обе FGS-permission). Повторный
     * `startForeground` = легальное обновление типа без пере-создания нотиф.
     */
    private fun updateForegroundType(ble: Boolean) {
        val type = ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC or
            if (ble) ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE else 0
        runCatching {
            ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(notifText()), type)
        }.onFailure { Timber.w(it, "startForeground FGS-type update failed") }
    }

    private fun buildNotification(text: String): Notification {
        val stopIntent = PendingIntent.getService(
            this,
            0,
            Intent(this, MinService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.svc_notif_title))
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            // MSGR-NOTIFY N2: FGS-notif на lockscreen скрывает status-line
            // (transport=offline/online — НЕ секрет, но privacy-first style:
            // network-presence не раскрываем при заблокированном экране).
            // Generic «Min работает» вместо состояния (Android отрисует
            // channel name + generic message).
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .addAction(0, getString(R.string.svc_stop), stopIntent)
            .build()
    }

    companion object {
        private const val MAX_RECONNECT = 5
        private const val MAX_BACKOFF_MS = 60_000L

        /** Экспоненциальный backoff с потолком: attempt 1→1s, 2→2s … cap 60s. */
        internal fun backoffDelayMs(attempt: Int): Long =
            minOf(1000L shl (attempt - 1), MAX_BACKOFF_MS)
        private const val NOTIF_ID = 1
        private const val CHANNEL_ID = "min_fg"
        private const val MSGR_NOTIF_ID = 2
        private const val MSGR_CHANNEL_ID = "min_msgs"
        private const val ASPECT = "delivery"
        private const val DEFAULT_LISTEN = "0.0.0.0:4242"
        const val ACTION_START_LISTEN = "org.min.android.START_LISTEN"
        const val ACTION_START_CLIENT = "org.min.android.START_CLIENT"
        const val ACTION_START_BLE = "org.min.android.START_BLE"
        // FT-net bug-2: независимые тогглы транспортов (off/wifi/ble/both).
        const val ACTION_SET_TRANSPORT = "org.min.android.SET_TRANSPORT"
        const val ACTION_STOP = "org.min.android.STOP"
        const val EXTRA_ADDR = "addr"
        const val EXTRA_DEVICE = "device"
        const val EXTRA_WIFI = "wifi"
        const val EXTRA_BLE = "ble"

        // String[] of saved node entries (`min://node?…` link or
        // legacy host:port) the TCP client holds at once. Each link's `id=`
        // drives the fail-closed check of its own node (`start_combined`).
        const val EXTRA_TCP_NODES = "tcp_nodes"

        // MSGR-NOTIFY N2: single-sender deep-link → конкретный чат.
        const val EXTRA_OPEN_CHAT_HASH = "open_chat_hash"
        const val EXTRA_OPEN_CHAT_NAME = "open_chat_name"

        // GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND: сколько событий держим,
        // пока подписчика нет. Совпадает с extraBufferCapacity живого потока —
        // второго порога заводить не за что.
        internal const val EVENT_BACKLOG_CAPACITY = 256

        // NET-RENDEZVOUS item 3: тот же класс парковки, что EVENT_BACKLOG_CAPACITY,
        // но на порядки реже — один connect = максимум один отказ; 8 с запасом.
        internal const val TRANSPORT_ERROR_BACKLOG_CAPACITY = 8

        // `TRANSPORT-BATTERY-AWARE`: период re-push'а PowerState. Инженерный
        // дефолт (не замер) — комфортный запас под
        // `min_node::config::DEFAULT_POWER_STALE_AFTER_MINS` (5 минут) на
        // Rust-стороне; имя константы совпадает с комментарием там.
        internal const val POWER_PUSH_INTERVAL_MS = 2 * 60_000L
    }
}

/**
 * Fan-out узловых событий с парковкой на время, пока подписчиков нет.
 *
 * `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND` (Kotlin-половина): состав группы
 * в UI собирается только из событий (`GroupMemberAdded`/`GroupMemberRemoved` →
 * [org.min.android.GroupReducer] → `GroupStore`), а `MainActivity.onStop`
 * снимает биндер, и подписчика у потока не остаётся вовсе. При `replay = 0`
 * `SharedFlow` в этот момент выбрасывает эмиты молча (замер:
 * `EventFanoutTest.rawSharedFlowWithoutSubscriberLosesEverything` — 3 эмита,
 * 0 доставлено). Парковка держит их до возвращения подписчика.
 *
 * Порядок в [emit] — «сначала припарковать, потом слить», а не «проверить
 * подписчика → эмитить»: подписчик, появившийся между проверкой и `emit`,
 * заберёт событие своим [onSubscription], и потери в гонке нет.
 *
 * Очередь ограничена [backlogCapacity] с вытеснением САМОГО СТАРОГО:
 * неограниченная парковка в FGS — это рост на сутки фона. Сколько выброшено,
 * считает [dropped]: молчаливый ноль неотличим от «ничего не терялось».
 *
 * Событие с ключом [coalesceKey] заменяет припаркованное с тем же ключом и
 * встаёт в конец (TASK-241): так поток, который пир шлёт без конца, держит
 * одно место, а не вытесняет чужое.
 *
 * Рустовая половина находки (переполнение `EVENTS_BUFFER` в
 * `min-node/src/node/event_sink.rs`) и отсутствие авторитетного снимка
 * членства в FFI этим НЕ закрыты — см. строку бэклога.
 */
internal class EventFanout<T>(
    private val backlogCapacity: Int,
    private val coalesceKey: (T) -> Any? = { null },
) {

    // Живой буфер и парковка — про одно и то же «сколько событий держим»,
    // поэтому один порог, а не литерал рядом с константой.
    private val shared = MutableSharedFlow<T>(replay = 0, extraBufferCapacity = backlogCapacity)
    private val parkedLock = Mutex()
    private val parked = ArrayDeque<T>()

    /** Сколько событий вытеснено переполнением парковки. */
    @Volatile
    var dropped: Int = 0
        private set

    /** Поток для подписчиков: на подписке первым делом отдаёт парковку. */
    val flow: SharedFlow<T> = shared.onSubscription {
        takeParked().forEach { emit(it) }
    }

    /** Опубликовать событие: парковка, затем слив, если есть кому. */
    suspend fun emit(event: T) {
        parkedLock.withLock {
            coalesceKey(event)?.let { key -> parked.removeAll { coalesceKey(it) == key } }
            if (parked.size >= backlogCapacity) {
                parked.removeFirst()
                dropped++
            }
            parked.addLast(event)
        }
        if (shared.subscriptionCount.value > 0) {
            takeParked().forEach { shared.emit(it) }
        }
    }

    /** Число событий, ждущих подписчика (диагностика и тесты). */
    suspend fun parkedCount(): Int = parkedLock.withLock { parked.size }

    private suspend fun takeParked(): List<T> = parkedLock.withLock {
        if (parked.isEmpty()) {
            emptyList()
        } else {
            val batch = parked.toList()
            parked.clear()
            batch
        }
    }
}

/**
 * TASK-241: the parking key of a node event a remote peer can repeat without
 * end. Each carries the whole state, so the last one wins: a screen policy
 * per peer, an invite question per sender (`superseded` is cumulative).
 */
internal fun parkingKeyOf(event: NodeEvent): Any? = when (event) {
    is NodeEvent.ScreenPolicyReceived -> NodeEvent.ScreenPolicyReceived::class to event.peerHashHex
    is NodeEvent.GroupInviteOffered -> NodeEvent.GroupInviteOffered::class to event.senderHex
    else -> null
}

/**
 * Saved node entries to the servers `start_combined` connects to.
 * An entry that no longer parses (corrupted prefs) is skipped, not fatal.
 */
private fun tcpPeersOf(nodes: List<String>): List<TcpPeer> =
    nodes.mapNotNull { entry ->
        nodeEndpointOf(entry)?.let {
            TcpPeer(
                addr = it,
                expectIdHex = nodeExpectIdOf(entry),
                wrapper = nodeWrapperOf(entry),
                pin = nodePinOf(entry),
                sni = nodeSniOf(entry),
            )
        }
    }
