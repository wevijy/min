// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.IBinder
import android.telephony.TelephonyManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.min.android.identity.AddressWidth
import org.min.android.security.AppLockVault
import org.min.android.store.ChatMuteStore
import org.min.android.store.ContactPrefs
import org.min.android.store.ContactStore
import org.min.android.store.GroupStore
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.security.lockedAfterBackgroundStart
import org.min.android.uri.nodeEndpointOf
import org.min.android.uri.nodeExpectIdOf
import org.min.android.uri.nodeProfilesOf
import org.min.android.node.pickWifiInterface
import org.min.android.security.PrefSealer
import org.min.android.R
import org.min.android.security.sealedContactPrefs
import org.min.android.coroutine.launchFfi
import org.min.android.security.AnchorStart
import org.min.android.security.AnchorTags
import org.min.android.security.AndroidKeystoreTagKey
import org.min.android.security.NodeAnchorFile
import org.min.android.di.AppContainer
import org.min.android.diag.Counters
import org.min.android.diag.DiagJournal
import org.min.android.diag.DiagLineGate
import org.min.android.diag.DiagState
import timber.log.Timber
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.TcpPeer
import uniffi.min_ffi.diagNote

/**
 * Foreground Service — the driver of the node lifecycle (Phase 4d). The owner of NodeApi —
 * MinApp (app-scoped singleton, decision A): the Service references it and does NOT create or
 * `destroy()` it. A deviation from the blueprint-sketch is deliberate: the tokio runtime
 * inside `NodeApi` lives for the whole lifetime of the process, so ownership is
 * app-scoped, not tied to the Service's lifetime (see `MinApp.kt`).
 * The single consumer of `recvEvent` → fan-out into a SharedFlow for the UI.
 */
class MinService : Service() {

    private lateinit var nodeApi: NodeApi
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    // GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND (the Kotlin half): previously here
    // stood a bare MutableSharedFlow(replay = 0) — without a subscriber, emits silently
    // were lost, and there is no subscriber for the whole time the Activity is in onStop.
    private val eventFanout =
        EventFanout(EVENT_BACKLOG_CAPACITY, ::parkingKeyOf, ::expendableWhenParked)
    private val events = eventFanout.flow

    // NET-RENDEZVOUS item 3: a fail-closed refusal from start_combined (for example
    // "node not confirmed") is caught BEFORE the node gets its
    // NodeEvent channel (that one is created inside finalize_start, which is not reached on
    // such an error) — a separate fan-out of strings, with the same parking
    // for the case of no subscriber, as eventFanout has.
    private val transportErrorFanout = EventFanout<String>(TRANSPORT_ERROR_BACKLOG_CAPACITY)
    private val transportErrors = transportErrorFanout.flow
    // TASK-428: owned here and shown by the UI ([LivePeers]).
    private val peers = LivePeers()
    private val missed = MissedTracker()

    // TASK-527: a file pulled whole while Min is in the background. `by lazy`:
    // TASK-539 hands it [sealedPrefs], declared below.
    private val fileDone by lazy {
        FileDoneNotice(
            this,
            FILE_NOTIF_ID,
            level = { MinApp.from(this).notificationContent },
            lockOn = { appLock.isEnabled() },
            silenced = { contacts.isMuted(it) || isSilenced(it) },
            offers = sealedPrefs,
            toldAsMessage = { sender -> missed.snapshot().any { MissedSource.isChat(it.key, sender) } },
            nameOf = ::missedName,
        )
    }

    // Step 6 S4: BLE radio (Kotlin GATT central+peripheral). Lives while the
    // node is in BLE mode; teardown in shutdown() BEFORE nodeApi.stop().
    private var bleRadio: BleRadioManager? = null

    /**
     * TASK-395: the `ble://<hex>` the running node returned while its BLE
     * transport is on, `null` otherwise. Outlives [bleRadio], which Bluetooth
     * switched off drops: Bluetooth on again spawns a radio from it.
     */
    private var bleUrl: String? = null

    /**
     * TASK-477: the `ble://<hex>` the node [applyTransport] started returned,
     * whatever its transports: BLE switched on later spawns its radio from
     * it. `null` while no such node runs.
     */
    private var nodeUrl: String? = null

    /**
     * TASK-477: what the node [applyTransport] started runs on now; `null`
     * when no such node runs. Read through [runningTransport].
     */
    @Volatile
    private var applied: AppliedTransport? = null

    /** TASK-395: Bluetooth switched on or off under a running node. */
    private val bluetoothState = BluetoothStateReceiver { state ->
        scope.launch {
            followBluetoothStateLocked(state)
            // TASK-456: the Bluetooth button reads "not working" while the adapter is off.
            updateNotification()
        }
    }

    // TASK-871: this phone's clock set by hand or by the network.
    private val clockSet = ClockSetReceiver { scope.launch { checkOwnClock() } }
    private val ownClock by lazy {
        OwnClockWatch.of(this, getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE))
    }

    // FT-net2 bug-2-discovery: Wi-Fi link-local multicast reception is filtered in hardware
    // by the Wi-Fi chip without a held MulticastLock (sending is not).
    // the SERVICE (FGS) holds the lock, NOT the Activity-scoped NodeViewModel: the node lives
    // in the FGS and survives Activity destruction. Previously the lock was released in
    // ViewModel.onCleared when the background Activity was destroyed → the FGS node kept
    // ANNOUNCING (the lock is not needed for that) but stopped RECEIVING multicast → an asymmetry
    // "they see me, I see nobody". Now lifetime(lock) = lifetime(wifi transport).
    private var multicastLock: WifiManager.MulticastLock? = null

    // MSGR-NOTIFY N3: a service-side read-only lookup of a contact name by
    // dest-hash for the per-sender notification. The same prefs file (MinApp.PREFS) +
    // the same [PrefSealer] as [NodeViewModel] → the same SEC-1c-sealed
    // values; the names match the chat list, a second sealing key is NOT
    // created. `by lazy`: the Service base-context is absent in the
    // field initialiser (there is no AndroidViewModel.getApplication) —
    // it is built on first access (onInboundLxmf, after onCreate).
    // MSGR-NOTIFY lock-redaction: read-only lock-state probe. `by lazy`
    // for the same reason as [contacts] (the Service base-context).
    private val appLock: AppLockVault by lazy {
        AppLockVault.real(MinApp.from(this).prefs)
    }

    private val sealedPrefs: ContactPrefs by lazy {
        sealedContactPrefs(getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE))
    }

    private val contacts: ContactStore by lazy { ContactStore(sealedPrefs) }

    // TASK-182 item 13: group names for the notification lines and the
    // group/channel mutes — same sealed prefs as [NodeViewModel]'s stores.
    private val groups: GroupStore by lazy { GroupStore(sealedPrefs) }
    private val chatMutes: ChatMuteStore by lazy { ChatMuteStore(sealedPrefs) }

    // FT-net bug-2: serialises transport switches — fast flips of the toggles
    // (ACTION_SET_TRANSPORT) must not drive stop/start of the same node_loop.
    private val transportMutex = Mutex()

    // TASK-641 14c: the transport request sent last wins, whatever order the
    // IO threads take [transportMutex] in.
    private val transportOrder = TransportOrder()

    @Volatile
    private var shuttingDown = false

    /** TASK-585: the system refused the foreground in [onCreate]; this instance only stops. */
    private var startRefused = false

    @Volatile
    private var reconnecting = false

    /**
     * TASK-353: what the service notification shows now. Every node event
     * used to post the notification again with the same text, ~78 times an
     * hour on an idle stand; a post is made only when the text changes.
     * TASK-456: or its transport buttons.
     */
    private var shownNotice: ServiceNotice? = null

    /** FT-net4 bug-3: a guard against duplicate reapply on a series of actionless intents. */
    @Volatile
    private var transportArmed = false

    /**
     * TASK-428: the last [applyTransport] started the node and it has not
     * stopped since. Opening Min starts the service on every `onStart`; an
     * actionless start that finds the transports up must not restart them.
     */
    @Volatile
    private var transportUp = false

    // TASK-428: "Stop" until Min is opened again ([StopGate]).
    private val stopGate = StopGate()
    private var stopJob: Job? = null

    @Volatile
    private var eventsJob: Job? = null

    /** TASK-435: re-pushes the power reading when the default network changes. */
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    /** The `metered` of the last network-change push; see [pushPowerNow]. */
    @Volatile
    private var lastPushedMetered: Boolean? = null

    @Volatile
    private var reviveJob: Job? = null

    /**
     * Idempotent graceful stop of the node loop. nodeApi is app-scoped (decision A)
     * — NOT destroy(), only stop(). Guarded by [shuttingDown] against a double stop from
     * ACTION_STOP + onDestroy.
     */
    private suspend fun shutdown() {
        if (shuttingDown) return
        shuttingDown = true
        transportUp = false
        // BLE radio BEFORE nodeApi.stop(): stop pumping into the closing
        // FFI channel (recvBleOutbound returns None on node-stop anyway).
        runCatching { bleRadio?.stop() }
            .onFailure { Timber.w(it, "ble radio stop failed") }
        bleRadio = null
        bleUrl = null
        nodeUrl = null
        applied = null
        runCatching { nodeApi.stop() }
            .onFailure { Timber.w(it, "node stop failed") }
        // The node is stopped — multicast reception is not needed; do not leak the lock past
        // a stopped node (battery / Wi-Fi interference for other apps).
        releaseMulticast()
    }

    /**
     * FT-net2 bug-2-discovery: take the device-level MulticastLock (idempotent).
     * Called when a combination containing wifi actually starts
     * (`start_combined` with wifi=true — see [applyTransport]). `applicationContext` —
     * the Service base-context lives for the whole lifetime of the FGS.
     * setReferenceCounted(false): one logical holder.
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

    /** FT-net2 bug-2-discovery: release the MulticastLock (idempotent, no-op if none is held). */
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
     * `ble://<hex>` → identity hash of the width [AddressWidth.BYTES]; `null` if
     * the format is wrong.
     *
     * WIDTH-DRIFT S1: here stood `!= 32` and `ByteArray(16)`, while the FFI returns
     * `hex::encode(me.public().hash())` = `ADDRESS_LEN`×2 characters ⇒ the parse
     * ALWAYS returned `null`, [spawnBleRadio] took an early return and
     * the BLE radio never came up at all (neither advertise, nor scan, nor GATT server).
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
     *
     * TASK-782: the Keystore names the account by a tag ([AnchorStart]).
     */
    private suspend fun checkRollbackAnchor(identity: String) {
        try {
            AnchorStart(AnchorTags(AndroidKeystoreTagKey)).check(identity, NodeAnchorFile(nodeApi, identity))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "rollback anchor not checked")
        }
    }

    /**
     * Bring up [BleRadioManager] from `ble://<hex>` out of `start_ble`
     * (the BLE-only branch of [onStartCommand]) or `start_combined` (the branch of
     * [applyTransport]) — the common tail of the two live paths (DRY).
     * The radio lives in the Service (FGS) — it survives the background.
     */
    private fun spawnBleRadio(url: String) {
        bleUrl = url
        bleRadio = newBleRadio(url)
    }

    /** A fresh, started [BleRadioManager]; `null` on a malformed [url]. */
    private fun newBleRadio(url: String): BleRadioManager? {
        // `BLE-IDENTITY-CHAR-WORLD-READABLE`: `ble://<hex>` is only validated
        // (diagnostics of an unexpected `start_ble*`); the address itself has nowhere
        // left to go — the radio does not accept it and does not send it over GATT.
        if (parseBleUrlId(url) == null) {
            Timber.w("start_ble* returned an unexpected url: %s", url)
            return null
        }
        val pm = runCatching { nodeApi.blePowerMode() }.getOrDefault("balanced")
        return BleRadioManager(this, nodeApi, scope, pm).also { it.start() }
    }

    /**
     * FT-net bug-2: apply the target set of transports (independent toggles
     * Wi-Fi/BLE). Mapping onto the single FFI node_loop:
     * off→stop · any non-empty combination (tcp/wifi/ble)→`start_combined`
     * with independent flags.
     *
     * TASK-477: a running node that keeps its identity and its TCP nodes
     * takes the new Wi-Fi/BLE set by a switch
     * ([switchTransport]) instead of the stop and the start below. The start
     * reads the sealed identity and so needs the device key; the switch does
     * not, and the other transport's links stay up. TASK-479: that includes
     * the last transport off — the node keeps running with no interface.
     *
     * Otherwise = **bare-stop** of the current mode (`bleRadio.stop` + `nodeApi.stop`)
     * then start of the target. NOT via [shutdown] — it sets `shuttingDown=true`
     * and [superviseEvents] would exit; bare-stop keeps the event loop alive
     * (`recv_event` returns `None` on a closed channel → idle-poll 250ms until
     * the new channel). Serialised by [transportMutex] against races of fast flips;
     * TASK-641 14c: the request sent last wins ([transportOrder]), and one a later
     * request overtook returns `null` having done nothing.
     * The multicast lock is held by the service ITSELF (FT-net2): released on each transition,
     * re-acquired only if a wifi-containing mode actually started.
     */
    private suspend fun applyTransport(
        identity: String,
        wifi: Boolean,
        ble: Boolean,
        device: String?,
        tcpNodes: List<String>,
        ticket: Long,
    ): List<String>? = transportOrder.applyLatest(transportMutex, ticket) {
        // TASK-464: what was asked and what came up, for the bug report.
        Timber.i("transport apply wifi=%b ble=%b tcp=%d device=%b", wifi, ble, tcpNodes.size, device != null)
        val target = TransportSet(wifi && device != null, ble, tcpNodes)
        if (switchesHot(runningTransport(), identity, target)) {
            switchTransport(identity, target, device)?.let { return@applyLatest it }
        }
        // 1. bare-stop of the current (any) mode. NotRunning = already stopped → ok.
        runCatching { bleRadio?.stop() }.onFailure { Timber.w(it, "ble radio stop (switch)") }
        bleRadio = null
        bleUrl = null
        nodeUrl = null
        applied = null
        runCatching { nodeApi.stop() }
            .onFailure { Timber.d(it, "node stop (switch) — probably NotRunning") }
        transportUp = false
        peers.clear()
        // Any transition releases the lock first; the wifi branch below takes it again.
        // Guarantees: the lock is held ⟺ a wifi mode is really running (no leak on
        // ble-only/off and on a failed start with device==null).
        releaseMulticast()
        updateNotification()
        // 2. start of the target mode — an ADDITIVE combination of transports in one
        // node_loop (start_combined: TCP client + Wi-Fi + BLE independently).
        // TCP no longer turns off wifi/ble — "auto transport when everything is on".
        // Wi-Fi needs a device (interface name); without it we turn off only the Wi-Fi
        // half and bring up TCP/BLE. We hold the MulticastLock only when Wi-Fi
        // actually started. We do NOT use device for TCP (host:port ≠ interface).
        if (wifi && device == null) {
            Timber.w("applyTransport wifi without device — skipping the Wi-Fi half")
        }
        val effectiveWifi = target.wifi
        // TASK-517: the TCP nodes the start refused, each alone.
        var refused = emptyList<String>()
        // Every active node at once; a node that is down does not
        // stop the start, its client keeps reconnecting in the background.
        if (!target.isEmpty) {
            checkRollbackAnchor(identity)
            val result =
                nodeApi.startCombined(identity, tcpPeersOf(tcpNodes), effectiveWifi, ble, device, ASPECT)
            // TASK-517: a node that answered but did not confirm its link's `id=`
            // is not connected; the rest started.
            refused = refusedNodes(tcpNodes, nodeApi.refusedTcpPeers())
            // The return of "ble://<hex>" is needed only by the BLE side (advertise),
            // now or when a switch turns BLE on (TASK-477).
            nodeUrl = result
            if (ble) spawnBleRadio(result)
            if (effectiveWifi) acquireMulticast()
            transportUp = true
            applied = AppliedTransport(identity, target.copy(tcpNodes = tcpNodes - refused.toSet()))
        }
        // TASK-871: a clock set while the node was down.
        if (transportUp) checkOwnClock()
        // else off: we stay stopped
        Timber.i("transport applied up=%b wifi=%b ble=%b", transportUp, effectiveWifi, ble)
        // PROD-ANDROID-FGS: the FGS type = active work (BLE ⇒ +connectedDevice).
        updateForegroundType(ble, effectiveWifi)
        // FT-net4 bug-2/7: re-push the "Background delivery" toggle after the (re)start
        // of the transport. The Rust default is ON, but without a re-push OFF would not survive
        // a node restart. No-op for the off branch (the node is stopped → NotRunning, best-effort).
        MinApp.from(this).setBackgroundDeliveryAsync(MinApp.from(this).backgroundDelivery)
        // MSGR-DELIVERY: the same logic for the outgoing half ("Background resend").
        MinApp.from(this).setBackgroundResendAsync(MinApp.from(this).backgroundResend)
        // TASK-334: the node starts with its own default file limits.
        MinApp.from(this).pushFileLimitsAsync()
        // MSGR-PROFILE: re-push the self status of the active identity after the (re)start
        // of the node (otherwise the announce would carry an empty status until a manual edit).
        MinApp.from(this).pushProfileStatusAsync()
        // TASK-402: the full photo and the contacts' photo versions held here.
        MinApp.from(this).pushProfilePhotoAsync(contacts.contacts())
        // `TRANSPORT-BATTERY-AWARE`: the same reason as for the neighbouring re-pushes —
        // the (re)start of the node zeroes the loop-local `power_state` (fail-closed, no
        // reading), and [pushPowerStateLoop] would reach it only with the
        // next tick (up to [POWER_PUSH_INTERVAL_MS]). Without this line
        // every transport switch would open a window of false
        // fail-closed on other people's traffic.
        runCatching { PowerStateReader.read(this) }
            .onFailure { Timber.w(it, "PowerStateReader.read failed (transport switch)") }
            .getOrNull()
            ?.let { MinApp.from(this).setPowerStateAsync(it) }
        refused
    }

    /** TASK-477: what the running node runs on; `null` while no [applyTransport] start is up. */
    private fun runningTransport(): AppliedTransport? = applied?.takeIf { transportUp }

    /**
     * TASK-477: move the running node to [target] by `setLocalTransports`.
     * No stop and no start, so nothing reads the sealed identity, and it
     * works with the device key locked (Min in the background).
     *
     * The BLE radio and the MulticastLock follow the set. [peers] is not
     * cleared: the core reports the switched transport's peers down, once
     * each (TASK-473), and the other transport's links stay. The radio stops
     * after the core has dropped BLE, so its own reports are refused. The
     * node keeps its loop state, so the re-pushes after a start are not
     * needed. A Wi-Fi that does not start changes nothing and throws.
     *
     * TASK-479: [target] may have nothing on: the node then runs with no
     * interface (and the FGS keeps only `dataSync`, as a Wi-Fi-only node),
     * until a later switch or "Stop".
     *
     * TASK-613: TCP nodes [target] adds are connected to the running node
     * (`addTcpPeers`), so the links through the nodes it already has, Wi-Fi
     * and BLE stay up; TASK-616: the ones it drops are taken away the same
     * way (`removeTcpPeers`).
     *
     * @return the added TCP nodes the core refused (TASK-517), or `null` if
     *   the node turned out not to be running: the caller starts it.
     */
    private suspend fun switchTransport(identity: String, target: TransportSet, device: String?): List<String>? {
        val was = applied?.set ?: return null
        val added = addedTcpNodes(was, target)
        val removed = removedTcpNodes(was, target)
        val refused = try {
            nodeApi.setLocalTransports(target.wifi, target.ble, device)
            // Taken away first: an entry edited in place is the same address
            // under another link, and it must not be held as already connected.
            if (removed.isNotEmpty()) nodeApi.removeTcpPeers(tcpPeersOf(removed))
            if (added.isEmpty()) emptyList() else refusedNodes(added, nodeApi.addTcpPeers(tcpPeersOf(added)))
        } catch (e: FfiException.NotRunning) {
            Timber.w("transport switch: the node is not running — starting it")
            return null
        }
        when (bleSwitchMove(was.ble, target.ble, bleRadio?.isStarted == true)) {
            BleSwitchMove.STOP -> {
                runCatching { bleRadio?.stop() }.onFailure { Timber.w(it, "ble radio stop (switch)") }
                bleRadio = null
                bleUrl = null
            }
            // TASK-579: a radio that gave up is replaced, not started again
            // (a fresh one, as on the adapter coming on: [followBluetoothState]).
            BleSwitchMove.SPAWN -> {
                runCatching { bleRadio?.stop() }.onFailure { Timber.w(it, "ble radio stop (respawn)") }
                nodeUrl?.let(::spawnBleRadio)
            }
            BleSwitchMove.KEEP -> Unit
        }
        if (target.wifi) acquireMulticast() else releaseMulticast()
        applied = AppliedTransport(identity, target.copy(tcpNodes = target.tcpNodes - refused.toSet()))
        Timber.i("transport switched wifi=%b ble=%b tcp added=%d removed=%d", target.wifi, target.ble, added.size, removed.size)
        // PROD-ANDROID-FGS: the FGS type follows BLE.
        updateForegroundType(target.ble, target.wifi)
        updateNotification()
        return refused
    }

    /**
     * NET-RENDEZVOUS item 3: a wrapper over [applyTransport] for both
     * launch sites (`ACTION_SET_TRANSPORT` and the actionless reapply) — on
     * an exception it publishes its text to [transportErrorFanout] (the reason
     * for the log, for example "node not confirmed: dest_hash … did not answer
     * within …" from `start_combined`; the UI shows the localized
     * `R.string.err_node_connect` instead), then rethrows the exception —
     * the `try/finally` blocks of `launchFfi`/`reapplyTransport` work as before.
     * we do not catch `CancellationException`: it is a coroutine cancellation
     * (shutdown/scope.cancel), not a refusal to apply the transport.
     *
     * TASK-517: a TCP node refused while the rest started sends
     * [NODE_NOT_CONFIRMED] down the same channel, and either way the persisted
     * set and the toggles follow what runs ([settleTransport]).
     *
     * TASK-641 14c: [ticket] is the request's place in [transportOrder]; a
     * request a later one overtook does nothing.
     */
    private suspend fun applyTransportReportingFailure(
        identity: String,
        wifi: Boolean,
        ble: Boolean,
        device: String?,
        tcpNodes: List<String>,
        ticket: Long,
    ) {
        // TASK-428: a start that revived a stopped instance waits for its stop.
        reviveJob?.join()
        // TASK-464 bug 3: the node's first lines come from Rust and do not
        // wait for the journal; the start waits for it instead, bounded.
        DiagJournal.awaitStarted(JOURNAL_WAIT_MS)
        var refused = emptyList<String>()
        var failure: Exception? = null
        try {
            refused = applyTransport(identity, wifi, ble, device, tcpNodes, ticket) ?: run {
                // TASK-641 14c: a later request came; it carries the whole set and settles it.
                Timber.i("transport apply dropped: a later request came")
                return
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // TASK-464: the journal takes the exception's class, never its text.
            Timber.w(e, "transport start refused")
            // TASK-683: the core's text of this kind does not start with the marker.
            transportErrorFanout.emit(
                if (needsNewerApp(e)) NEEDS_NEWER_APP else e.message ?: "connecting to the node failed",
            )
            failure = e
        }
        if (refused.isNotEmpty()) {
            Timber.w("transport: %d TCP node(s) did not confirm their link's id, refused", refused.size)
            transportErrorFanout.emit(NODE_NOT_CONFIRMED)
        }
        settleTransport(TransportSet(wifi, ble, tcpNodes), failure, refused)
        failure?.let { throw it }
    }

    /**
     * TASK-517 (the TASK-480 rollback, now for "Network" and the cold start):
     * persist and show the set [settledTransport] picks, when it is not
     * the one asked.
     */
    private fun settleTransport(asked: TransportSet, failure: Exception?, refused: List<String>) {
        val settled = settledTransport(asked, runningTransport()?.set, failure, refused) ?: return
        if (settled == asked) return
        Timber.i("transport settled wifi=%b ble=%b tcp=%d", settled.wifi, settled.ble, settled.tcpNodes.size)
        val app = MinApp.from(this)
        app.wifiOn = settled.wifi
        app.tcpOn = settled.tcpNodes.isNotEmpty()
        app.activeNodes = settled.tcpNodes
        // The reconnect must not dial a node that was refused.
        if (asked.tcpNodes.filterNot { it in settled.tcpNodes }.any { nodeEndpointOf(it) == app.lastNodeAddress }) {
            val first = settled.tcpNodes.firstOrNull()
            app.lastNodeAddress = first?.let(::nodeEndpointOf)
            app.lastNodeExpectIdHex = first?.let(::nodeExpectIdOf)
        }
        // TASK-579: a failed start does not take Bluetooth off in Min — there
        // is no switch to bring it back; the radio's own state says "not working".
        ShadeTransport.applied.tryEmit(ShadeTransport.Applied(settled.wifi, app.bleOn, settled.tcpNodes))
        updateNotification()
    }

    override fun onCreate() {
        super.onCreate()
        Timber.i("MinService created")
        nodeApi = MinApp.from(this).nodeApi
        MinNotifications.ensureChannels(this)
        // TASK-531: a messages notification from a dead process may hold the
        // text of a message gone since; this tracker never counted it.
        MissedOrphan.clearOnStart(this, MSGR_NOTIF_ID)
        val idle = notice()
        // TASK-585: the type of the persisted transports, not `dataSync`
        // always — a radio must not draw on the daily `dataSync` limit.
        val started = runCatching {
            ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(idle), persistedForegroundType())
        }
        if (started.isFailure) {
            // The limit is spent for today (`ForegroundServiceStartNotAllowedException`):
            // say so and stop, instead of a crash on every sticky restart.
            Timber.w(started.exceptionOrNull(), "startForeground refused — stopping")
            postBackgroundLimitNotice(this)
            startRefused = true
            stopSelf()
            return
        }
        getSystemService(NotificationManager::class.java).cancel(LIMIT_NOTIF_ID)
        shownNotice = idle
        eventsJob = scope.launch { superviseEvents() }
        scope.launch { observeForegroundClear() }
        scope.launch { pushPowerStateLoop() }
        // TASK-534: a radio the system refused redraws the shade at once.
        scope.launch { BleRadioHealth.failed.collect { updateNotification() } }
        registerNetworkChangePush()
        // A protected system broadcast: only the system sends it, so the
        // receiver is exported. Below API 33 NOT_EXPORTED guards it with an
        // app permission the Bluetooth process does not hold.
        ContextCompat.registerReceiver(
            this,
            bluetoothState,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_EXPORTED,
        )
        // TASK-871: sent by the system only, like the one above.
        ContextCompat.registerReceiver(
            this,
            clockSet,
            IntentFilter(Intent.ACTION_TIME_CHANGED),
            ContextCompat.RECEIVER_EXPORTED,
        )
        scope.launch { diagMetricsLoop() }
    }

    /**
     * TASK-871: tells the node that this phone's clock was set since the last
     * look. A node that is not running keeps the change for its start.
     */
    private suspend fun checkOwnClock() {
        runCatching { ownClock.check { nodeApi.ownClockSet(it) } }
            .onFailure { Timber.d(it, "own clock not told — told at the next start") }
    }

    /**
     * TASK-395: [BleRadioManager.start] gives up while Bluetooth is off, so
     * Bluetooth switched on after the node started left BLE dead until the
     * next transport restart. The radio of a running node follows the
     * adapter ([followBluetoothState]): ON spawns a fresh radio, OFF stops
     * and drops it; with the BLE transport off ([bleUrl] `null`) nothing
     * moves. Under [transportMutex], so a transport switch in flight does
     * not race it.
     */
    private suspend fun followBluetoothStateLocked(state: Int) = transportMutex.withLock {
        if (shuttingDown) return@withLock
        val url = bleUrl
        val next = followBluetoothState(state, bleRadio, url != null) { url?.let(::newBleRadio) }
        bleRadio = next.radio
        if (next.move != BleRadioMove.NONE) Timber.i("BLE: Bluetooth state %d — radio %s", state, next.move)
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
            if (reading != null) MinApp.from(this).setPowerStateAsync(reading)
            delay(POWER_PUSH_INTERVAL_MS)
        }
    }

    /** TASK-776: which road of each saved node worked last on each network. */
    private val roadMemory by lazy {
        val app = MinApp.from(this)
        NodeRoadMemory({ app.nodeRoads }, { app.nodeRoads = it })
    }

    /** TASK-776: the network the phone is on — its kind, and the key a road is remembered under. */
    private fun currentNetwork(): Pair<NetKind, String> {
        val cm = getSystemService(ConnectivityManager::class.java)
        val caps = runCatching { cm?.getNetworkCapabilities(cm.activeNetwork) }.getOrNull()
        val kind = when {
            caps == null -> NetKind.OTHER
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetKind.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetKind.CELL
            else -> NetKind.OTHER
        }
        val operator = if (kind == NetKind.CELL) {
            runCatching { getSystemService(TelephonyManager::class.java)?.networkOperator }.getOrNull()
        } else {
            null
        }
        return kind to networkKey(kind, operator)
    }

    /**
     * Saved node entries to the servers `start_combined` connects to, each
     * node's roads ordered for the network the phone is on (TASK-776). An
     * entry that no longer parses (corrupted prefs) is skipped, not fatal.
     */
    private fun tcpPeersOf(nodes: List<String>): List<TcpPeer> {
        val (kind, network) = currentNetwork()
        return nodes.mapNotNull { tcpPeerOf(it, kind, roadMemory.working(it, network)) }
    }

    /**
     * TASK-776: a TCP node came up — remember, for this network, which road
     * of each active node with more than one carries it.
     */
    private suspend fun rememberWorkingRoads() {
        val nodes = applied?.set?.tcpNodes ?: return
        val (_, network) = currentNetwork()
        for (entry in nodes) {
            if (nodeProfilesOf(entry).size < 2) continue
            val addr = nodeEndpointOf(entry) ?: continue
            val working = runCatching { nodeApi.tcpWorkingEndpoint(addr) }
                .onFailure { Timber.w(it, "tcpWorkingEndpoint failed") }
                .getOrNull() ?: continue
            roadMemory.remember(entry, network, working)
        }
    }

    /**
     * TASK-435: a network switch (Wi-Fi to mobile data and back) changes
     * whether relay over a TCP node is allowed, so it pushes a fresh reading
     * at once instead of waiting up to [POWER_PUSH_INTERVAL_MS] for the loop.
     * `onCapabilitiesChanged` also fires on signal strength and bandwidth,
     * every few seconds, so only a change of `metered` is pushed.
     */
    private fun registerNetworkChangePush() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = pushPowerNow()
            override fun onLost(network: Network) = pushPowerNow()
        }
        runCatching { cm.registerDefaultNetworkCallback(callback) }
            .onSuccess { networkCallback = callback }
            .onFailure { Timber.w(it, "registerDefaultNetworkCallback failed") }
    }

    private fun pushPowerNow() {
        runCatching { PowerStateReader.read(this) }
            .onFailure { Timber.w(it, "PowerStateReader.read failed (network change)") }
            .getOrNull()
            ?.takeIf { it.metered != lastPushedMetered }
            ?.let {
                lastPushedMetered = it.metered
                Timber.d("power state pushed on network change: metered=%s", it.metered)
                MinApp.from(this).setPowerStateAsync(it)
            }
    }

    /**
     * TASK-361: the node counters into the bug-report journal, once a
     * minute and only when they moved, so an idle phone does not fill it.
     * TASK-464: the same for the phone's state ([DiagState]), first at once:
     * the service start, a permission or battery exemption change and a
     * new journal each get a line.
     */
    private suspend fun diagMetricsLoop() {
        val gate = DiagLineGate()
        val stateGate = DiagLineGate()
        while (scope.isActive) {
            runCatching {
                val state = diagState()
                if (stateGate.pass(state.key, DiagJournal.generation())) state.note()
            }
            delay(DIAG_METRICS_INTERVAL_MS)
            val metrics = runCatching { MinApp.from(this).nodeApi.metrics() }.getOrNull()
            // TASK-875: "About" goes on counting from here after a restart.
            metrics?.let { runCatching { MinApp.from(this).counterTotals.take(Counters.of(it)) } }
            val line = metrics?.let(DiagJournal::metricsLine)
            if (line != null && gate.pass(line, DiagJournal.generation())) {
                runCatching { diagNote("I", "metrics", line) }
            }
        }
    }

    /** TASK-464: the state the journal's `state` line reports. */
    private fun diagState(): DiagState {
        val app = MinApp.from(this)
        return DiagState.of(
            wifi = app.wifiOn,
            ble = app.bleOn,
            tcp = if (app.tcpOn) app.activeNodes.size else 0,
            up = transportUp,
            radio = bleRadio != null,
            blocker = bleBlockerNow(this),
            batteryExempt = isBatteryExempt(this),
            links = peers.flow.value,
        )
    }

    /**
     * MSGR-NOTIFY: the "missed" notification loses a chat's lines once they
     * have served. TASK-576 (decided 2026-11-26, "as in Telegram"): a direct
     * chat's when that chat is on screen with the app in the foreground
     * ([AppContainer.openChat]), not on every return to the foreground; a
     * group's and a channel's on the return ([MissedSource.clearsOnForeground]).
     * Boundary: `binder` ≈ UI visibility (MainActivity.onStop nulls it).
     */
    private suspend fun observeForegroundClear() {
        var wasShown = false
        combine(AppContainer.binder, AppContainer.openChat) { b, chat -> (b != null) to chat }
            .collect { (shown, chat) ->
                val returned = shown && !wasShown
                wasShown = shown
                if (!shown) return@collect
                val gone = missed.forgetChats { MissedSource.clearsNow(it, returned, chat) }
                if (gone) postMissed(quiet = true)
                fileDone.clear(returned, chat)
            }
    }

    /**
     * The event-loop supervisor: on a terminal recvEvent failure (the node/link went down)
     * it tries an auto-reconnect with exponential backoff, otherwise it terminates.
     */
    private suspend fun superviseEvents() {
        while (scope.isActive && !shuttingDown) {
            val terminal = runEventLoop()
            if (shuttingDown || !scope.isActive || !terminal) return
            if (!reconnectWithBackoff()) {
                // TASK-428: the node is gone; the next opening of Min arms it again.
                if (!shuttingDown) transportUp = false
                return
            }
            // reconnect succeeded → re-enter runEventLoop.
        }
    }

    /** A blocked contact or (TASK-581) an open request: nothing is notified. */
    private fun isSilenced(hash: String): Boolean =
        contacts.isBlocked(hash) || AppContainer.requests.isRequest(hash)

    /**
     * TASK-581: the open requests from the store, once; a locked store is
     * asked again at the next message.
     */
    private fun loadRequests() {
        val identity = MinApp.from(this).activeIdentity ?: return
        AppContainer.requests.load { nodeApi.contactRequests(identity) }
    }

    /**
     * @return true — exit because of a terminal recvEvent failure (reconnect needed);
     *   false — a clean exit (shutdown / scope cancelled).
     */
    private suspend fun runEventLoop(): Boolean {
        while (scope.isActive) {
            // null = the node is not running / no events yet (idle-poll). A throw =
            // a terminal FFI failure (channel closed / panic).
            val ev = try {
                nodeApi.recvEvent()
            } catch (e: CancellationException) {
                // A clean scope cancellation (onDestroy/stop) — not a failure; rethrow.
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
            peers.onEvent(ev)
            // TASK-776: the road that carried a TCP node, remembered for this network.
            if (ev is NodeEvent.PeerConnected && ev.addr.startsWith("tcp://")) {
                scope.launch { rememberWorkingRoads() }
            }
            // TASK-581: a request for a conversation is quiet — no
            // notification, only the count on the Contacts tab.
            AppContainer.requests.onEvent(ev)
            // TASK-871: kept while no chat is open; the chats read it there.
            AppContainer.peerClocks.onEvent(ev)
            if (ev is NodeEvent.LxmfReceived) loadRequests()
            // TASK-619: a profile is sent once per change and Link — kept here
            // so it is not lost while no screen listens.
            if (ev is NodeEvent.ProfileReceived) keepPeerProfile(contacts, ev)
            // TASK-666: the count outlives a node restart and shows in Settings.
            if (ev is NodeEvent.RelayMeteredToday) {
                MinApp.from(this).noteRelayMeteredToday(ev.localDay.toLong(), ev.bytes.toLong())
            }
            // LxmfReceived / BackgroundMessageSpooled (FT-net4 bug-2/7: DEK
            // locked, the content will arrive on drain after unlock) — per sender;
            // TASK-182 item 13: a group message and a channel post — per chat, with
            // its own "Muted" label. TASK-736: with Min open too, unless the chat
            // is on screen ([MissedSource.notifiesNow]). Cleared by
            // observeForegroundClear.
            MissedSource.keyFor(ev, contacts::isMuted, ::isSilenced, chatMutes::isMuted)
                ?.takeIf { key ->
                    MissedSource.notifiesNow(
                        ev,
                        key,
                        shown = AppContainer.binder.value != null,
                        openChat = AppContainer.openChat.value,
                        unlockedAtMs = MinApp.from(this).dekUnlockedAtMs,
                    )
                }
                ?.let { notifyMissed(it, ev) }
            // TASK-505: a message erased "for everyone" leaves the notification too;
            // TASK-520: so does one its disappearing timer erased.
            MissedSource.deletedOf(ev)?.let { (key, ts) -> if (missed.forget(key, ts)) postMissed(quiet = true) }
            // TASK-527: a file pulled whole while Min is in the background is told;
            // TASK-749: with Min open too, unless its chat is on screen.
            fileDone.onEvent(ev, AppContainer.binder.value == null, AppContainer.openChat.value)
            updateNotification()
            eventFanout.emit(ev)
        }
        return false
    }

    /**
     * Backoff reconnect for the client scenario: `startClient(lastNodeAddress)`.
     * Gate = identity + last-addr + canRunNode present (TransportActions.connect goes
     * around onStartCommand, so we do not track the "mode" with a flag — an addr heuristic).
     * `AlreadyRunning` = the node is alive → resume without a repeated start (no-op).
     * Known limits: (a) it triggers ONLY on a terminal recvEvent throw
     * (an FFI catastrophe: channel closed/panic), NOT on an ordinary `PeerDisconnected`
     * while the node is alive — a reconnect on "the only peer dropped" is backlog (B);
     * (b) in listen/auto mode with a stale last-addr, the client-reconnect attempt
     * fails and gives up (no harm / data loss).
     * @return true — the node was brought up again (the loop can be re-entered); false — gave up.
     */
    private suspend fun reconnectWithBackoff(): Boolean {
        val app = MinApp.from(this)
        val identity = app.activeIdentity
        val addr = app.lastNodeAddress
        if (identity == null || addr == null || !app.canRunNode()) return false
        reconnecting = true
        // TASK-477: the node comes back as a TCP client only, not as the set it ran.
        applied = null
        nodeUrl = null
        // Reset peers: the link died, old entries are stale; after the reconnect
        // PeerConnected refills the set (otherwise the notif counter lies if
        // the new connection arrives from another addr — NAT / host change).
        peers.nodeDown()
        updateNotification()
        for (attempt in 1..MAX_RECONNECT) {
            if (shuttingDown || !scope.isActive) return false
            val backoffMs = backoffDelayMs(attempt)
            Timber.i("node lost; reconnect %d/%d in %dms", attempt, MAX_RECONNECT, backoffMs)
            delay(backoffMs)
            // the delay is not interrupted by the shuttingDown flag — we close the window "STOP
            // arrives during backoff → startClient already after stop()/stopSelf".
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
        if (startRefused) return START_NOT_STICKY
        val identity = MinApp.from(this).activeIdentity
        val revived = intent?.action != ACTION_STOP && stopGate.start()
        // TASK-464: a null intent is a sticky restart after a kill.
        Timber.i("MinService start %s id=%d flags=%d revived=%b identity=%b", startKind(intent), startId, flags, revived, identity != null)
        if (revived) revive()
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
                // Step 6 S4: BLE-only mode. startBle → "ble://<hex>".
                if (identity != null) {
                    scope.launchFfi("startBle") {
                        checkRollbackAnchor(identity)
                        spawnBleRadio(nodeApi.startBle(identity, ASPECT))
                    }
                }
            }
            ACTION_SET_TRANSPORT -> {
                // FT-net bug-2: independent Wi-Fi/BLE toggles. Any combination
                // → applyTransport (bare-stop + start of the target mode).
                // EXTRA_TCP_NODES — the saved entries (link or
                // host:port) the TCP client holds at once; empty = TCP off.
                // Each carries its own `id` (NET-RENDEZVOUS item 3), so the
                // fail-closed check goes to the node the link named.
                val tcpNodes = intent.getStringArrayExtra(EXTRA_TCP_NODES)
                    ?.filter { it.isNotBlank() }.orEmpty()
                val wifi = intent.getBooleanExtra(EXTRA_WIFI, false)
                val ble = intent.getBooleanExtra(EXTRA_BLE, false)
                val device = intent.getStringExtra(EXTRA_DEVICE)
                // FT-net4 bug-3 / ANDROID-TCP-CLIENT (additive): we persist the FULL
                // set of modes — it survives a process kill (reapply in the else branch on
                // a null intent). The modes are INDEPENDENT (combo in one node_loop via
                // start_combined): the VM sends the full combination each time, the service is
                // a stateless mirror. tcpOn = whether there are active nodes.
                // lastNodeAddress/lastNodeExpectIdHex keep the first active
                // node only for [reconnectWithBackoff]; they are written
                // together so a node without `id` never inherits another's.
                // TASK-579: Bluetooth has no stored state to write, it is always wanted.
                MinApp.from(this).let { app ->
                    app.wifiOn = wifi
                    app.tcpOn = tcpNodes.isNotEmpty()
                    app.activeNodes = tcpNodes
                    tcpNodes.firstOrNull()?.let { first ->
                        app.lastNodeAddress = nodeEndpointOf(first)
                        app.lastNodeExpectIdHex = nodeExpectIdOf(first)
                    }
                }
                if (identity != null) {
                    val ticket = transportOrder.take()
                    scope.launchFfi("setTransport") {
                        applyTransportReportingFailure(identity, wifi, ble, device, tcpNodes, ticket)
                    }
                }
            }
            ACTION_STOP -> stopNode(startId)
            else -> {
                // FT-net4 bug-3: null intent = START_STICKY restart after a kill,
                // plus the usual actionless startNodeService (cold-start/onboarding).
                // We re-arm the last persisted set of transports; the guard
                // [transportArmed] stops duplicate entries (several actionless
                // intents in a row); applyTransport itself is idempotent.
                val app = MinApp.from(this)
                val wifi = app.wifiOn
                val ble = app.bleOn
                // ANDROID-TCP-CLIENT (additive): we re-arm the WHOLE persisted
                // set at once (TCP + wifi + ble in one node_loop), not choosing one.
                // NET-RENDEZVOUS item 3: entries carry their `id`, so the
                // reapply after a service restart runs the same fail-closed check.
                val tcpNodes = if (app.tcpOn) app.activeNodes else emptyList()
                val wanted = wifi || ble || tcpNodes.isNotEmpty()
                if (!wanted || identity == null || transportArmed || transportUp) {
                    // TASK-464: why an actionless start brought nothing up.
                    Timber.i("transport reapply skipped wanted=%b identity=%b armed=%b up=%b", wanted, identity != null, transportArmed, transportUp)
                    // TASK-500: nothing starts here, so a process restarted in the
                    // background locks the key now; a start in flight locks after itself.
                    if (!transportArmed && !app.inForeground) app.dekHold.lockOrDefer()
                }
                if (wanted && identity != null && !transportArmed && !transportUp) {
                    transportArmed = true
                    val ticket = transportOrder.take()
                    // applyTransport itself turns off the Wi-Fi half when device==null and
                    // brings up the others; an empty set never gets there (guard above).
                    scope.launchFfi("reapplyTransport") {
                        try {
                            // TASK-641 14d: the interface lookup is a blocking syscall,
                            // so it runs here on IO, not in onStartCommand on the main thread.
                            val device = if (wifi) pickWifiInterface() else null
                            if (wifi && device == null) {
                                Timber.w("transport reapply: wifi without interface — skipping the Wi-Fi half")
                            }
                            // TASK-500: a process restarted in the background (START_STICKY,
                            // the NFC card service) gets no ON_STOP; the start needs the
                            // key, so the key locks once it is over.
                            lockedAfterBackgroundStart({ app.inForeground }, app.dekHold) {
                                applyTransportReportingFailure(identity, wifi, ble, device, tcpNodes, ticket)
                            }
                        } finally {
                            transportArmed = false
                        }
                    }
                }
            }
        }
        return START_STICKY
    }

    /**
     * The node stops until Min is opened again. TASK-428 (decision
     * 2026-10-20): "Stop" holds until Min is opened — a process start without
     * the UI (an NFC reader binding the card service) does not bring the node
     * up. TASK-585: the spent `dataSync` limit stops the same way.
     */
    private fun stopNode(startId: Int) {
        MinApp.from(this).nodeStoppedByUser = true
        stopGate.stop()
        peers.nodeDown()
        // Single teardown: wait for shutdown(), then remove the foreground and
        // stopSelf — without a race of async-stop vs onDestroy scope.cancel().
        // A start that came meanwhile cancels the tail ([StopGate]);
        // `stopSelf(startId)` leaves the service up for a later start.
        stopJob = scope.launch {
            shutdown()
            withContext(Dispatchers.Main) {
                if (stopGate.finishStop()) {
                    ServiceCompat.stopForeground(
                        this@MinService,
                        ServiceCompat.STOP_FOREGROUND_REMOVE,
                    )
                    stopSelf(startId)
                }
            }
        }
    }

    /**
     * TASK-585: Android 15 ran out the daily `dataSync` limit (the internet
     * alone; a radio runs as `connectedDevice`, [foregroundTypeFor]). The
     * system kills a service still in the foreground a few seconds later, so
     * the foreground goes at once, before the node's own teardown.
     */
    override fun onTimeout(startId: Int, fgsType: Int) {
        Timber.w("FGS time limit ran out type=%d — stopping", fgsType)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        postBackgroundLimitNotice(this)
        stopNode(startId)
    }

    /** TASK-585: the type for the transports persisted, before they are applied. */
    private fun persistedForegroundType(): Int {
        val app = MinApp.from(this)
        return foregroundTypeFor(ble = app.bleOn, wifi = app.wifiOn)
    }

    override fun onBind(intent: Intent?): IBinder =
        MinBinder(nodeApi, events, transportErrors, peers.flow, peers.nodeDowns, eventFanout.lost, peers::told, this)

    /**
     * TASK-428: bring back an instance whose node "Stop" shut down — Min was
     * on screen, so the binding kept it alive. Main thread. The notification
     * comes back at once (the start may be a `startForegroundService`); the
     * event loop restarts once the stop has finished.
     */
    private fun revive() {
        val stop = stopJob
        val events = eventsJob
        reviveJob = scope.launch {
            stop?.join()
            events?.cancelAndJoin()
            shuttingDown = false
            eventsJob = scope.launch { superviseEvents() }
        }
        val idle = notice()
        ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(idle), persistedForegroundType())
        synchronized(this) { shownNotice = idle }
    }

    override fun onDestroy() {
        // onDestroy on the main thread with an ANR budget of ~5s. Best-effort graceful stop
        // with a hard timeout << budget (not an unbounded runBlocking). On ACTION_STOP
        // shutdown() has already run — shuttingDown makes this a no-op. nodeApi is app-scoped
        // (decision A) — NOT destroy().
        Timber.i("MinService destroyed transport_up=%b", transportUp)
        runBlocking { withTimeoutOrNull(2_500) { shutdown() } }
        networkCallback?.let { cb ->
            runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        runCatching { unregisterReceiver(bluetoothState) }
        runCatching { unregisterReceiver(clockSet) }
        scope.cancel()
        super.onDestroy()
    }

    /**
     * MSGR-NOTIFY N3/N2: incoming LXMF. TASK-736: also with the app in the
     * foreground, for a chat that is not on screen ([MissedSource.notifiesNow]);
     * the open chat shows the message itself. `notify()` with a revoked
     * POST_NOTIFICATIONS (Android 13+) is a silent no-op (we do not crash; a log for
     * diagnostics). N2: one sender → tap deep-links straight into its chat
     * (intent-extra → nav-arg), several → the app.
     *
     * TASK-428: what the notification says is the "Notifications" level
     * ([NotificationContent], default "New message" only); with the app lock
     * on it says nothing, whatever the level ([MissedNotificationText]).
     * TASK-674: the text of a message is not kept for a notification at all —
     * only who wrote and when, so a later delete can find it.
     */
    private fun notifyMissed(missedKey: String, event: NodeEvent) {
        // MSGR-BLOCK (mute-only): the message is accepted by the normal path
        // (event-loop → NodeViewModel reduce), but a missed notification from
        // a muted sender (TASK-182 item 13: or chat) is suppressed
        // already in [MissedSource.keyFor] — it does not get here, so we do NOT record it.
        missed.record(missedKey, MissedSource.timestampOf(event))
        postMissed()
    }

    /**
     * Post the missed-messages notification from [missed] as it is now; with
     * nothing left in it (TASK-505: the last one was erased), take it down.
     * [quiet] (TASK-505: a delete) rewrites only a notification still shown,
     * without a second alert.
     */
    private fun postMissed(quiet: Boolean = false) {
        val manager = getSystemService(NotificationManager::class.java)
        if (quiet && manager.activeNotifications.none { it.id == MSGR_NOTIF_ID }) return
        val lockOn = appLock.isEnabled()
        val level = MinApp.from(this).notificationContent
        // N2 atomicity: the summary and the lines come from ONE snapshot.
        val chats = missed.snapshot()
        if (chats.isEmpty()) {
            manager.cancel(MSGR_NOTIF_ID)
            return
        }
        Timber.i(
            "notification: missed=%d from %d chat(s), level=%s, lock=%b",
            chats.sumOf { it.count },
            chats.size,
            level,
            lockOn,
        )
        // MSGR-NOTIFY N2: one sender → deep-link straight into its chat
        // (intent-extra → nav-arg in MainActivity); several → open the
        // app (chat list) — a summary notification has no single "the" chat.
        // FLAG_UPDATE_CURRENT is required: extras are not part of filterEquals
        // → without it a repeat notification from another sender reuses a stale
        // PendingIntent. SINGLE_TOP → onNewIntent on a warm app.
        val tapIntent = Intent(this, MainActivity::class.java).addFlags(
            Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP,
        )
        // TASK-182 item 13: the deep-link goes only to a 1:1 chat; a group or
        // a channel opens the app (their nav-arg is different). The lock gate
        // intercepts the tap and asks for the PIN before the chat is shown.
        // TASK-266: the id alone; the activity names the chat itself.
        // TASK-565: a group's notification opens the group.
        MissedSource.tapExtra(chats.singleOrNull()?.key)?.let { (extra, id) -> tapIntent.putExtra(extra, id) }
        val tap = PendingIntent.getActivity(
            this,
            0,
            tapIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val texts = MissedNotificationText.render(this, level, lockOn, chats, ::missedName)
        // TASK-428: channel, group and lock-screen visibility live in
        // [MinNotifications] (MSGR-NOTIFY N2's VISIBILITY_PRIVATE is kept there).
        val builder = MinNotifications.messagesBuilder(this)
            .setContentTitle(texts.title)
            .setContentText(texts.text)
            .setContentIntent(tap)
            .setOnlyAlertOnce(quiet)
        if (texts.lines.isNotEmpty()) {
            val style = NotificationCompat.InboxStyle().setSummaryText(texts.text)
            texts.lines.forEach(style::addLine)
            builder.setStyle(style)
        }
        manager.notify(MSGR_NOTIF_ID, builder.build())
    }

    /** Line name for a [MissedTracker] key ([MissedSource.nameOf]). */
    private fun missedName(key: String): String =
        MissedSource.nameOf(key, contacts, groups::nameFor, ::channelName)

    /** Channel names live in the node store, not in prefs; a miss falls back. */
    private fun channelName(rosterIdHex: String): String? {
        val identity = MinApp.from(this).activeIdentity ?: return null
        return runCatching { nodeApi.rosterList(identity) }
            .getOrNull()
            ?.firstOrNull { it.rosterIdHex.equals(rosterIdHex, ignoreCase = true) }
            ?.name
    }

    /**
     * The notification as it should read now — the title, one status line
     * and what a tap does. TASK-805 (decided 2026-12-16): no Wi-Fi or Bluetooth
     * button; what stops the BLE radio is named in the line, and the tap
     * removes it.
     */
    private fun notice(): ServiceNotice {
        val blocker = bleBlockerNow(this)
        return ServiceNotice(
            getString(R.string.svc_notif_title),
            serviceNoticeLine(this, reconnecting, peers.flow.value, blocker),
            shadeTap(blocker),
        )
    }

    @Synchronized
    private fun updateNotification() {
        val notice = notice()
        if (notice == shownNotice) return
        shownNotice = notice
        getSystemService(NotificationManager::class.java)
            .notify(NOTIF_ID, buildNotification(notice))
    }

    /**
     * PROD-ANDROID-FGS: bring the FGS type in line with the active work
     * ([foregroundTypeFor], TASK-585: a local radio is `connectedDevice`
     * alone, the internet alone is `dataSync`). A repeated `startForeground`
     * = a legal update of the type without re-creating the notification.
     */
    private fun updateForegroundType(ble: Boolean, wifi: Boolean) {
        val type = foregroundTypeFor(ble = ble, wifi = wifi)
        val notice = notice()
        runCatching {
            ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(notice), type)
        }.onSuccess { synchronized(this) { shownNotice = notice } }
            .onFailure { Timber.w(it, "startForeground FGS-type update failed") }
    }

    private fun buildNotification(notice: ServiceNotice): Notification {
        val stopIntent = PendingIntent.getService(
            this,
            0,
            Intent(this, MinService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        // TASK-428: never on the lock screen and never grouped with the
        // messages ([MinNotifications]).
        val builder = MinNotifications.serviceBuilder(this)
            .setContentTitle(notice.title)
            .setContentText(notice.text)
            // TASK-805: the tap on the notification opens Min or removes the blocker its line names.
            .setContentIntent(shadeTapIntent(notice.tap))
        // TASK-456: "Stop" as an icon button (decided 2026-10-25: text actions got
        // cut short). An action's icon is not drawn since Android 7, so the row
        // is a custom view, and since Android 12 a custom view must sit in the
        // decorated style.
        return builder
            .setStyle(NotificationCompat.DecoratedCustomViewStyle())
            .setCustomContentView(shadeViews(this, R.layout.notif_service, notice, stopIntent))
            .setCustomBigContentView(shadeViews(this, R.layout.notif_service_big, notice, stopIntent))
            .build()
    }

    /**
     * TASK-805: a tap on the notification opens Min; a blocker is removed
     * where the Nearby pill removes it ([shadeFixIntent]).
     */
    private fun shadeTapIntent(tap: ShadeTap): PendingIntent = when (tap) {
        ShadeTap.OpenMin -> PendingIntent.getActivity(
            this,
            SHADE_OPEN_REQUEST,
            shadeOpenIntent(this),
            PendingIntent.FLAG_IMMUTABLE,
        )
        // CANCEL_CURRENT: UPDATE_CURRENT would swap only the extras and keep
        // the launch flags of a record left from an older build (seen on the
        // emulator after a reinstall).
        is ShadeTap.FixBle -> PendingIntent.getActivity(
            this,
            SHADE_FIX_REQUEST,
            shadeFixIntent(this, tap.blocker),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
        )
    }

    companion object {
        private const val MAX_RECONNECT = 5
        private const val MAX_BACKOFF_MS = 60_000L

        /** Exponential backoff with a cap: attempt 1→1s, 2→2s … cap 60s. */
        internal fun backoffDelayMs(attempt: Int): Long =
            minOf(1000L shl (attempt - 1), MAX_BACKOFF_MS)
        private const val NOTIF_ID = 1

        /** TASK-464: the most a transport start waits for the journal to open. */
        private const val JOURNAL_WAIT_MS = 3_000L

        /** TASK-464: what started the service, as a journal label. */
        internal enum class StartKind { STICKY_RESTART, LISTEN, CLIENT, BLE, SET_TRANSPORT, STOP, REAPPLY }

        internal fun startKind(intent: Intent?): StartKind = when (intent?.action) {
            null -> if (intent == null) StartKind.STICKY_RESTART else StartKind.REAPPLY
            ACTION_START_LISTEN -> StartKind.LISTEN
            ACTION_START_CLIENT -> StartKind.CLIENT
            ACTION_START_BLE -> StartKind.BLE
            ACTION_SET_TRANSPORT -> StartKind.SET_TRANSPORT
            ACTION_STOP -> StartKind.STOP
            else -> StartKind.REAPPLY
        }
        private const val MSGR_NOTIF_ID = 2
        private const val FILE_NOTIF_ID = 3
        private const val ASPECT = "delivery"
        private const val DEFAULT_LISTEN = "0.0.0.0:4242"
        const val ACTION_START_LISTEN = "org.min.android.START_LISTEN"
        const val ACTION_START_CLIENT = "org.min.android.START_CLIENT"
        const val ACTION_START_BLE = "org.min.android.START_BLE"
        // FT-net bug-2: independent transport toggles (off/wifi/ble/both).
        const val ACTION_SET_TRANSPORT = "org.min.android.SET_TRANSPORT"
        const val ACTION_STOP = "org.min.android.STOP"

        // TASK-456: a Wi-Fi / Bluetooth button of this service's notification.
        private const val SHADE_OPEN_REQUEST = 1
        private const val SHADE_FIX_REQUEST = 3
        const val EXTRA_ADDR = "addr"
        const val EXTRA_DEVICE = "device"
        const val EXTRA_WIFI = "wifi"
        const val EXTRA_BLE = "ble"

        // String[] of saved node entries (`min://node?…` link or
        // legacy host:port) the TCP client holds at once. Each link's `id=`
        // drives the fail-closed check of its own node (`start_combined`).
        const val EXTRA_TCP_NODES = "tcp_nodes"

        // MSGR-NOTIFY N2: single-sender deep-link → a specific chat.
        const val EXTRA_OPEN_CHAT_HASH = "open_chat_hash"

        /** TASK-565: the group a notification tap opens. */
        const val EXTRA_OPEN_GROUP_ID = "open_group_id"

        // GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND: how many events we keep
        // while there is no subscriber. Matches extraBufferCapacity of the live stream —
        // there is no reason for a second threshold.
        internal const val EVENT_BACKLOG_CAPACITY = 256

        // NET-RENDEZVOUS item 3: the same parking class as EVENT_BACKLOG_CAPACITY,
        // but orders of magnitude rarer — one connect = at most one refusal; 8 s of margin.
        internal const val TRANSPORT_ERROR_BACKLOG_CAPACITY = 8

        // `TRANSPORT-BATTERY-AWARE`: the period of the PowerState re-push. An engineering
        // default (not a measurement) — a comfortable margin under
        // `min_node::config::DEFAULT_POWER_STALE_AFTER_MINS` (5 minutes) on the
        // Rust side; the constant's name matches the comment there.
        internal const val POWER_PUSH_INTERVAL_MS = 2 * 60_000L

        // TASK-361: the period of the metrics line in the bug-report journal.
        internal const val DIAG_METRICS_INTERVAL_MS = 60_000L
    }
}

/**
 * Fan-out of node events with parking while there are no subscribers.
 *
 * `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND` (the Kotlin half): the group's members
 * in the UI are built only from events (`GroupMemberAdded`/`GroupMemberRemoved` →
 * [org.min.android.group.GroupReducer] → `GroupStore`), and `MainActivity.onStop`
 * drops the binder, and the flow is left with no subscriber at all. With `replay = 0`
 * the `SharedFlow` drops emits silently at that moment (a measurement:
 * `EventFanoutTest.rawSharedFlowWithoutSubscriberLosesEverything` — 3 emits,
 * 0 delivered). Parking holds them until a subscriber returns.
 *
 * The order in [emit] is "park first, then drain", not "check the
 * subscriber → emit": a subscriber that appears between the check and `emit`
 * takes the event through its [onSubscription], so there is no loss in the race.
 *
 * The queue is bounded by [backlogCapacity] with eviction of the OLDEST item:
 * unbounded parking in the FGS means growth over a day in the background. How many were dropped
 * is counted by [dropped]: a silent zero is indistinguishable from "nothing was lost".
 * TASK-508 (2): the oldest [expendable] item goes first, and the oldest of all only
 * when none is parked, so announces from the network do not evict a message or its edit.
 *
 * An event with the key [coalesceKey] replaces the parked one with the same key and
 * goes to the end (TASK-241): so a flow that a peer sends without end holds
 * one slot instead of evicting someone else's.
 *
 * The Rust half of the finding (overflow of `EVENTS_BUFFER` in
 * `min-node/src/node/event_sink.rs`) and the absence of an authoritative snapshot
 * of membership in the FFI are NOT closed by this — see the backlog line.
 */
internal class EventFanout<T>(
    private val backlogCapacity: Int,
    private val coalesceKey: (T) -> Any? = { null },
    private val expendable: (T) -> Boolean = { false },
) {

    // The live buffer and the parking are about the same thing — "how many events we keep",
    // so one threshold, not a literal next to the constant.
    private val shared = MutableSharedFlow<T>(replay = 0, extraBufferCapacity = backlogCapacity)
    private val parkedLock = Mutex()
    private val parked = ArrayDeque<T>()

    /** How many events were evicted by parking overflow. */
    @Volatile
    var dropped: Int = 0
        private set

    private val lostCount = MutableStateFlow(0)

    /**
     * TASK-536: how many evicted events were not [expendable] — an event about
     * content no later event repeats. The live model reads the history again
     * when this moves, instead of keeping a list the lost event would have changed.
     */
    val lost: StateFlow<Int> = lostCount.asStateFlow()

    /** The stream for subscribers: on subscription it first hands out the parking. */
    val flow: SharedFlow<T> = shared.onSubscription {
        takeParked().forEach { emit(it) }
    }

    /** Publish an event: park it, then drain it if anyone is there. */
    suspend fun emit(event: T) {
        parkedLock.withLock {
            coalesceKey(event)?.let { key -> parked.removeAll { coalesceKey(it) == key } }
            if (parked.size >= backlogCapacity) {
                val spare = parked.indexOfFirst(expendable)
                if (spare < 0) lostCount.value++
                parked.removeAt(spare.coerceAtLeast(0))
                dropped++
            }
            parked.addLast(event)
        }
        if (shared.subscriptionCount.value > 0) {
            takeParked().forEach { shared.emit(it) }
        }
    }

    /** The number of events waiting for a subscriber (diagnostics and tests). */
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
 * per peer, an invite question per sender (`superseded` is cumulative), a
 * pair bug-report request (TASK-361) once for all — the UI holds one.
 */
internal fun parkingKeyOf(event: NodeEvent): Any? = when (event) {
    is NodeEvent.ScreenPolicyReceived -> NodeEvent.ScreenPolicyReceived::class to event.peerHashHex
    is NodeEvent.GroupInviteOffered -> NodeEvent.GroupInviteOffered::class to event.senderHex
    is NodeEvent.DiagPairRequested -> NodeEvent.DiagPairRequested::class
    else -> null
}

/**
 * TASK-508 (2): the node events the parking gives up first when it is full.
 * Each is repeated or superseded by the next of its kind: a node announces
 * again, typing and progress are redrawn. The rest change what the UI shows
 * and nothing tells it again: a message, its edit, deletion, reaction and ✓✓
 * are applied to the live list, and the history is not read again.
 */
internal fun expendableWhenParked(event: NodeEvent): Boolean = when (event) {
    is NodeEvent.AnnounceReceived,
    is NodeEvent.PropagationNodeAnnounced,
    is NodeEvent.TypingReceived,
    is NodeEvent.ResourceSendProgress,
    is NodeEvent.ResourceReceiveProgress,
    is NodeEvent.FilePeerProgress,
    is NodeEvent.RelayMeteredToday,
    -> true
    else -> false
}

/**
 * TASK-517: the saved entries whose servers `start_combined` refused ([refusedPeers]).
 * Compared without the order of the roads (TASK-776), which follows the network.
 */
private fun refusedNodes(nodes: List<String>, refusedPeers: List<TcpPeer>): List<String> {
    fun TcpPeer.road() = copy(tryOrder = emptyList())
    val refused = refusedPeers.map { it.road() }
    return nodes.filter { tcpPeerOf(it)?.road() in refused }
}
