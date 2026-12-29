// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import android.os.SystemClock
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.min.android.diag.PseudonymHex
import org.min.android.identity.AddressWidth
import timber.log.Timber
import uniffi.min_ffi.NodeApi

/**
 * Step 6 S4 — Kotlin BLE radio. Clean-room, following the protocol of
 * `torlando-tech/ble-reticulum` (MIT). Every node = **central**
 * (scan + GATT client) AND **peripheral** (advertise + GATT server)
 * at the same time. When `!isMultipleAdvertisementSupported()` holds, the node uses a
 * central-only fallback (D3).
 *
 * Carrier seam (D1): Rust owns fragmentation.
 * Kotlin is a "dumb radio": raw GATT chunks go to [NodeApi.ingestBleChunk];
 * outgoing traffic is pulled by long-poll on [NodeApi.recvBleOutbound] and written over
 * GATT. A peer is keyed by an **identity hash** of width `AddressWidth.BYTES`
 * (= Rust `ADDRESS_LEN`, today 24 bytes; D2, NOT a MAC) —
 * MAC/RPA rotation is handled here and does not leak into Rust.
 *
 * Honest boundary: runtime BLE behaviour (the real radio) = S6
 * (≥2 physical devices; the emulator has no BLE radio). This layer is
 * compile/lint-verifiable; the protocol was transcribed from an MIT-licensed source.
 */
class BleRadioManager(
    private val context: Context,
    private val nodeApi: NodeApi,
    private val scope: CoroutineScope,
    /** S5/D7 battery profile: "aggressive"|"balanced"|"saver"
     *  (from Rust `[ble] power_mode` via `nodeApi.blePowerMode()`). */
    private val powerMode: String = "balanced",
) : BleRadioSwitch {
    /** SEC-BLE: challenge/response FSM (extracted for unit-testability). */
    private val auth: BleChallengeStateMachine = BleChallengeStateMachine(
        // `BLE-IDENTITY-CHAR-WORLD-READABLE` leg (b): a one-off pair per
        // connection, generated and signed inside ONE FFI call —
        // the private key never leaves and does not outlive the call.
        ephemeralSign = { nonce -> uniffi.min_ffi.bleEphemeralSign(nonce) },
        verifyCallback = { peerEd, peerX, nonce, sig ->
            uniffi.min_ffi.identityVerifyBleAuth(peerEd, peerX, nonce, sig)
        },
        // TASK-461: a challenge before the central's RX label keys the connection by the
        // label this side serves on the Identity char — the key the label would bring.
        peripheralLabel = { addr -> linkLabel(addr, ::mintLinkLabel, serverLabelByAddr) },
    )
    /** Scan mode per battery profile (D7 mapping). */
    private fun scanMode(): Int = when (powerMode) {
        "aggressive" -> ScanSettings.SCAN_MODE_LOW_LATENCY
        "saver" -> ScanSettings.SCAN_MODE_LOW_POWER
        else -> ScanSettings.SCAN_MODE_BALANCED
    }

    /** Advertise mode per battery profile (D7 mapping). */
    private fun advertiseMode(): Int = when (powerMode) {
        "aggressive" -> AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY
        "saver" -> AdvertiseSettings.ADVERTISE_MODE_LOW_POWER
        else -> AdvertiseSettings.ADVERTISE_MODE_BALANCED
    }
    private val btManager: BluetoothManager? =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? = btManager?.adapter

    private var scanner: BluetoothLeScanner? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var gattServer: BluetoothGattServer? = null
    private var outboundJob: Job? = null

    /** TASK-893: what the radio received, in order, on its way to the core. */
    @Volatile
    private var inbound: BleInboundPipe? = null

    // identity hash (hex) → active connection / context.
    private val centralGatts = ConcurrentHashMap<String, BluetoothGatt>()
    /** TASK-494: when each central link (label hex) last delivered data, or was claimed. */
    private val centralLastInbound = ConcurrentHashMap<String, Long>()

    /** TASK-862: peer label (hex) → when its Min last answered [askQuietLinks]. */
    private val centralLastAlive = ConcurrentHashMap<String, Long>()

    /** TASK-894: when data last took the question with it ([askBesideData]), same key. */
    private val centralLastAsked = ConcurrentHashMap<String, Long>()
    private var aliveJob: Job? = null
    private val centralTx = ConcurrentHashMap<String, BluetoothGattCharacteristic>()
    private val centralMtu = ConcurrentHashMap<String, Int>()
    // peripheral side: device address → peer identity (after handshake).
    private val serverPeerByAddr = ConcurrentHashMap<String, ByteArray>()
    private val serverDeviceById = ConcurrentHashMap<String, BluetoothDevice>()
    private val serverSubscribed = ConcurrentHashMap<String, Boolean>()
    /** SEC-BLE: subscription to AUTH_RESPONSE NOTIFY (separate from TX). */
    private val serverAuthRespSubscribed = ConcurrentHashMap<String, Boolean>()
    /**
     * `BLE-IDENTITY-CHAR-WORLD-READABLE`: a one-off label for this connection
     * (device address, NOT identity hash) — see [linkLabel]. Kept separate for the
     * peripheral and central roles: for the same remote device these are two independent
     * GATT connections (we are the peripheral for its central and the central for its peripheral),
     * so the labels must not coincide.
     */
    private val serverLabelByAddr = ConcurrentHashMap<String, ByteArray>()
    private val centralLabelByAddr = ConcurrentHashMap<String, ByteArray>()
    // Addresses we have already initiated a connect to (central). Dedup + a cap on
    // simultaneous links; there is no MAC arbitration here any more — see
    // `BLE-MAC-ARBITRATION-DEAD` in `scanCallback`.
    private val dialing = ConcurrentHashMap<String, Boolean>()

    /**
     * TASK-461: one GATT operation in flight per connection ([GattOpQueue]), by device
     * address. A queue is born with the handshake of its connection and closed by the
     * disconnect; the outbound pump only uses one that exists.
     */
    private val centralQueues = ConcurrentHashMap<String, GattOpQueue>()
    private val serverQueues = ConcurrentHashMap<String, GattOpQueue>()

    /** TASK-461 review: centrals the core was told about ([announceIfDue]), by address. */
    private val serverAnnounced: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** TASK-461 review: the wait for a central's proof after our AUTH_RESPONSE, by address. */
    private val serverProofTimeouts = ConcurrentHashMap<String, Job>()

    /** TASK-887: connections left by the process before this one, until they speak. */
    private val inheritedLinks = InheritedLinks(INHERITED_WINDOW_MS)

    /** TASK-887: connections let go of and not over yet; the neighbour is dialled after. */
    private val lingeringLinks = LingeringLinks(LINGERING_LINK_CAP_MS)

    /** TASK-461 review: RX writes dropped before auth, by address — logged once, counted. */
    private val serverPreAuthDrops = ConcurrentHashMap<String, Int>()

    /** TASK-461 review: links whose "TX not subscribed" drop is already in the log. */
    private val serverTxDropLogged: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** TASK-461 review: central links whose pre-claim TX drop is already in the log. */
    private val centralPreClaimDropLogged: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** TASK-472: held central links, against a second connection from the same central. */
    private val heldLinks = HeldCentralLinks(HELD_LINK_QUIET_MS)

    /** TASK-635: central connections already reported up, against a second `STATE_CONNECTED`. */
    private val centralConnects = CentralConnects()

    /** TASK-832: central links (address) whose GATT cache was refreshed after a miss. */
    private val refreshedLinks: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** TASK-894: Identity reads the peer has not answered yet. */
    private val identityReads = ReadDeadlines(scope, IDENTITY_ANSWER_MS)

    /** TASK-901: central connections whose handshake has not ended yet. */
    private val centralHandshakes = ReadDeadlines(scope, CENTRAL_HANDSHAKE_MS)

    /** TASK-832: when each central link's discovery was asked for, for the miss line. */
    private val discoveryAskedAt = ConcurrentHashMap<String, Long>()

    /**
     * TASK-832: whether this start's scan reported a Min peer yet. The Redmi
     * of the 2026-12-18 run never dialled in 37 minutes, and nothing told a
     * scan that sees no one from one whose results are all skipped.
     */
    private val scanSeenPeer = java.util.concurrent.atomic.AtomicBoolean(false)

    /** TASK-832: dials paused to peers whose service was missing. */
    private val missingService = MissingServiceBackoff(MISSING_SERVICE_BASE_MS, MISSING_SERVICE_CAP_MS)

    /** TASK-867: peers whose last dials ended short of a finished handshake. */
    private val failedHandshakes = MissingServiceBackoff(FAILED_HANDSHAKE_BASE_MS, FAILED_HANDSHAKE_CAP_MS)

    /**
     * TASK-887: peers whose last dials the radio failed before any connection. On a
     * Pixel 6a about every fifth dial ends so within a second (status 147, 50 of 225),
     * at any distance from the last link; nothing is wrong with the peer, so the next
     * try comes at once and only a row of them slows down.
     */
    private val unreachedDials = MissingServiceBackoff(UNREACHED_DIAL_BASE_MS, FAILED_HANDSHAKE_CAP_MS)

    /** TASK-867: the core being told that a peer left, for the next `blePeerConnected` of its label. */
    private val serverDownReports = ConcurrentHashMap<String, Job>()

    /** TASK-473: the GATT clients opened and not closed, finished handshake or not. */
    @SuppressLint("MissingPermission") // OpenGatts catches what close throws.
    private val openGatts = OpenGatts<BluetoothGatt> { it.close() }

    @Volatile
    private var started = false

    /** TASK-579: the radio came up; `false` after a start that gave up or a stop. */
    val isStarted: Boolean get() = started

    /** `true` if the runtime permissions BLE needs are held ([blePermissions]). */
    private fun hasBlePerms(): Boolean = missingBlePermissions(context).isEmpty()

    /**
     * Bring up the radio. Idempotent. `BLE-IDENTITY-CHAR-WORLD-READABLE`: the radio
     * no longer accepts or stores the node's real identity hash — over
     * GATT only one-off connection labels travel ([linkLabel]).
     * With no adapter, no permissions, or BT off: log + no-op (no crash);
     * the UI layer is responsible for requesting permissions / enabling BT.
     */
    @SuppressLint("MissingPermission") // hasBlePerms() gates every path.
    override fun start() {
        if (started) return
        BleRadioHealth.started()
        val ad = adapter
        if (ad == null || !ad.isEnabled) {
            Timber.w("BLE: adapter unavailable/disabled — radio not started")
            return
        }
        if (!hasBlePerms()) {
            Timber.w("BLE: no runtime permissions (SCAN/ADVERTISE/CONNECT) — radio not started")
            return
        }
        started = true
        openGatts.begin()
        inbound = BleInboundPipe(scope) { peer, chunk -> nodeApi.ingestBleChunk(peer, chunk) }

        // TASK-306: a step that throws (a permission revoked between the
        // check and the call) is rolled back by `stop()`, so the next
        // `start()` runs again instead of returning on a dead radio.
        val up = startOrRollBack(
            steps = {
                startGattServerAndAdvertise(ad)
                startScan(ad)
                startOutboundPump()
                askQuietLinks()
            },
            rollBack = ::stop,
        )
        if (up) {
            Timber.i("BLE radio started")
        } else {
            Timber.w("BLE: radio start failed — rolled back")
            BleRadioHealth.refused()
        }
    }

    /** Full teardown. Idempotent. */
    @SuppressLint("MissingPermission")
    override fun stop() {
        if (!started) return
        started = false
        outboundJob?.cancel()
        outboundJob = null
        inbound?.close()
        inbound = null
        aliveJob?.cancel()
        aliveJob = null
        runCatching { scanner?.stopScan(scanCallback) }
        runCatching { advertiser?.stopAdvertising(advCallback) }
        // First, so that no handshake ends after the peers to report are taken.
        openGatts.closeAll()
        // TASK-473: the node may outlive the radio (Bluetooth off in the system), and a
        // closed GATT sends no disconnect, so the core is told here, once per peer.
        val down = takePeersDownOnStop(serverAnnounced, serverPeerByAddr, centralGatts)
        down.forEach { peer ->
            scope.launch {
                runCatching { nodeApi.blePeerDisconnected(peer) }
                    .onFailure { Timber.w(it, "BLE: blePeerDisconnected on stop failed") }
            }
        }
        centralGatts.clear()
        centralLastInbound.clear()
        centralLastAlive.clear()
        centralLastAsked.clear()
        centralTx.clear()
        centralMtu.clear()
        centralLabelByAddr.clear()
        runCatching { gattServer?.close() }
        gattServer = null
        serverLabelByAddr.clear()
        serverPeerByAddr.clear()
        serverDeviceById.clear()
        serverSubscribed.clear()
        serverAuthRespSubscribed.clear()
        serverMtu.clear()
        pendingMtu.clear()
        dialing.clear()
        centralConnects.clear()
        refreshedLinks.clear()
        identityReads.clear()
        centralHandshakes.clear()
        discoveryAskedAt.clear()
        missingService.clear()
        failedHandshakes.clear()
        unreachedDials.clear()
        serverDownReports.clear()
        scanSeenPeer.set(false)
        pendingChallengeNonce.clear()
        pendingPeerId.clear()
        centralQueues.values.forEach { it.close() }
        centralQueues.clear()
        serverQueues.values.forEach { it.close() }
        serverQueues.clear()
        serverProofTimeouts.values.forEach { it.cancel() }
        serverProofTimeouts.clear()
        serverAnnounced.clear()
        serverPreAuthDrops.clear()
        serverTxDropLogged.clear()
        centralPreClaimDropLogged.clear()
        heldLinks.clear()
        inheritedLinks.clear()
        lingeringLinks.clear()
        Timber.i("BLE radio stopped peers_down=%d", down.size)
    }

    // ---- outbound: core → radio ----

    @SuppressLint("MissingPermission")
    private fun startOutboundPump() {
        outboundJob = scope.launch {
            while (started) {
                val out = runCatching { nodeApi.recvBleOutbound() }.getOrNull() ?: break
                val idHex = out.to.toHex()
                // `BLE-EGRESS-NO-AUTH-GATE`: authentication gated ingress but not
                // egress — the node's traffic went to a side that had not proven
                // ownership of the key. Both legs ask the FSM the same question
                // that receiving does.
                // central path: write into the RX of the remote peripheral.
                // TASK-461: each chunk waits for its write's callback (one GATT operation
                // in flight); the old pump issued them in a row and lost those the busy
                // stack refused, without reading the code.
                val gatt = centralGatts[idHex]
                if (gatt != null && egressToLinkedPeripheralAllowed(auth, gatt.device.address)) {
                    val svc = gatt.getService(SERVICE_UUID)
                    val rx = svc?.getCharacteristic(RX_CHAR_UUID)
                    val queue = centralQueues[gatt.device.address]
                    if (rx != null && queue != null) {
                        // TASK-461 review: waits only when THIS link is a whole backlog behind.
                        queue.enqueueWithRoom(
                            GattOpQueue.Op(GattOpKind.WRITE_CHARACTERISTIC, RX_CHAR_UUID, {
                                writeChar(gatt, rx, out.chunk, BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE)
                            }) { status ->
                                dataEnded(BleStep.RX_DATA, queue, gatt.device.address, out.chunk.size, status) {
                                    dropCentralLinkOf(gatt, queue)
                                }
                            },
                        )
                        val now = SystemClock.elapsedRealtime()
                        if (askBesideData(idHex, centralLastInbound, centralLastAlive, centralLastAsked, now, ASK_BESIDE_DATA_MS)) {
                            askIfAlive(idHex, evenIfBusy = true, answerMs = GATT_OP_TIMEOUT_MS)
                        }
                        continue
                    }
                }
                // peripheral path: notify on TX to an AUTHENTICATED central that
                // subscribed. A CCCD subscription proves nothing — anyone who can reach
                // the GATT server can set it.
                val dev = serverDeviceById[idHex]
                val srv = gattServer
                // Read before the gate: a session that ends after it makes the chunk stale.
                val queue = dev?.let { serverQueues[it.address] }
                val session = queue?.session ?: 0
                if (dev != null && srv != null &&
                    egressToSubscribedCentralAllowed(
                        auth,
                        dev.address,
                        serverSubscribed[dev.address] == true,
                    )
                ) {
                    val ch = srv.getService(SERVICE_UUID)?.getCharacteristic(TX_CHAR_UUID)
                    if (ch != null && queue != null) {
                        queue.enqueueWithRoom(
                            GattOpQueue.Op(GattOpKind.NOTIFY, null, { notifyChar(srv, dev, ch, out.chunk) }) { status ->
                                dataEnded(BleStep.TX_DATA, queue, dev.address, out.chunk.size, status) {
                                    dropServerLinkOf(dev, queue)
                                }
                            },
                            forSession = session,
                        )
                        continue
                    }
                }
                if (dev != null && serverSubscribed[dev.address] != true && serverTxDropLogged.add(dev.address)) {
                    Timber.i("BLE peripheral: TX not subscribed, chunks dropped addr=%s", pseud(dev.address))
                }
                Timber.d("BLE: no connection for %s — chunk dropped", idHex)
            }
        }
    }

    /**
     * TASK-862: ask the peers of quiet central links whether their Min still
     * runs ([linksToAsk]), and drop the links nobody answers on. The question
     * writes the AUTH_RESPONSE subscription again with the value it has: it
     * changes nothing at a running peer and, unlike an Identity-char read, is
     * not a sign of a second connection there (TASK-472). It takes its turn in
     * the link's queue, so it does not get in the way of data.
     */
    @SuppressLint("MissingPermission")
    private fun askQuietLinks() {
        aliveJob = scope.launch {
            while (started) {
                delay(ALIVE_CHECK_MS)
                linksToAsk(centralLastInbound, centralLastAlive, SystemClock.elapsedRealtime(), ALIVE_QUIET_MS)
                    .forEach(::askIfAlive)
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun askIfAlive(peerHex: String, evenIfBusy: Boolean = false, answerMs: Long = ALIVE_ANSWER_MS) {
        val gatt = centralGatts[peerHex] ?: return
        val queue = centralQueues[gatt.device.address] ?: return
        // Operations under way: their own callbacks tell whether the link lives.
        if (!evenIfBusy && queue.size() > 0) return
        val ch = gatt.getService(SERVICE_UUID)?.getCharacteristic(AUTH_RESPONSE_CHAR_UUID)
        val cccd = ch?.getDescriptor(CCCD_UUID)
        if (ch == null || cccd == null) {
            Timber.i("BLE central: no Min service on a quiet link — disconnect addr=%s", pseud(gatt.device.address))
            dropCentralLinkOf(gatt, queue)
            return
        }
        // A question this side's stack did not take says nothing about the peer.
        var asked = false
        val ask = { enableNotify(gatt, ch, cccd).also { asked = it == GattOpQueue.ISSUED } }
        queue.enqueue(
            GattOpQueue.Op(GattOpKind.WRITE_DESCRIPTOR, AUTH_RESPONSE_CHAR_UUID, ask, answerMs) { status ->
                when {
                    status == GattOpQueue.CLOSED || !asked -> Unit
                    status == BluetoothGatt.GATT_SUCCESS ->
                        if (centralGatts[peerHex] === gatt) centralLastAlive[peerHex] = SystemClock.elapsedRealtime()
                    else -> {
                        Timber.i(
                            "BLE central: nobody answers on a quiet link — disconnect addr=%s status=%d",
                            pseud(gatt.device.address), status,
                        )
                        dropCentralLinkOf(gatt, queue)
                    }
                }
            },
        )
    }

    /**
     * TASK-461: a data chunk's write or notification ended with [status]. A failure is
     * logged with its code, which used to go unread. A timeout means the stack lost a
     * callback on this link and the queue closed itself; a closed queue (review) means
     * the link is dead either way: [drop] ends it, without a line per chunk. TASK-886:
     * so does a stack that goes on refusing ([GattOpQueue.carriesNothing]).
     */
    private fun dataEnded(step: BleStep, queue: GattOpQueue, addr: String, len: Int, status: Int, drop: () -> Unit) {
        val carriesNothing = queue.carriesNothing(status, SystemClock.elapsedRealtime())
        when (status) {
            BluetoothGatt.GATT_SUCCESS, GattOpQueue.STALE -> Unit
            GattOpQueue.CLOSED -> drop()
            GattOpQueue.TIMEOUT -> {
                Timber.w("BLE: %s timed out addr=%s len=%d — drop the link", step, pseud(addr), len)
                drop()
            }
            else -> {
                val threw = if (status == GattOpQueue.THREW) queue.thrown else null
                Timber.w("BLE: %s failed addr=%s len=%d status=%d threw=%s", step, pseud(addr), len, status, threw)
                if (carriesNothing) {
                    Timber.w("BLE: the stack takes no data addr=%s — drop the link", pseud(addr))
                    drop()
                }
            }
        }
    }

    /** TASK-461 review: drop a central link whose queue died, once (the queue leaves the map). */
    @SuppressLint("MissingPermission")
    private fun dropCentralLinkOf(gatt: BluetoothGatt, queue: GattOpQueue) {
        if (!centralQueues.remove(gatt.device.address, queue)) return
        queue.close()
        runCatching { gatt.disconnect() }
    }

    /** TASK-461: a queue whose timeout runs on [scope]. */
    private fun newQueue(): GattOpQueue = GattOpQueue(
        timeoutMs = GATT_OP_TIMEOUT_MS,
        timer = { delayMs, action ->
            val job = scope.launch {
                delay(delayMs)
                action()
            }
            GattOpQueue.Cancel { job.cancel() }
        },
    )

    /** TASK-461: the stack's code for a write; [GattOpQueue.ISSUED] when a callback follows. */
    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun writeChar(
        gatt: BluetoothGatt,
        ch: BluetoothGattCharacteristic,
        data: ByteArray,
        writeType: Int,
    ): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeCharacteristic(ch, data, writeType)
        } else {
            ch.writeType = writeType
            ch.value = data
            issuedOrRefused(gatt.writeCharacteristic(ch))
        }

    /** TASK-461: enable notifications locally and write the CCCD; the stack's code. */
    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun enableNotify(
        gatt: BluetoothGatt,
        ch: BluetoothGattCharacteristic,
        cccd: BluetoothGattDescriptor,
    ): Int {
        if (!gatt.setCharacteristicNotification(ch, true)) return GattOpQueue.REFUSED
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
        } else {
            cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            issuedOrRefused(gatt.writeDescriptor(cccd))
        }
    }

    /** TASK-461: the stack's code for a notification. */
    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun notifyChar(
        srv: BluetoothGattServer,
        dev: BluetoothDevice,
        ch: BluetoothGattCharacteristic,
        data: ByteArray,
    ): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            srv.notifyCharacteristicChanged(dev, ch, false, data)
        } else {
            ch.value = data
            issuedOrRefused(srv.notifyCharacteristicChanged(dev, ch, false))
        }

    private fun issuedOrRefused(issued: Boolean): Int =
        if (issued) GattOpQueue.ISSUED else GattOpQueue.REFUSED

    /** TASK-461: a device address as the journal's pseudonym, never the raw MAC. */
    private fun pseud(addr: String?): Any = PseudonymHex.ofMac(addr)

    // ---- peripheral: GATT server + advertise ----

    @SuppressLint("MissingPermission")
    private fun startGattServerAndAdvertise(ad: BluetoothAdapter) {
        if (!ad.isMultipleAdvertisementSupported) {
            // D3: the device cannot advertise → central-only "leaf".
            Timber.w("BLE: advertise not supported — central-only mode")
            return
        }
        inheritedLinks.serverOpened(SystemClock.elapsedRealtime())
        val srv = btManager?.openGattServer(context, gattServerCallback) ?: run {
            Timber.w("BLE: openGattServer returned null")
            BleRadioHealth.refused()
            return
        }
        val service = BluetoothGattService(
            SERVICE_UUID,
            BluetoothGattService.SERVICE_TYPE_PRIMARY,
        )
        val rx = BluetoothGattCharacteristic(
            RX_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or
                BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        val tx = BluetoothGattCharacteristic(
            TX_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        tx.addDescriptor(
            BluetoothGattDescriptor(
                CCCD_UUID,
                BluetoothGattDescriptor.PERMISSION_READ or
                    BluetoothGattDescriptor.PERMISSION_WRITE,
            ),
        )
        val identity = BluetoothGattCharacteristic(
            IDENTITY_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        // SEC-BLE: AUTH_CHALLENGE — the central writes a 32B nonce.
        val authChallenge = BluetoothGattCharacteristic(
            AUTH_CHALLENGE_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        // SEC-BLE: AUTH_RESPONSE — the peripheral notifies the combined
        // sig||ed||x25519||peer_nonce (SEC-BLE-SYMMETRIC-AUTH: the trailing 32B are
        // a counter-challenge to the central).
        val authResponse = BluetoothGattCharacteristic(
            AUTH_RESPONSE_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        authResponse.addDescriptor(
            BluetoothGattDescriptor(
                CCCD_UUID,
                BluetoothGattDescriptor.PERMISSION_READ or
                    BluetoothGattDescriptor.PERMISSION_WRITE,
            ),
        )
        // SEC-BLE-SYMMETRIC-AUTH: AUTH_PEER_RESPONSE — the central WRITEs its
        // counter-proof (128B sig||ed||x25519) before the peripheral
        // sets `Authed`.
        val authPeerResponse = BluetoothGattCharacteristic(
            AUTH_PEER_RESPONSE_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        service.addCharacteristic(rx)
        service.addCharacteristic(tx)
        service.addCharacteristic(identity)
        service.addCharacteristic(authChallenge)
        service.addCharacteristic(authResponse)
        service.addCharacteristic(authPeerResponse)
        srv.addService(service)
        gattServer = srv

        val adv = ad.bluetoothLeAdvertiser ?: return
        advertiser = adv
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(advertiseMode())
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(SERVICE_UUID))
            .build()
        adv.startAdvertising(settings, data, advCallback)
    }

    private val advCallback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) {
            Timber.w("BLE advertise failed: %d", errorCode)
            BleRadioHealth.advertiseFailed(errorCode)
        }
    }

    private val gattServerCallback = object : BluetoothGattServerCallback() {
        /**
         * TASK-832: `addService` answers here. A refused service would leave
         * the advertisement up over a server with no Min service, and every
         * peer's discovery would find none; its status was never looked at.
         */
        override fun onServiceAdded(status: Int, service: BluetoothGattService) {
            if (service.uuid != SERVICE_UUID) return
            if (status == BluetoothGatt.GATT_SUCCESS) {
                Timber.i("BLE peripheral: service added chars=%d", service.characteristics.size)
            } else {
                Timber.w("BLE peripheral: service refused status=%d", status)
            }
        }

        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(
            device: BluetoothDevice,
            status: Int,
            newState: Int,
        ) {
            Timber.i(
                "BLE peripheral: connection state=%d status=%d addr=%s",
                newState, status, pseud(device.address),
            )
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                lingeringLinks.connected(device.address)
                // TASK-472: a second connection from a held central keeps the held queue.
                if (heldLinks.holds(device.address)) {
                    secondConnectionSeen(device, "connect")
                } else {
                    serverQueues.put(device.address, newQueue())?.close()
                    // TASK-494: a central that never challenges must not hold the slot for good.
                    armProofTimeout(device)
                    if (inheritedLinks.onConnected(device.address, SystemClock.elapsedRealtime())) {
                        dropInheritedIfSilent(device)
                    }
                }
                askOldLinkTo(device)
            }
            // TASK-472 review: every disconnect ends the held link, a second connection or not.
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                serverLinkGone(device)
                lingeringLinks.ended(device.address)
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            // TASK-461: the callback the next notification to this central waits for.
            if (serverQueues[device.address]?.complete(GattOpKind.NOTIFY, null, status) != true) {
                Timber.w(
                    "BLE peripheral: notification callback with nothing in flight addr=%s status=%d",
                    pseud(device.address), status,
                )
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            inheritedLinks.onRequest(device.address)
            // `BLE-IDENTITY-CHAR-WORLD-READABLE`: the Identity-char READ returns a
            // one-off connection label, NOT the node's real identity hash.
            val full = if (characteristic.uuid == IDENTITY_CHAR_UUID) {
                Timber.i("BLE peripheral: IDENTITY read addr=%s offset=%d", pseud(device.address), offset)
                if (offset == 0) secondConnectionSeen(device, "identity read", newConnection = false)
                linkLabel(device.address, ::mintLinkLabel, serverLabelByAddr)
            } else {
                ByteArray(0)
            }
            // `BLE-GATT-READ-IGNORES-OFFSET`: the ATT client reads a long value back in a
            // series of READ_BLOB calls with an offset. The previous handler sent the
            // whole buffer for any offset ⇒ the first bytes repeated instead of the tail.
            // Today the address (24 B) fits one response at MTU ≥ 26, but "always fits"
            // has already once stopped being true
            // (`BLE-IDENTITY-CHAR-MTU`), so we slice honestly.
            val tail = attReadSlice(full, offset)
            gattServer?.sendResponse(
                device,
                requestId,
                if (tail == null) BluetoothGatt.GATT_INVALID_OFFSET else BluetoothGatt.GATT_SUCCESS,
                offset,
                tail ?: ByteArray(0),
            )
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray,
        ) {
            // TASK-894: what a write to RX says of the connection, [onRxWrite] decides.
            if (characteristic.uuid != RX_CHAR_UUID) inheritedLinks.onRequest(device.address)
            // `BLE-PREPARED-WRITE-UNHANDLED`: a prepared write queues in the controller
            // and is applied on EXECUTE. The previous code executed such a fragment at once,
            // as a plain write — so the protocol ran twice and in the wrong order, and on
            // EXECUTE nobody answered. Our protocol does not use long writes: we refuse
            // explicitly so that the stack does not wait.
            if (preparedWriteDisposition(preparedWrite) == BleWriteDisposition.REJECT_UNSUPPORTED) {
                Timber.w("BLE peripheral: prepared write rejected (addr=%s)", pseud(device.address))
                if (responseNeeded) {
                    gattServer?.sendResponse(
                        device,
                        requestId,
                        BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED,
                        offset,
                        null,
                    )
                }
                return
            }
            // TASK-461 review: the write is answered first, then acted on ([answerThenAct]);
            // the AUTH_RESPONSE notify used to go out ahead of the challenge's write response.
            val reply = when (characteristic.uuid) {
                RX_CHAR_UUID -> {
                    onRxWrite(device, value)
                    WriteReply(BluetoothGatt.GATT_SUCCESS)
                }
                AUTH_CHALLENGE_CHAR_UUID -> {
                    // SEC-BLE: the central sent a 32B nonce. We sign the bound
                    // payload, assemble the combined response (+ the counter-
                    // nonce) and notify. This proves OUR identity — not yet the
                    // central's: `Authed` and registration in
                    // `serverDeviceById` wait for AUTH_PEER_RESPONSE below
                    // (`SEC-BLE-SYMMETRIC-AUTH`).
                    Timber.i(
                        "BLE peripheral: AUTH_CHALLENGE received addr=%s len=%d label_seen=%b",
                        pseud(device.address), value.size, auth.peripheralLabelSeen(device.address),
                    )
                    val first = auth.peripheralOnChallenge(device.address, value)
                    // TASK-472: a challenge on an `Authed` address is a second connection's,
                    // or (TASK-867) the held connection's own, starting over.
                    val rehandshake = if (first is BleChallengeStateMachine.ChallengeOutcome.Reject &&
                        first.state == BleChallengeStateMachine.StateName.AUTHED
                    ) {
                        heldLinks.onRehandshake(device.address, SystemClock.elapsedRealtime())
                    } else {
                        null
                    }
                    val outcome = if (rehandshake == HeldCentralLinks.Rehandshake.RESTART) {
                        restartServerSession(device)
                        auth.peripheralOnChallenge(device.address, value)
                    } else {
                        first
                    }
                    when (outcome) {
                        is BleChallengeStateMachine.ChallengeOutcome.Respond -> WriteReply(handshakeWriteStatus(true)) {
                            // TASK-461: a challenge before the label — the routing key is
                            // our own label of the connection either way.
                            serverPeerByAddr.putIfAbsent(
                                device.address,
                                linkLabel(device.address, ::mintLinkLabel, serverLabelByAddr),
                            )
                            sendAuthResponse(device, outcome.payload)
                            armProofTimeout(device)
                        }
                        is BleChallengeStateMachine.ChallengeOutcome.Reject -> {
                            // TASK-472: only the second connection's attempt is refused.
                            val keepHeld = rehandshake == HeldCentralLinks.Rehandshake.KEEP_HELD
                            WriteReply(handshakeWriteStatus(false)) {
                                Timber.w(
                                    "BLE peripheral: challenge rejected addr=%s reason=%s state=%s",
                                    pseud(device.address), outcome.reason, outcome.state,
                                )
                                if (keepHeld) {
                                    Timber.i(
                                        "BLE peripheral: second connection refused, held link kept addr=%s",
                                        pseud(device.address),
                                    )
                                } else {
                                    dropServerLink(device)
                                }
                            }
                        }
                    }
                }
                AUTH_PEER_RESPONSE_CHAR_UUID -> {
                    // `SEC-BLE-SYMMETRIC-AUTH`: the central proves ownership of its
                    // ONE-OFF pair with a counter-signed nonce. Only on
                    // success — `Authed` and a place in the outgoing routing map
                    // (closes
                    // `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`
                    // a second round before registration — but not by binding to the
                    // claimed id: `BLE-IDENTITY-CHAR-WORLD-READABLE`
                    // removed the binding itself, `addressVerified` is now always `false`).
                    Timber.i(
                        "BLE peripheral: AUTH_PEER_RESPONSE received addr=%s len=%d",
                        pseud(device.address), value.size,
                    )
                    when (val outcome = auth.peripheralOnPeerProof(device.address, value)) {
                        is BleChallengeStateMachine.AuthResult.Ok -> WriteReply(handshakeWriteStatus(true)) {
                            onCentralAuthenticated(device)
                        }
                        // TASK-461 review: an error, not success — a central that reads the
                        // status must not announce a link this side drops.
                        is BleChallengeStateMachine.AuthResult.Reject -> WriteReply(handshakeWriteStatus(false)) {
                            Timber.w(
                                "BLE peripheral: peer proof rejected addr=%s reason=%s state=%s",
                                pseud(device.address), outcome.reason, outcome.state,
                            )
                            dropServerLink(device)
                        }
                    }
                }
                else -> WriteReply(BluetoothGatt.GATT_SUCCESS)
            }
            answerThenAct(reply, responseNeeded) { status ->
                gattServer?.sendResponse(device, requestId, status, offset, null)
            }
        }

        /**
         * A write to RX: the label once (TASK-461: the first ID_LEN write in ANY state —
         * before the challenge from this build's central, after the proof from the desktop's
         * `--ble-label-order after`), otherwise data, which passes only once `Authed`.
         */
        private fun onRxWrite(device: BluetoothDevice, value: ByteArray) {
            // TASK-472: a second connection's label would be fed to the held peer as data.
            if (value.size == ID_LEN && heldLinks.takeSecondLabel(device.address)) {
                Timber.i("BLE peripheral: second connection's RX label not taken as data addr=%s", pseud(device.address))
                return
            }
            val label = if (value.size == ID_LEN) {
                linkLabel(device.address, ::mintLinkLabel, serverLabelByAddr)
            } else {
                null
            }
            if (label != null && auth.peripheralOnIdWrite(device.address, label)) {
                // identity handshake: the first 24B write. Its length still
                // gates recognition of the step (compatibility with an older
                // build that sends the real `ownId` of the same
                // length) — but `BLE-IDENTITY-CHAR-WORLD-READABLE`:
                // the CONTENT of `value` is no longer read or stored, nothing to claim.
                // The key is THIS connection's own label (the same one handed to the
                // Identity-char READ).
                //
                // SEC-BLE: we do NOT call `blePeerConnected` now —
                // only after a successful challenge/response. Otherwise
                // the core would see the peer BEFORE proof-of-possession.
                //
                // `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION`: the map
                // `serverDeviceById` is filled AFTER auth (see the branch
                // AUTH_PEER_RESPONSE — with `SEC-BLE-SYMMETRIC-AUTH` this is
                // now the SECOND round, not the first).
                inheritedLinks.onRequest(device.address)
                serverPeerByAddr[device.address] = label
                Timber.i(
                    "BLE peripheral: RX label received addr=%s len=%d authed=%b",
                    pseud(device.address), value.size, auth.peripheralIsAuthed(device.address),
                )
                return
            }
            // SEC-BLE gate: while the FSM is not Authed — drop the data.
            when (val d = auth.peripheralOnDataChunk(device.address)) {
                is BleChallengeStateMachine.PeripheralIngestDecision.Forward -> {
                    heldLinks.onInbound(device.address, SystemClock.elapsedRealtime())
                    inbound?.put(d.peerId, value)
                }
                BleChallengeStateMachine.PeripheralIngestDecision.Drop -> {
                    // TASK-461: not silent — a wrong-length label lands here. Once per link:
                    // a central that thinks it is connected keeps writing (review), and the
                    // count goes out with the disconnect.
                    if (serverPreAuthDrops.merge(device.address, 1, Int::plus) == 1) {
                        Timber.w(
                            "BLE peripheral: RX write dropped before auth addr=%s len=%d label_seen=%b",
                            pseud(device.address), value.size, auth.peripheralLabelSeen(device.address),
                        )
                    }
                    if (inheritedLinks.takeStaleOnData(device.address, auth.peripheralLabelSeen(device.address))) {
                        Timber.i("BLE peripheral: data for the process before this one — disconnect addr=%s", pseud(device.address))
                        dropServerLink(device)
                    }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray,
        ) {
            inheritedLinks.onRequest(device.address)
            // `BLE-PREPARED-WRITE-UNHANDLED`, descriptor leg — see above.
            if (preparedWriteDisposition(preparedWrite) == BleWriteDisposition.REJECT_UNSUPPORTED) {
                if (responseNeeded) {
                    gattServer?.sendResponse(
                        device,
                        requestId,
                        BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED,
                        offset,
                        null,
                    )
                }
                return
            }
            if (descriptor.uuid == CCCD_UUID && descriptor.characteristic?.uuid == AUTH_RESPONSE_CHAR_UUID &&
                asksOnDeadSession(
                    authed = auth.peripheralIsAuthed(device.address),
                    awaitsProof = auth.peripheralAwaitsProof(device.address),
                    droppedBeforeAuth = serverPreAuthDrops[device.address] ?: 0,
                    labelGiven = serverLabelByAddr.containsKey(device.address),
                )
            ) {
                // Once: the same central may dial again on the connection it has.
                serverPreAuthDrops.remove(device.address)
                Timber.i("BLE peripheral: a session from before the start, refused addr=%s", pseud(device.address))
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                }
                return
            }
            if (descriptor.uuid == CCCD_UUID) {
                val enabled = value.isNotEmpty() && value[0].toInt() != 0
                // TASK-862: a held central asks this way whether Min runs; not a line each time.
                val asked = descriptor.characteristic?.uuid == AUTH_RESPONSE_CHAR_UUID &&
                    serverAuthRespSubscribed[device.address] == enabled
                val step = when (descriptor.characteristic?.uuid) {
                    TX_CHAR_UUID -> {
                        serverSubscribed[device.address] = enabled
                        BleStep.TX_CCCD
                    }
                    AUTH_RESPONSE_CHAR_UUID -> {
                        serverAuthRespSubscribed[device.address] = enabled
                        BleStep.AUTH_RESPONSE_CCCD
                    }
                    else -> null
                }
                if (!asked) {
                    Timber.i(
                        "BLE peripheral: %s received addr=%s enabled=%b authed=%b",
                        step, pseud(device.address), enabled, auth.peripheralIsAuthed(device.address),
                    )
                }
            }
            if (responseNeeded) {
                gattServer?.sendResponse(
                    device,
                    requestId,
                    BluetoothGatt.GATT_SUCCESS,
                    offset,
                    null,
                )
            }
            // TASK-461 review: a TX subscription after the proof is when the core hears of
            // the central (this build's central subscribes before the challenge).
            if (descriptor.uuid == CCCD_UUID && descriptor.characteristic?.uuid == TX_CHAR_UUID) {
                announceIfDue(device)
            }
        }

        @SuppressLint("MissingPermission")
        override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) {
            // `BLE-PREPARED-WRITE-UNHANDLED`: we do not build a queue (each
            // prepared fragment is rejected above), but on EXECUTE we must answer
            // — otherwise the client waits for the ATT timeout.
            gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            Timber.i("BLE peripheral: MTU mtu=%d addr=%s", mtu, pseud(device.address))
            inheritedLinks.onRequest(device.address)
            // TASK-472: ATT exchanges the MTU once per connection.
            secondConnectionSeen(device, "mtu")
            serverMtu[device.address] = mtu
        }
    }

    /**
     * SEC-BLE: NOTIFY the combined response on AUTH_RESPONSE, through the connection's
     * queue (TASK-461: its code and its `onNotificationSent` status reach the log; a
     * failure drops the central, which would otherwise wait for its handshake timeout).
     */
    @SuppressLint("MissingPermission")
    private fun sendAuthResponse(device: BluetoothDevice, payload: ByteArray) {
        val srv = gattServer
        val ch = srv?.getService(SERVICE_UUID)?.getCharacteristic(AUTH_RESPONSE_CHAR_UUID)
        if (srv == null || ch == null || serverAuthRespSubscribed[device.address] != true) {
            Timber.w(
                "BLE peripheral: AUTH_RESPONSE subscriber missing (addr=%s, sub=%b)",
                pseud(device.address), serverAuthRespSubscribed[device.address] == true,
            )
            return
        }
        // Born on connect; a connect callback missed (a radio restarted under a live link)
        // still gets one.
        val queue = serverQueues.computeIfAbsent(device.address) { newQueue() }
        queue.enqueue(
            GattOpQueue.Op(GattOpKind.NOTIFY, null, { notifyChar(srv, device, ch, payload) }) { status ->
                when (status) {
                    BluetoothGatt.GATT_SUCCESS -> Timber.i(
                        "BLE peripheral: AUTH_RESPONSE sent addr=%s len=%d",
                        pseud(device.address), payload.size,
                    )
                    // The queue died under the handshake: the link with it (review).
                    GattOpQueue.CLOSED -> dropServerLinkOf(device, queue)
                    else -> {
                        Timber.w(
                            "BLE peripheral: AUTH_RESPONSE failed addr=%s status=%d — disconnect",
                            pseud(device.address), status,
                        )
                        dropServerLinkOf(device, queue)
                    }
                }
            },
        )
    }

    /**
     * TASK-461 review: the peripheral had no handshake timeout. A central whose proof
     * never lands (a 0.0.17 central whose write met a busy stack) left this side in
     * `AwaitingPeerProof` for the life of the link. TASK-494: armed at the connection
     * too, so one that never challenges is dropped as well; the challenge re-arms it.
     */
    private fun armProofTimeout(device: BluetoothDevice) {
        val addr = device.address
        val job = scope.launch {
            delay(PROOF_TIMEOUT_MS)
            if (!auth.peripheralIsAuthed(addr)) {
                Timber.w(
                    "BLE peripheral: no proof within %d ms addr=%s label_seen=%b — given up",
                    PROOF_TIMEOUT_MS, pseud(addr), auth.peripheralLabelSeen(addr),
                )
                // TASK-899: the ACL is our own working link to this peer: Android reports
                // it to the server too. Only the server's half is forgotten; ending it
                // left the peer deaf to us in 5 links of 9.
                if (linkToAskAtOnce(centralGatts, addr) { it.device.address } != null) {
                    serverLinkGone(device)
                } else {
                    dropServerLink(device)
                }
            }
        }
        serverProofTimeouts.put(addr, job)?.cancel()
    }

    /** TASK-887: an inherited connection that says nothing is dropped, so the scan dials. */
    private fun dropInheritedIfSilent(device: BluetoothDevice) {
        val queue = serverQueues[device.address]
        scope.launch {
            delay(INHERITED_SILENT_MS)
            if (serverQueues[device.address] !== queue || !inheritedLinks.takeSilent(device.address)) return@launch
            Timber.i("BLE peripheral: silent connection from before the start — disconnect addr=%s", pseud(device.address))
            dropServerLink(device)
        }
    }

    /**
     * TASK-890: [linkToAskAtOnce] for [device]. TASK-894: called at its handshake too,
     * because a peer that dials on the ACL our own link holds up is not reported as
     * connected. A data write needs no answer from the peer, so a queue at work says
     * nothing about the link; the question takes its turn behind it.
     */
    private fun askOldLinkTo(device: BluetoothDevice, answerMs: Long = ALIVE_ANSWER_MS) {
        linkToAskAtOnce(centralGatts, device.address) { it.device.address }
            ?.let { askIfAlive(it, evenIfBusy = true, answerMs = answerMs) }
    }

    /** The central proved its pair: route to it, and tell the core once it can be notified. */
    private fun onCentralAuthenticated(device: BluetoothDevice) {
        serverProofTimeouts.remove(device.address)?.cancel()
        val peer = serverPeerByAddr[device.address]
        if (peer == null) {
            Timber.w("BLE peripheral: peer proof ok, but claimed id is empty (addr=%s)", pseud(device.address))
            return
        }
        registerAuthedServerPeer(peer.toHex(), device, serverDeviceById)
        heldLinks.onAuthenticated(device.address, SystemClock.elapsedRealtime())
        Timber.i(
            "BLE peripheral: central authenticated addr=%s mtu=%d label_seen=%b tx_sub=%b",
            pseud(device.address), negotiatedMtu(device), auth.peripheralLabelSeen(device.address),
            serverSubscribed[device.address] == true,
        )
        announceIfDue(device)
        askOldLinkTo(device)
        giveUpHangingDial(device.address)
    }

    /**
     * TASK-899: the neighbour got through to us, so our own dial to it, if it still
     * [dialHangs] after [HANGING_DIAL_MS], is closed. No callback follows a close, so
     * the traces of the dial are cleared here.
     */
    private fun giveUpHangingDial(addr: String) {
        if (!dialHangs(addr, dialing.keys, centralConnects)) return
        scope.launch {
            delay(HANGING_DIAL_MS)
            if (addr !in serverQueues.keys || !dialHangs(addr, dialing.keys, centralConnects)) return@launch
            val closed = openGatts.giveUp { it.device.address == addr }
            centralConnects.gone(addr)
            dialing.remove(addr)
            Timber.i("BLE central: hanging dial given up, the neighbour is connected addr=%s closed=%d", pseud(addr), closed)
        }
    }

    /**
     * TASK-461 review: `blePeerConnected` once the central is authenticated AND subscribed
     * to TX ([peripheralAnnounceDue]), as the desktop peripheral does. A 0.0.17 central's
     * TX CCCD write meets a busy stack after its proof, so it is never announced: the node
     * does not route to a link that cannot carry its traffic; what that central writes
     * still reaches the core.
     */
    private fun announceIfDue(device: BluetoothDevice) {
        val addr = device.address
        val peer = serverPeerByAddr[addr] ?: return
        val authed = auth.peripheralIsAuthed(addr)
        val subscribed = serverSubscribed[addr] == true
        if (authed && !subscribed) {
            Timber.i("BLE peripheral: authenticated, TX not subscribed — not announced yet addr=%s", pseud(addr))
        }
        if (!peripheralAnnounceDue(authed, subscribed, addr in serverAnnounced)) return
        if (!serverAnnounced.add(addr)) return
        val mtu = negotiatedMtu(device)
        Timber.i("BLE peripheral: peer connected addr=%s mtu=%d", pseud(addr), mtu)
        // TASK-867: a session started over keeps its label, so "left" must be told first.
        val before = serverDownReports.remove(addr)
        scope.launch {
            before?.join()
            runCatching { nodeApi.blePeerConnected(peer, mtu.toUShort()) }
                .onFailure { Timber.w(it, "BLE peripheral: blePeerConnected failed") }
        }
    }

    /** TASK-472: a sign of a new connection from [device]; logged when it marks a second one. */
    private fun secondConnectionSeen(device: BluetoothDevice, sign: String, newConnection: Boolean = true) {
        if (heldLinks.onConnectionSign(device.address, newConnection)) {
            Timber.i("BLE peripheral: second connection from a held central addr=%s sign=%s", pseud(device.address), sign)
        }
    }

    /** [dropServerLink], if [queue] is still this link's (a closed, removed queue means it is gone). */
    private fun dropServerLinkOf(device: BluetoothDevice, queue: GattOpQueue) {
        if (serverQueues[device.address] === queue) dropServerLink(device)
    }

    /**
     * TASK-461 review: this side gives up on the link. `cancelConnection` on a link the
     * central opened may not end it (measured 2026-10-25, the phone never dropped), so
     * the link is also forgotten here and the core told, not left to a DISCONNECTED
     * that may not come.
     */
    @SuppressLint("MissingPermission")
    private fun dropServerLink(device: BluetoothDevice) {
        runCatching { gattServer?.cancelConnection(device) }
        lingeringLinks.gaveUp(device.address, SystemClock.elapsedRealtime())
        serverLinkGone(device)
    }

    /**
     * TASK-867: the central on [device] starts over on the connection it already has. The
     * old session ends as at a disconnect, ingest and egress included, until the new
     * proof; what belongs to the connection stays: its queue (less the data waiting in
     * it), its MTU, its label and the subscriptions, which the central has just written
     * ahead of its challenge.
     */
    private fun restartServerSession(device: BluetoothDevice) {
        val addr = device.address
        Timber.i("BLE peripheral: handshake again on the held connection, session starts over addr=%s", pseud(addr))
        val labelCame = heldLinks.secondLabelTaken(addr)
        heldLinks.forget(addr)
        auth.forgetPeripheral(addr)
        serverQueues[addr]?.newSession()
        val announced = serverAnnounced.remove(addr)
        val peer = serverPeerByAddr[addr] ?: return
        serverDeviceById.remove(peer.toHex(), device)
        if (labelCame) auth.peripheralOnIdWrite(addr, peer)
        if (announced) {
            serverDownReports[addr] = scope.launch {
                runCatching { nodeApi.blePeerDisconnected(peer) }
                    .onFailure { Timber.w(it, "BLE peripheral: blePeerDisconnected failed") }
            }
        }
    }

    /** Forget a server-side link. Idempotent: a second call finds nothing to report. */
    private fun serverLinkGone(device: BluetoothDevice) {
        val addr = device.address
        heldLinks.forget(addr)
        inheritedLinks.gone(addr)
        serverQueues.remove(addr)?.close()
        serverProofTimeouts.remove(addr)?.cancel()
        serverTxDropLogged.remove(addr)
        serverDownReports.remove(addr)
        serverPreAuthDrops.remove(addr)?.let { n ->
            if (n > 1) Timber.i("BLE peripheral: RX writes dropped before auth addr=%s count=%d", pseud(addr), n)
        }
        // `BLE-PEER-DISCONNECT-UNAUTHENTICATED`: the guard was watching the wrong
        // pair — the comment promised "only if the peer was authenticated", while the
        // condition checked only `peer != null`, i.e. what the neighbour itself
        // wrote first with a 24-byte write. We ask the FSM BEFORE
        // `forgetPeripheral`, otherwise the answer is already erased.
        val peer = serverDisconnectCleanup(
            addr,
            device,
            auth,
            serverPeerByAddr,
            serverSubscribed,
            serverAuthRespSubscribed,
            serverMtu,
            serverDeviceById,
        )
        serverLabelByAddr.remove(addr)
        // TASK-461 review: only a peer the core was told about is reported gone.
        val announced = serverAnnounced.remove(addr)
        if (peer != null && announced) {
            scope.launch {
                runCatching { nodeApi.blePeerDisconnected(peer) }
                    .onFailure { Timber.w(it, "BLE peripheral: blePeerDisconnected failed") }
            }
        }
    }

    private val serverMtu = ConcurrentHashMap<String, Int>()

    private fun negotiatedMtu(device: BluetoothDevice): Int =
        (serverMtu[device.address] ?: DEFAULT_MTU).coerceIn(MIN_MTU, MAX_MTU)

    // ---- central: scan + GATT client ----

    @SuppressLint("MissingPermission")
    private fun startScan(ad: BluetoothAdapter) {
        val sc = ad.bluetoothLeScanner ?: run {
            Timber.w("BLE: scanner unavailable")
            BleRadioHealth.refused()
            return
        }
        scanner = sc
        val filters = listOf(
            ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build(),
        )
        val settings = ScanSettings.Builder()
            .setScanMode(scanMode())
            .build()
        sc.startScan(filters, settings, scanCallback)
    }

    private val scanCallback = object : ScanCallback() {
        @SuppressLint("MissingPermission")
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val device = result.device
            val addr = device.address ?: return
            if (scanSeenPeer.compareAndSet(false, true)) {
                Timber.i("BLE central: scan sees a Min peer")
            }
            // `BLE-MAC-ARBITRATION-DEAD`: here stood an ordering by MAC
            // ("the smaller one initiates connect"), taken from `_select_peers_to_connect` in
            // ble-reticulum. On Android it is not an arbitration but a lottery:
            // `BluetoothAdapter.getAddress()` returns a constant to the app
            // (`LOCAL_MAC_ADDRESS` — a system permission), while the neighbour's
            // address is real and, moreover, rotates (RPA). Comparing a constant
            // with a rotating value gave different outcomes for the same
            // pair at different times — exactly the lack of determinism the branch was written to
            // avoid. Link dedup relies on
            // `linkedInEitherRole` + `dialing`.
            // `BLE-UNBOUNDED-CONCURRENT-DIAL`: without a cap, a dense air opened
            // as many GATT clients as it managed to scan — the Android stack
            // starts returning 133/GATT_ERROR, and live links suffer
            // together with the new ones.
            if (!shouldDialPeer(
                    alreadyConnected = linkedInEitherRole(addr, centralGatts.values.map { it.device.address }, serverQueues.keys),
                    activeLinks = dialing.size + centralGatts.size,
                    maxLinks = MAX_CENTRAL_LINKS,
                )
            ) {
                Timber.d(
                    "BLE central: %s skipped (already linked or ceiling %d)",
                    addr,
                    MAX_CENTRAL_LINKS,
                )
                if (!linkedInEitherRole(addr, centralGatts.values.map { it.device.address }, serverQueues.keys) &&
                    !dialing.containsKey(addr)
                ) {
                    evictQuietCentralLink()
                }
                return
            }
            val now = SystemClock.elapsedRealtime()
            if (!missingService.mayDial(addr, now) || !failedHandshakes.mayDial(addr, now)) return
            if (!unreachedDials.mayDial(addr, now) || !lingeringLinks.mayDial(addr, now)) return
            if (dialing.putIfAbsent(addr, true) != null) return
            Timber.i("BLE central: dial addr=%s links=%d", pseud(addr), dialing.size + centralGatts.size)
            // TASK-277: a dial the stack refused leaves no callback to clear
            // its `dialing` entry, which would hold a link slot for good.
            // TASK-473: nor does one the stopped radio does not make.
            if (openGatts.dial { device.connectGatt(context, false, gattClientCallback) } == null) {
                Timber.w("BLE central: dial not made addr=%s radio=%b", pseud(addr), started)
                dialing.remove(addr)
            }
        }

        override fun onScanFailed(errorCode: Int) {
            Timber.w("BLE scan failed: %d", errorCode)
            BleRadioHealth.scanFailed(errorCode)
        }
    }

    /**
     * TASK-494: the cap is full and another Min peripheral is in range: the link
     * quiet longest, if quiet past [HELD_LINK_QUIET_MS], gives way ([quietLinkToEvict]).
     * Its disconnect callback frees the slot; a later scan result dials the new peer.
     */
    @SuppressLint("MissingPermission")
    private fun evictQuietCentralLink() {
        val quiet = quietLinkToEvict(centralLastInbound, SystemClock.elapsedRealtime(), HELD_LINK_QUIET_MS) ?: return
        // Taken out first, so the next scan result does not pick it again.
        centralLastInbound.remove(quiet)
        val gatt = centralGatts[quiet] ?: return
        Timber.i("BLE central: cap full, quiet link gives way addr=%s", pseud(gatt.device.address))
        runCatching { gatt.disconnect() }
    }


    /** TASK-832: [BluetoothGatt.discoverServices], timed for the miss line. */
    @SuppressLint("MissingPermission")
    private fun discover(gatt: BluetoothGatt) {
        discoveryAskedAt[gatt.device.address] = SystemClock.elapsedRealtime()
        gatt.discoverServices()
    }

    /**
     * TASK-832: discovery found no Identity-char. The line says what it found,
     * in numbers and flags the journal keeps: how many services, whether ours
     * is among them and how many characteristics it has, and how long the
     * discovery took — under one ATT round trip it came from the stack's
     * cache, not from the peer. Then [missingServiceStep]: the first miss on a
     * link asks the peer again past the cache, a second gives way and pauses
     * the peer's dials ([MissingServiceBackoff]).
     */
    @SuppressLint("MissingPermission")
    private fun onIdentityCharMissing(gatt: BluetoothGatt) {
        val addr = gatt.device.address
        val services = gatt.services.orEmpty()
        val ours = gatt.getService(SERVICE_UUID)
        val askedAt = discoveryAskedAt[addr]
        val refreshed = addr in refreshedLinks
        Timber.w(
            "BLE central: no Identity-char services=%d min_service=%b min_chars=%d discovery_ms=%d refreshed=%b addr=%s",
            services.size,
            ours != null,
            ours?.characteristics?.size ?: 0,
            askedAt?.let { SystemClock.elapsedRealtime() - it } ?: -1L,
            refreshed,
            pseud(addr),
        )
        val taken = !refreshed && refreshGattCache(gatt)
        when (missingServiceStep(refreshedOnThisLink = refreshed, refreshTaken = taken)) {
            MissingServiceStep.REFRESH_AND_REDISCOVER -> {
                refreshedLinks.add(addr)
                Timber.i("BLE central: GATT cache dropped, discovering again addr=%s", pseud(addr))
                scope.launch {
                    delay(REFRESH_SETTLE_MS)
                    runCatching { discover(gatt) }
                        .onFailure { Timber.w(it, "BLE central: discovery after refresh failed") }
                }
            }
            MissingServiceStep.DISCONNECT_AND_BACK_OFF -> {
                missingService.missed(addr, SystemClock.elapsedRealtime())
                Timber.w("BLE central: no Min service — disconnecting, dials paused addr=%s", pseud(addr))
                runCatching { gatt.disconnect() }
            }
        }
    }

    /**
     * TASK-832: drop the stack's cached GATT table of the peer
     * (`BluetoothGatt.refresh`, hidden API reached by reflection). `false`
     * when the stack refuses it or the method is not there.
     */
    private fun refreshGattCache(gatt: BluetoothGatt): Boolean =
        runCatching { gatt.javaClass.getMethod("refresh").invoke(gatt) as? Boolean ?: false }
            .onFailure { Timber.w("BLE central: GATT refresh unavailable: %s", it.javaClass.simpleName) }
            .getOrDefault(false)

    /**
     * TASK-901: end a central connection the peer has gone silent on. The stack may tell
     * nothing back: on a Redmi Note 8 Pro such a connection outlived its ACL, and while
     * it was open the answers of our own GATT server did not reach that peer (5 reads of
     * 9, against 1 of 27 without it, 2026-12-28). So without a callback it is closed.
     */
    @SuppressLint("MissingPermission")
    private fun dropCentral(gatt: BluetoothGatt) {
        runCatching { gatt.disconnect() }
        scope.launch {
            delay(DISCONNECT_CALLBACK_MS)
            if (!openGatts.holds(gatt)) return@launch
            Timber.w("BLE central: no word of the disconnect — closed addr=%s", pseud(gatt.device.address))
            centralGone(gatt)
        }
    }

    /** [gatt] is disconnected: its traces are cleared, the core is told, the client is closed. */
    private fun centralGone(gatt: BluetoothGatt) {
        val reached = centralConnects.isUp(gatt.device.address)
        if (reached) lingeringLinks.gaveUp(gatt.device.address, SystemClock.elapsedRealtime())
        centralConnects.gone(gatt.device.address)
        refreshedLinks.remove(gatt.device.address)
        identityReads.ended(gatt.device.address)
        centralHandshakes.ended(gatt.device.address)
        discoveryAskedAt.remove(gatt.device.address)
        centralQueues.remove(gatt.device.address)?.close()
        centralPreClaimDropLogged.remove(gatt.device.address)
        val peerHex = centralDisconnectCleanup(
            gatt.device.address,
            gatt,
            auth,
            dialing,
            pendingChallengeNonce,
            pendingPeerId,
            pendingMtu,
            centralGatts,
        )
        centralLabelByAddr.remove(gatt.device.address)
        // TASK-867: no peer means the dial ended short of a finished handshake.
        if (peerHex == null) {
            val pauses = if (reached) failedHandshakes else unreachedDials
            pauses.missed(gatt.device.address, SystemClock.elapsedRealtime())
        }
        if (peerHex != null) {
            centralTx.remove(peerHex)
            centralMtu.remove(peerHex)
            centralLastInbound.remove(peerHex)
            centralLastAlive.remove(peerHex)
            centralLastAsked.remove(peerHex)
            hexToBytes(peerHex)?.let { pid ->
                scope.launch {
                    runCatching { nodeApi.blePeerDisconnected(pid) }
                        .onFailure { Timber.w(it, "BLE central: blePeerDisconnected failed") }
                }
            }
        }
        openGatts.ended(gatt)
    }

    private val gattClientCallback = object : android.bluetooth.BluetoothGattCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(
            gatt: BluetoothGatt,
            status: Int,
            newState: Int,
        ) {
            // TASK-461: `status` is where 133 (GATT_ERROR) shows; it was never written.
            Timber.i(
                "BLE central: connection state=%d status=%d addr=%s",
                newState, status, pseud(gatt.device.address),
            )
            when (newState) {
                BluetoothProfile.STATE_CONNECTED ->
                    if (!centralConnects.connected(gatt.device.address)) {
                        // TASK-635: a repeat on a connection already up would run the
                        // handshake again, and its refused challenge drops the ACL.
                        Timber.i("BLE central: repeated connected state ignored addr=%s", pseud(gatt.device.address))
                    } else {
                        centralHandshakes.asked(gatt.device.address) {
                            Timber.w(
                                "BLE central: handshake not over in %d ms addr=%s — disconnect",
                                CENTRAL_HANDSHAKE_MS, pseud(gatt.device.address),
                            )
                            dropCentral(gatt)
                        }
                        if (!gatt.requestMtu(MAX_MTU)) {
                            Timber.w("BLE central: requestMtu refused addr=%s", pseud(gatt.device.address))
                        }
                    }
                BluetoothProfile.STATE_DISCONNECTED -> centralGone(gatt)
            }
        }

        /**
         * TASK-894: the services over there changed (Android 12+), which is what Min
         * stopping or starting anew looks like from here. Another app there does it too,
         * so the link is asked, not dropped; behind data the answer may come late.
         */
        @SuppressLint("MissingPermission")
        override fun onServiceChanged(gatt: BluetoothGatt) {
            Timber.i("BLE central: services changed there addr=%s", pseud(gatt.device.address))
            askOldLinkTo(gatt.device, GATT_OP_TIMEOUT_MS)
        }

        @SuppressLint("MissingPermission")
        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            Timber.i("BLE central: MTU mtu=%d status=%d addr=%s", mtu, status, pseud(gatt.device.address))
            if (!centralConnects.mtuKnown(gatt.device.address)) {
                Timber.i("BLE central: repeated MTU ignored addr=%s", pseud(gatt.device.address))
                return
            }
            if (status == BluetoothGatt.GATT_SUCCESS) {
                pendingMtu[gatt.device.address] = mtu.coerceIn(MIN_MTU, MAX_MTU)
                discover(gatt)
                return
            }
            // MTU negotiation failed — we work on the default MTU and
            // do not cache the bogus value.
            Timber.w("BLE central: MTU negotiation failed status=%d", status)
            // BLE-IDENTITY-CHAR-MTU: at the default 23 B the READ response fits
            // MIN_MTU-1 = 22 B, and since 2026-08 the address takes 24 ⇒ the Identity char
            // arrives truncated and the handshake dies on the length check anyway —
            // the outcome is already known here, so we disconnect at once instead of
            // spending discoverServices()+readCharacteristic() on a link
            // that has no chance of reaching Authed.
            if (mtuFailureDisposition(MIN_MTU, ID_LEN) == MtuFailureDisposition.DISCONNECT) {
                Timber.w(
                    "BLE central: default MTU %d carries %d B in READ, but the address takes %d — " +
                        "Identity-char will be truncated, disconnecting without waiting for the handshake",
                    MIN_MTU, maxReadPayload(MIN_MTU), ID_LEN,
                )
                runCatching { gatt.disconnect() }
                return
            }
            discover(gatt)
        }

        @SuppressLint("MissingPermission")
        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                Timber.w("BLE central: service discovery failed status=%d — disconnect", status)
                runCatching { gatt.disconnect() }
                return
            }
            val idCh = gatt.getService(SERVICE_UUID)
                ?.getCharacteristic(IDENTITY_CHAR_UUID)
            if (idCh == null) {
                onIdentityCharMissing(gatt)
                return
            }
            missingService.found(gatt.device.address)
            // Android central: an explicit read of the Identity char (there is no
            // analogue: without it the peripheral's identity is unknown at connect).
            identityReads.asked(gatt.device.address) {
                Timber.w(
                    "BLE central: identity read unanswered for %d ms addr=%s — disconnect",
                    IDENTITY_ANSWER_MS, pseud(gatt.device.address),
                )
                dropCentral(gatt)
            }
            gatt.readCharacteristic(idCh)
        }

        @SuppressLint("MissingPermission")
        @Suppress("DEPRECATION")
        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            if (characteristic.uuid != IDENTITY_CHAR_UUID) return
            identityReads.ended(gatt.device.address)
            if (status != BluetoothGatt.GATT_SUCCESS) {
                Timber.w("BLE central: identity read failed status=%d — disconnect", status)
                runCatching { gatt.disconnect() }
                return
            }
            @Suppress("DEPRECATION")
            val peerId = characteristic.value ?: return
            if (peerId.size != ID_LEN) {
                warnIdentityLength(gatt, peerId.size)
                runCatching { gatt.disconnect() }
                return
            }
            beginCentralAuth(gatt, peerId)
        }

        // API33+ overload: the value is passed explicitly.
        @SuppressLint("MissingPermission")
        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int,
        ) {
            if (characteristic.uuid != IDENTITY_CHAR_UUID) return
            identityReads.ended(gatt.device.address)
            if (status != BluetoothGatt.GATT_SUCCESS) {
                Timber.w("BLE central: identity read failed status=%d — disconnect", status)
                runCatching { gatt.disconnect() }
                return
            }
            if (value.size != ID_LEN) {
                warnIdentityLength(gatt, value.size)
                runCatching { gatt.disconnect() }
                return
            }
            beginCentralAuth(gatt, value)
        }

        @SuppressLint("MissingPermission")
        override fun onDescriptorWrite(
            gatt: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int,
        ) {
            // TASK-461: every CCCD write goes through the connection's queue, which hands
            // the status to the step that issued it (and that step decides on a disconnect).
            val target = descriptor.characteristic?.uuid
            if (centralQueues[gatt.device.address]?.complete(GattOpKind.WRITE_DESCRIPTOR, target, status) != true) {
                Timber.w(
                    "BLE central: descriptor callback with nothing in flight addr=%s status=%d",
                    pseud(gatt.device.address), status,
                )
            }
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            // TASK-461: the callback the next write on this connection waits for. There
            // was no override at all: the proof, the TX CCCD and the RX label went out in
            // a row, and the busy stack refused the last two (desktop: 0 of 6 arrived).
            val target = characteristic.uuid
            if (centralQueues[gatt.device.address]?.complete(GattOpKind.WRITE_CHARACTERISTIC, target, status) != true) {
                Timber.w(
                    "BLE central: write callback with nothing in flight addr=%s status=%d",
                    pseud(gatt.device.address), status,
                )
            }
        }

        @SuppressLint("MissingPermission")
        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            @Suppress("DEPRECATION")
            val data = characteristic.value ?: return
            when (characteristic.uuid) {
                AUTH_RESPONSE_CHAR_UUID -> handleAuthResponse(gatt, data)
                TX_CHAR_UUID -> dispatchInbound(gatt, data)
            }
        }

        // API33+ overload.
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            when (characteristic.uuid) {
                AUTH_RESPONSE_CHAR_UUID -> handleAuthResponse(gatt, value)
                TX_CHAR_UUID -> dispatchInbound(gatt, value)
            }
        }
    }

    /** Map device.address → the nonce the queued AUTH_CHALLENGE write takes. */
    private val pendingChallengeNonce = ConcurrentHashMap<String, ByteArray>()
    /** Map device.address → claimed peer identity-hash ([ID_LEN] bytes, the address width). */
    private val pendingPeerId = ConcurrentHashMap<String, ByteArray>()

    private val pendingMtu = ConcurrentHashMap<String, Int>()

    /**
     * SEC-BLE central step 1 — after the READ of the Identity char: stash the claimed
     * peer id, generate a 32B nonce and queue the steps up to the challenge.
     *
     * TASK-461: the order is the desktop central's, measured to pass against a 0.0.17
     * phone 3 of 3 — RX label, AUTH_RESPONSE CCCD, TX CCCD, AUTH_CHALLENGE — each issued
     * only after the previous one's callback ([GattOpQueue]):
     * - the label BEFORE the challenge, because the 0.0.17 peripheral refuses a challenge
     *   that comes first (0 of 6 answered); this build's peripheral takes either order;
     * - AUTH_RESPONSE before the challenge, otherwise the instant notify is lost;
     * - TX before the proof, because the peripheral may notify its first chunk as soon as
     *   the proof lands. A CCCD proves nothing, so this opens nothing before `Authed`.
     */
    @SuppressLint("MissingPermission")
    private fun beginCentralAuth(gatt: BluetoothGatt, peerId: ByteArray) {
        val addr = gatt.device.address
        Timber.i(
            "BLE central: IDENTITY read addr=%s len=%d mtu=%d",
            pseud(addr), peerId.size, pendingMtu[addr] ?: MIN_MTU,
        )
        val svc = gatt.getService(SERVICE_UUID)
        val rx = svc?.getCharacteristic(RX_CHAR_UUID)
        val tx = svc?.getCharacteristic(TX_CHAR_UUID)
        val authResp = svc?.getCharacteristic(AUTH_RESPONSE_CHAR_UUID)
        val authChal = svc?.getCharacteristic(AUTH_CHALLENGE_CHAR_UUID)
        val authRespCccd = authResp?.getDescriptor(CCCD_UUID)
        val txCccd = tx?.getDescriptor(CCCD_UUID)
        if (rx == null || tx == null || authResp == null || authChal == null ||
            authRespCccd == null || txCccd == null
        ) {
            Timber.w("BLE central: peripheral without the Min GATT profile addr=%s — disconnect", pseud(addr))
            runCatching { gatt.disconnect() }
            return
        }
        // TASK-635: a label a live link holds is the same phone under another address;
        // no challenge is sent on this connection, it would reset the peer's state for us.
        if (centralLabelHeldElsewhere(centralGatts, serverLabelByAddr, peerId.toHex(), gatt)) {
            Timber.i("BLE central: IDENTITY label held by a live link — no handshake, disconnect %s", pseud(addr))
            runCatching { gatt.disconnect() }
            return
        }
        pendingPeerId[addr] = peerId
        pendingChallengeNonce[addr] = auth.centralOnIdentityClaimed(addr, peerId.toHex())
        val queue = newQueue().also { centralQueues.put(addr, it)?.close() }

        // `BLE-IDENTITY-CHAR-WORLD-READABLE`: the write to RX carries a one-off label
        // of this connection, not the real `ownId`. With response: the queue moves on
        // its callback, and a refusal is seen.
        val label = linkLabel(addr, ::mintLinkLabel, centralLabelByAddr)
        centralStep(gatt, queue, BleStep.RX_LABEL, GattOpKind.WRITE_CHARACTERISTIC, RX_CHAR_UUID, label.size) {
            writeChar(gatt, rx, label, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT)
        }
        centralStep(gatt, queue, BleStep.AUTH_RESPONSE_CCCD, GattOpKind.WRITE_DESCRIPTOR, AUTH_RESPONSE_CHAR_UUID, CCCD_LEN) {
            enableNotify(gatt, authResp, authRespCccd)
        }
        centralStep(gatt, queue, BleStep.TX_CCCD, GattOpKind.WRITE_DESCRIPTOR, TX_CHAR_UUID, CCCD_LEN) {
            enableNotify(gatt, tx, txCccd)
        }
        centralStep(
            gatt, queue, BleStep.AUTH_CHALLENGE, GattOpKind.WRITE_CHARACTERISTIC, AUTH_CHALLENGE_CHAR_UUID,
            BleChallengeStateMachine.NONCE_LEN,
        ) {
            val nonce = pendingChallengeNonce.remove(addr) ?: return@centralStep GattOpQueue.REFUSED
            writeChar(gatt, authChal, nonce, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT)
        }
        // → AUTH_RESPONSE NOTIFY → handleAuthResponse.
    }

    /**
     * TASK-461: queue one handshake step. Its end is logged with the status; a failure
     * closes the queue and drops the link, since the handshake cannot get through
     * without the step (the old code issued these without reading any code).
     */
    @SuppressLint("MissingPermission")
    private fun centralStep(
        gatt: BluetoothGatt,
        queue: GattOpQueue,
        step: BleStep,
        kind: GattOpKind,
        target: UUID,
        len: Int,
        onOk: () -> Unit = {},
        issue: () -> Int,
    ) {
        val addr = gatt.device.address
        queue.enqueue(
            GattOpQueue.Op(kind, target, issue) { status ->
                when (status) {
                    BluetoothGatt.GATT_SUCCESS -> {
                        Timber.i("BLE central: %s written addr=%s len=%d", step, pseud(addr), len)
                        onOk()
                    }
                    GattOpQueue.CLOSED -> Unit
                    else -> {
                        Timber.w("BLE central: %s failed addr=%s status=%d — disconnect", step, pseud(addr), status)
                        queue.close()
                        runCatching { gatt.disconnect() }
                    }
                }
            },
        )
    }

    /**
     * SEC-BLE central step 2 — AUTH_RESPONSE NOTIFY arrived (combined,
     * [BleChallengeStateMachine.COMBINED_RESPONSE_LEN]B). Verify
     * sig + identity hash through the FSM. On success the peripheral proved ITSELF — but we
     * have not yet proved ourselves TO IT (`SEC-BLE-SYMMETRIC-AUTH`): we sign
     * the trailing peer_nonce and WRITE it to AUTH_PEER_RESPONSE; finishCentralHandshake
     * runs on that write's callback (TASK-461). On failure — disconnect.
     */
    @SuppressLint("MissingPermission")
    private fun handleAuthResponse(gatt: BluetoothGatt, payload: ByteArray) {
        val addr = gatt.device.address
        Timber.i("BLE central: AUTH_RESPONSE received addr=%s len=%d", pseud(addr), payload.size)
        val peerId = pendingPeerId[addr] ?: run {
            Timber.w("BLE central: AUTH_RESPONSE without pending peer (addr=%s)", pseud(addr))
            runCatching { gatt.disconnect() }
            return
        }
        when (val r = auth.centralOnResponse(addr, payload)) {
            is BleChallengeStateMachine.AuthResult.Ok -> {
                // `BLE-IDENTITY-CHAR-WORLD-READABLE`: the pair is one-off,
                // `r.addressVerified` is always `false` — recognising the permanent
                // counterpart is decided by the layer above (contact card / bundle), not by BLE.
                pendingChallengeNonce.remove(addr)

                // `SEC-BLE-SYMMETRIC-AUTH`: the peripheral put a counter-nonce
                // into the tail of the combined response — now it is our turn to prove to it
                // ownership of the claimed `peerId`.
                val peerNonce = payload.copyOfRange(
                    BleChallengeStateMachine.RESPONSE_LEN,
                    BleChallengeStateMachine.COMBINED_RESPONSE_LEN,
                )
                val proof = try {
                    auth.buildPeerProof(peerNonce)
                } catch (t: Throwable) {
                    Timber.w(t, "BLE central: could not sign peer proof addr=%s", pseud(addr))
                    runCatching { gatt.disconnect() }
                    return
                }
                val peerRespCh = gatt.getService(SERVICE_UUID)?.getCharacteristic(AUTH_PEER_RESPONSE_CHAR_UUID)
                val queue = centralQueues[addr]
                if (peerRespCh == null || queue == null) {
                    Timber.w(
                        "BLE central: no AUTH_PEER_RESPONSE or no queue addr=%s char=%b — disconnect",
                        pseud(addr), peerRespCh != null,
                    )
                    runCatching { gatt.disconnect() }
                    return
                }
                // TASK-461: the peer is connected only once the proof is written —
                // the old code announced it right after issuing the write.
                centralStep(
                    gatt, queue, BleStep.AUTH_PEER_RESPONSE, GattOpKind.WRITE_CHARACTERISTIC,
                    AUTH_PEER_RESPONSE_CHAR_UUID, proof.size,
                    onOk = { finishCentralHandshake(gatt, peerId) },
                ) {
                    writeChar(gatt, peerRespCh, proof, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT)
                }
            }
            is BleChallengeStateMachine.AuthResult.Reject -> {
                if (unaskedAnswer(r)) {
                    Timber.i("BLE central: AUTH_RESPONSE nobody asked for ignored addr=%s", pseud(addr))
                    return
                }
                Timber.w(
                    "BLE central: auth rejected addr=%s reason=%s state=%s",
                    pseud(addr), r.reason, r.state,
                )
                pendingPeerId.remove(addr)
                pendingChallengeNonce.remove(addr)
                runCatching { gatt.disconnect() }
            }
        }
    }

    /**
     * `BLE-IDENTITY-CHAR-MTU`: explain the disconnect, not just perform it.
     * A truncation by MTU and "the peer sent garbage" give the same symptom, but are handled
     * differently, so we tell them apart in the message. Without this, on hardware one sees
     * only a silent "BLE does not work".
     */
    @SuppressLint("MissingPermission")
    private fun warnIdentityLength(gatt: BluetoothGatt, got: Int) {
        // The default here is MIN_MTU, not DEFAULT_MTU: an empty `pendingMtu` means
        // "the negotiation failed", and then the ATT minimum of 23 really applies.
        // DEFAULT_MTU (185) is the optimistic fragmenter size; for diagnosing
        // truncation it would lie in the safe direction.
        val mtu = pendingMtu[gatt.device.address] ?: MIN_MTU
        val fits = maxReadPayload(mtu)
        if (got == fits && fits < ID_LEN) {
            Timber.w(
                "BLE central: Identity-char truncated by MTU (%d B at MTU=%d, need %d), addr=%s",
                got, mtu, ID_LEN, pseud(gatt.device.address),
            )
        } else {
            Timber.w(
                "BLE central: Identity-char length %d B instead of %d (MTU=%d) — disconnect, addr=%s",
                got, ID_LEN, mtu, pseud(gatt.device.address),
            )
        }
    }

    /**
     * The proof is written (TASK-461: called from its write's callback): take the slot
     * of the label, open the data path and tell the core. The RX label and the TX CCCD
     * went before the challenge ([beginCentralAuth]).
     */
    @SuppressLint("MissingPermission")
    private fun finishCentralHandshake(gatt: BluetoothGatt, peerId: ByteArray) {
        val tx = gatt.getService(SERVICE_UUID)?.getCharacteristic(TX_CHAR_UUID) ?: return
        val peerHex = peerId.toHex()
        if (!claimCentralLabel(centralGatts, serverLabelByAddr, peerHex, gatt)) {
            Timber.w("BLE central: label already held by a live link — drop %s", pseud(gatt.device.address))
            runCatching { gatt.disconnect() }
            return
        }
        centralHandshakes.ended(gatt.device.address)
        failedHandshakes.found(gatt.device.address)
        unreachedDials.found(gatt.device.address)
        centralTx[peerHex] = tx
        centralLastInbound[peerHex] = SystemClock.elapsedRealtime()
        val mtu = pendingMtu[gatt.device.address] ?: DEFAULT_MTU
        centralMtu[peerHex] = mtu
        Timber.i("BLE central: peer connected addr=%s mtu=%d", pseud(gatt.device.address), mtu)
        scope.launch {
            runCatching { nodeApi.blePeerConnected(peerId, mtu.toUShort()) }
                .onFailure { Timber.w(it, "BLE central: blePeerConnected failed") }
        }
    }

    private fun dispatchInbound(gatt: BluetoothGatt, data: ByteArray) {
        // SEC-BLE gate: the identity is taken from the state of THIS connection. The former
        // reverse lookup in `centralGatts` went through the key "claimed id"
        // (`BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`).
        // TASK-461 review: and only once this connection holds the label's slot
        // ([centralIngressPeer]); `Authed` comes at the response, the claim at the
        // proof's write callback, and the TX CCCD is on from before the challenge.
        val authed = auth.centralAuthedPeer(gatt.device.address)
        val peerHex = centralIngressPeer(authed, centralGatts, gatt) ?: run {
            if (centralPreClaimDropLogged.add(gatt.device.address)) {
                Timber.i(
                    "BLE central: TX data before the link is ours dropped addr=%s authed=%b",
                    pseud(gatt.device.address), authed != null,
                )
            }
            return
        }
        centralLastInbound[peerHex] = SystemClock.elapsedRealtime()
        hexToBytes(peerHex)?.let { pid -> inbound?.put(pid, data) }
    }

    // ---- utilities ----

    /** TASK-461: a GATT step by name, for the log (the journal keeps enum names). */
    private enum class BleStep {
        RX_LABEL,
        AUTH_RESPONSE_CCCD,
        TX_CCCD,
        AUTH_CHALLENGE,
        AUTH_PEER_RESPONSE,
        RX_DATA,
        TX_DATA,
    }

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it) }

    private fun hexToBytes(hex: String): ByteArray? =
        runCatching {
            ByteArray(hex.length / 2) {
                hex.substring(it * 2, it * 2 + 2).toInt(16).toByte()
            }
        }.getOrNull()

    companion object {
        // GATT constants — checked non-circularly against the source
        // `torlando-tech/ble-reticulum` `BLEInterface.py`/`BLEGATTServer.py`
        // (MIT, porting the constants is permitted; the service UUID in the protocol doc and in
        // `config_example.toml` diverged — the doc was right).
        val SERVICE_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e3")
        val RX_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e5")
        val TX_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e4")
        val IDENTITY_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e6")
        /** SEC-BLE: 32B nonce from the central (WRITE to the peripheral). */
        val AUTH_CHALLENGE_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e7")
        /**
         * SEC-BLE: `COMBINED_RESPONSE_LEN`B response (NOTIFY) =
         * sig(64)||ed_pub(32)||x25519_pub(32)||peer_nonce(32) = 160 B.
         * `SEC-BLE-SYMMETRIC-AUTH`: the trailing 32 B are the counter-nonce to the
         * central, see [AUTH_PEER_RESPONSE_CHAR_UUID].
         */
        val AUTH_RESPONSE_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e8")
        /**
         * `SEC-BLE-SYMMETRIC-AUTH`: the central WRITEs here 128B
         * sig||ed_pub||x25519_pub — a proof of ownership of the claimed id, backed by the
         * counter-nonce from the tail of the combined AUTH_RESPONSE. Without this step the
         * peripheral used to set `Authed` and register the peer in
         * `serverDeviceById`, having proven only ITS OWN identity
         * (`BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`).
         */
        val AUTH_PEER_RESPONSE_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e9")
        val CCCD_UUID: UUID =
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        /**
         * Width of the identity hash in the GATT exchange (D2: keyed by identity hash,
         * NOT by MAC/RPA). Derived from [AddressWidth] — WIDTH-DRIFT S1:
         * a literal 16 diverged from `ble_peer_id()` on the Rust side, which
         * accepts exactly `ADDRESS_LEN` bytes and otherwise returns InvalidArgument.
         */
        val ID_LEN = AddressWidth.BYTES
        const val DEFAULT_MTU = 185 // ble-reticulum BLEFragmenter default

        /**
         * TASK-461: how long a queued GATT operation waits for its callback. Android's own
         * ATT timeout is 30 s; a local write or notification ends within connection
         * intervals, so a callback still missing after this is lost, and the link is dropped.
         */
        const val GATT_OP_TIMEOUT_MS = 10_000L

        /**
         * TASK-894: how long a peer has to answer [askIfAlive]. The answer comes from its
         * stack within a few connection intervals; the first message waits all this time
         * when nobody is there (measured 10 s of 12.7 s, Redmi Note 8 Pro, 2026-12-27).
         * A wrong verdict costs one dial.
         */
        const val ALIVE_ANSWER_MS = 3_000L

        /**
         * TASK-899: how long our own dial may go on once the neighbour got through to
         * us. A dial that succeeds takes up to 4 s (Redmi Note 8 Pro, 2026-12-28).
         */
        const val HANGING_DIAL_MS = 5_000L

        /**
         * TASK-894: how long a peer has to answer the Identity read ([ReadDeadlines]):
         * twice the slowest good one. A wrong verdict costs one dial.
         */
        const val IDENTITY_ANSWER_MS = 4_000L

        /**
         * TASK-901: how long a central connection may take to its `peer connected`. The
         * slowest of 76 good ones took 2.2 s (Pixel 6a and Redmi Note 8 Pro, 2026-12-28).
         */
        const val CENTRAL_HANDSHAKE_MS = 6_000L

        /** TASK-901: how long the stack has to report a disconnect we asked for. */
        const val DISCONNECT_CALLBACK_MS = 2_000L

        /**
         * TASK-461 review: how long the peripheral waits for the central's proof after its
         * AUTH_RESPONSE. The desktop central gives the whole handshake 15 s; the proof
         * itself follows the response within a connection interval or two.
         */
        const val PROOF_TIMEOUT_MS = 15_000L

        /** TASK-887: a connection reported this soon after the server opened was there before. */
        const val INHERITED_WINDOW_MS = 1_000L

        /** TASK-887: how long such a connection may say nothing ([InheritedLinks]). */
        const val INHERITED_SILENT_MS = 2_000L

        /** TASK-887: the longest wait for a connection given up to end; it took up to 4.2 s. */
        const val LINGERING_LINK_CAP_MS = 4_500L

        /**
         * TASK-472: how long a held central link may carry no data and still count as
         * up when a second connection from its central shows up. A Min node announces
         * every 240 s ± 10 %, and the desktop central of 2026-10-26 wrote to the phone
         * at most 252 s apart on a link (314 gaps, `field-ble-central-{1,2}.log`); two
         * such gaps, as Nearby's lifetime.
         */
        const val HELD_LINK_QUIET_MS = NEARBY_LIFETIME_MS

        /**
         * TASK-862: how long a central link may be quiet before its peer is asked
         * whether Min still runs there, and how often that is looked at. Together with
         * the answer they stay under the minute within which a neighbour that went
         * leaves Nearby (TASK-424 AC#2); a question is one small write and its
         * response on a connection that is up anyway.
         */
        const val ALIVE_QUIET_MS = 40_000L
        const val ALIVE_CHECK_MS = 10_000L

        /**
         * TASK-894: how long the peer may be silent before data takes the question with it
         * ([askBesideData]). It costs one small write and its answer per such time. The answer
         * may come late behind the data, so it has the usual [GATT_OP_TIMEOUT_MS]: a peer
         * that was restarted refuses at once, and only that has to be quick.
         */
        const val ASK_BESIDE_DATA_MS = 2_000L

        /** Bytes of a CCCD value (`ENABLE_NOTIFICATION_VALUE`), for the log. */
        private const val CCCD_LEN = 2

        /**
         * `BLE-UNBOUNDED-CONCURRENT-DIAL`: the cap on simultaneous central links.
         * The number is not this project's empiricism but a known limit of the Android stack
         * (7 simultaneous LE connections per controller on most chipsets);
         * we stay below it so that room is left for incoming ones. The criterion for
         * revisiting it is the count of `status=133` in the log on a dense bench.
         */
        const val MAX_CENTRAL_LINKS = 4

        /**
         * TASK-832: the first pause of dials to a peer whose service is
         * missing, doubled with each miss in a row ([MissingServiceBackoff]).
         * The scan redials such a peer every ~6.5 s without it.
         */
        const val MISSING_SERVICE_BASE_MS = 30_000L

        /** TASK-832: the longest such pause; the peer is still dialled after it. */
        const val MISSING_SERVICE_CAP_MS = 600_000L

        /**
         * TASK-867: the first pause of dials to a peer after a dial that ended short of a
         * finished handshake, and the longest one. Short at first, because one failed
         * connect is ordinary on Android; a peer that keeps refusing is dialled once a
         * minute, where the stand saw 240.
         */
        const val FAILED_HANDSHAKE_BASE_MS = 2_000L
        const val FAILED_HANDSHAKE_CAP_MS = 60_000L

        /** TASK-887: the first pause after a dial that never connected; doubles as the others do. */
        const val UNREACHED_DIAL_BASE_MS = 250L

        /**
         * TASK-832: the wait between the GATT cache refresh and the next
         * discovery; the refresh is queued in the stack, and a discovery asked
         * at once may still be served from the old table.
         */
        const val REFRESH_SETTLE_MS = 600L
        const val MIN_MTU = 23
        const val MAX_MTU = 517

        /**
         * How many value bytes fit into one ATT READ response at a given MTU.
         * `ATT_READ_RSP` = opcode(1) ‖ value, hence −1.
         *
         * A function, not a number: `BLE-IDENTITY-CHAR-MTU` arose precisely because
         * "always fits" was true for 16 bytes and silently stopped being
         * true for 24.
         */
        fun maxReadPayload(mtu: Int): Int = mtu - 1
    }
}
