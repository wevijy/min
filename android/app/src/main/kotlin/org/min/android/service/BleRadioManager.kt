// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.Manifest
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
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import androidx.core.content.ContextCompat
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.min.android.AddressWidth
import timber.log.Timber
import uniffi.min_ffi.NodeApi

/**
 * `BLE-GATT-READ-IGNORES-OFFSET`: the tail of the characteristic value for ATT
 * READ_BLOB. `null` means the offset is past the end of the value, so the response goes out as
 * `GATT_INVALID_OFFSET`, not silently the start of the buffer again.
 *
 * A separate function, not an expression in the callback: the callback pulls in the BLE stack and
 * cannot be unit-tested, while the offset arithmetic can be (same trick as
 * [BleChallengeStateMachine], extracted from this file for the test).
 */
internal fun attReadSlice(value: ByteArray, offset: Int): ByteArray? =
    if (offset < 0 || offset > value.size) null else value.copyOfRange(offset, value.size)

/** Identity hash in lowercase hex. Kept apart from the [BleRadioManager] member so that
 *  extracted decisions do not pull the class (and with it the BLE stack) into unit tests. */
internal fun ByteArray.bleIdHex(): String = joinToString("") { "%02x".format(it) }

/**
 * `BLE-IDENTITY-CHAR-WORLD-READABLE`: a one-off label for the GATT connection
 * instead of the stable `ownId`. Minted EXACTLY once per `deviceAddr` (via
 * [cache]) and then returned with the same value. Otherwise repeated READs of the
 * Identity char at different offsets ([attReadSlice]) would slice DIFFERENT buffers, and
 * the first write to RX and the later read of the Identity char on the same connection
 * would disagree.
 *
 * A pure function for testing (same trick as [attReadSlice],
 * [registerAuthedServerPeer]): the caller supplies [mint] and [cache] itself,
 * so the source of randomness is checked without the BLE stack.
 */
internal fun linkLabel(
    deviceAddr: String,
    mint: () -> ByteArray,
    cache: MutableMap<String, ByteArray>,
): ByteArray = cache.getOrPut(deviceAddr, mint)

/**
 * The real source of [linkLabel]: `SecureRandom`, width
 * [AddressWidth.BYTES] (the same width `ownId` had, so `attReadSlice`/
 * `warnIdentityLength`/`BLE-IDENTITY-CHAR-MTU` stay unaffected).
 */
internal fun mintLinkLabel(): ByteArray =
    ByteArray(AddressWidth.BYTES).also { SecureRandom().nextBytes(it) }

/**
 * `BLE-EGRESS-NO-AUTH-GATE`, central side: may an outgoing chunk be written to the
 * RX of a peer we connected to?
 *
 * The old pump asked nothing about this: authentication gated receiving but not
 * sending, so the node's traffic went to a side that had not proven it owns the key.
 * The decision was moved out of the pump, because the pump pulls in `NodeApi` and GATT,
 * while the question itself is pure (same trick as [attReadSlice]).
 */
internal fun egressToLinkedPeripheralAllowed(
    auth: BleChallengeStateMachine,
    deviceAddr: String,
): Boolean = auth.centralIsAuthed(deviceAddr)

/**
 * `BLE-EGRESS-NO-AUTH-GATE`, peripheral side: may a NOTIFY be sent to a
 * central that connected to us?
 *
 * A CCCD subscription (`subscribed`) proves nothing: anyone who can reach the GATT
 * server can set it. The previous revision looked at that alone.
 */
internal fun egressToSubscribedCentralAllowed(
    auth: BleChallengeStateMachine,
    deviceAddr: String,
    subscribed: Boolean,
): Boolean = subscribed && auth.peripheralIsAuthed(deviceAddr)

/**
 * `BLE-UNBOUNDED-CONCURRENT-DIAL`: whether to open one more central connection.
 *
 * `activeLinks` = links being dialed + links already established. Without a cap, a dense air
 * opened as many GATT clients as it managed to scan, and the Android stack
 * started returning `status=133` and dropped the live links as well.
 *
 * `BLE-MAC-ARBITRATION-DEAD`: the decision deliberately has **no** MAC input. The
 * ordering "the smaller MAC initiates connect" was here, but it was not an arbitration:
 * `BluetoothAdapter.getAddress()` returns a constant to our own app, while a neighbour's
 * address is real and rotates.
 */
internal fun shouldDialPeer(
    alreadyConnected: Boolean,
    activeLinks: Int,
    maxLinks: Int,
): Boolean = !alreadyConnected && activeLinks < maxLinks

/** `BLE-PREPARED-WRITE-UNHANDLED`: what to do with a fragment of an ATT write. */
internal enum class BleWriteDisposition {
    /** A normal write: we run the protocol. */
    PROCESS,

    /** Prepared write: queued in the controller until EXECUTE. Our protocol does not use long
     *  writes, so we answer `GATT_REQUEST_NOT_SUPPORTED`.
     *  The previous revision executed such a fragment at once, as a plain
     *  write, so the protocol went through twice and in the wrong order. */
    REJECT_UNSUPPORTED,
}

internal fun preparedWriteDisposition(preparedWrite: Boolean): BleWriteDisposition =
    if (preparedWrite) BleWriteDisposition.REJECT_UNSUPPORTED else BleWriteDisposition.PROCESS

/** `BLE-IDENTITY-CHAR-MTU`: what to do with the link after a failed MTU negotiation. */
internal enum class MtuFailureDisposition {
    /** `mtu` still carries `idLen` bytes in the READ response, so we carry on as usual. */
    PROCEED,

    /** The identity char is guaranteed to be cut at this MTU, so carrying the link on to
     *  `discoverServices()`/`readCharacteristic()` is pointless: it spends two
     *  round-trips on an outcome that is already known here. */
    DISCONNECT,
}

/**
 * `BLE-IDENTITY-CHAR-MTU`: the outcome is already known in `onMtuChanged`, not via
 * two callbacks on a truncated `onCharacteristicRead`. We compute it here, with a
 * direct function rather than only a log line, so the behaviour is checkable by a test.
 */
internal fun mtuFailureDisposition(mtu: Int, idLen: Int): MtuFailureDisposition =
    if (BleRadioManager.maxReadPayload(mtu) < idLen) {
        MtuFailureDisposition.DISCONNECT
    } else {
        MtuFailureDisposition.PROCEED
    }

/**
 * Registering the peer in the outgoing routing map AFTER the FSM has recognised
 * the connection as `Authed`. Extracted into its own function for the same reason as
 * the other decisions in this file: the `put` itself cannot be checked on a device,
 * while the question "should we even get here?" has the answer yes
 * (`BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`).
 *
 * The function gates nothing itself: it does what the inline statement
 * `serverDeviceById[peer.toHex()] = device` used to do (an unconditional `put` that
 * evicts the previous entry under this key). The gate lives in the CALLER: before the fix
 * for `SEC-BLE-SYMMETRIC-AUTH`, the caller reached this point having proven only ITS OWN
 * identity (the peripheral answered the central's challenge), while the central's identity,
 * the claimed `peerIdHex`, was not checked at all. It returns the evicted entry (or `null`),
 * so the caller and the tests see the price of the call as a number,
 * not as "fell / did not fall".
 */
internal fun <D : Any> registerAuthedServerPeer(
    peerIdHex: String,
    device: D,
    serverDeviceById: ConcurrentMap<String, D>,
): D? = serverDeviceById.put(peerIdHex, device)

/**
 * Analysis of a disconnect on the server-side (peripheral) leg. Returns the id of the peer
 * whose disconnect must be reported to the core, or `null`.
 *
 * Three backlog lines converge here:
 * * `BLE-PEER-DISCONNECT-UNAUTHENTICATED` — we notify the core only if the peer was
 *   authenticated. The old condition checked `peer != null`, i.e. what the neighbour itself
 *   wrote first with an `ID_LEN`-byte write. An unauthenticated neighbour's disconnect
 *   dropped the victim's live link. The FSM response is read **before**
 *   `forgetPeripheral`, otherwise it has already been erased.
 * * `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION` — only **its own** pair is removed from the
 *   routing map (two-argument `remove`), otherwise the entry of a peer whose id this
 *   neighbour claimed as its own would go too.
 * * `BLE-MTU-MAPS-NEVER-EVICTED` — `serverMtu` loses the address here; previously there was
 *   no `remove` on any path, and the map grew with a rotating RPA.
 *
 * Generalised over the device type, so that the test can substitute a string for
 * `BluetoothDevice`.
 */
internal fun <D : Any> serverDisconnectCleanup(
    deviceAddr: String,
    device: D,
    auth: BleChallengeStateMachine,
    serverPeerByAddr: MutableMap<String, ByteArray>,
    serverSubscribed: MutableMap<String, Boolean>,
    serverAuthRespSubscribed: MutableMap<String, Boolean>,
    serverMtu: MutableMap<String, Int>,
    serverDeviceById: ConcurrentMap<String, D>,
): ByteArray? {
    val wasAuthed = auth.peripheralIsAuthed(deviceAddr)
    val peer = serverPeerByAddr.remove(deviceAddr)
    serverSubscribed.remove(deviceAddr)
    serverAuthRespSubscribed.remove(deviceAddr)
    serverMtu.remove(deviceAddr)
    auth.forgetPeripheral(deviceAddr)
    if (peer == null || !wasAuthed) return null
    serverDeviceById.remove(peer.bleIdHex(), device)
    return peer
}

/**
 * Analysis of a disconnect on the central leg. Returns the proven peer id (hex), or
 * `null` if the connection never reached `Authed` or never held that peer's slot.
 *
 * `BLE-MTU-MAPS-NEVER-EVICTED` — `pendingMtu` had no `remove` at all.
 * `BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID` — the identity is taken from the state of this
 * connection, not from a reverse lookup in a map keyed by the claimed id.
 * TASK-277 — a connection refused by [claimCentralLabel] is authed under a label
 * another link holds; reporting that label down would drop the live link's TX and
 * tell the core the live peer left.
 */
internal fun <G : Any> centralDisconnectCleanup(
    deviceAddr: String,
    gatt: G,
    auth: BleChallengeStateMachine,
    dialing: MutableMap<String, Boolean>,
    pendingChallengeNonce: MutableMap<String, ByteArray>,
    pendingPeerId: MutableMap<String, ByteArray>,
    pendingMtu: MutableMap<String, Int>,
    centralGatts: ConcurrentMap<String, G>,
): String? {
    dialing.remove(deviceAddr)
    pendingChallengeNonce.remove(deviceAddr)
    pendingPeerId.remove(deviceAddr)
    pendingMtu.remove(deviceAddr)
    val peerHex = auth.centralAuthedPeer(deviceAddr)
    auth.forgetCentral(deviceAddr)
    if (peerHex == null || !centralGatts.remove(peerHex, gatt)) return null
    return peerHex
}

/**
 * TASK-277: take the central slot for [peerHex], the label the peripheral presented.
 * The label is not ours to mint, so a second connection presenting a label overheard
 * on the air must not take the slot of the link that holds it: the first holder
 * stays, and `false` tells the caller to drop the newcomer.
 */
internal fun <G : Any> claimCentralLabel(
    centralGatts: ConcurrentMap<String, G>,
    peerHex: String,
    gatt: G,
): Boolean {
    val holder = centralGatts.putIfAbsent(peerHex, gatt)
    return holder == null || holder === gatt
}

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
) {
    /** SEC-BLE: challenge/response FSM (extracted for unit-testability). */
    private val auth: BleChallengeStateMachine = BleChallengeStateMachine(
        // `BLE-IDENTITY-CHAR-WORLD-READABLE` leg (b): a one-off pair per
        // connection, generated and signed inside ONE FFI call —
        // the private key never leaves and does not outlive the call.
        ephemeralSign = { nonce -> uniffi.min_ffi.bleEphemeralSign(nonce) },
        verifyCallback = { peerEd, peerX, nonce, sig ->
            uniffi.min_ffi.identityVerifyBleAuth(peerEd, peerX, nonce, sig)
        },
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

    // identity hash (hex) → active connection / context.
    private val centralGatts = ConcurrentHashMap<String, BluetoothGatt>()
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

    @Volatile
    private var started = false

    /** `true` if the runtime permissions for scan/advertise/connect are held (API31+). */
    private fun hasBlePerms(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            // pre-12: BLE goes through ACCESS_FINE_LOCATION (legacy).
            return ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_FINE_LOCATION,
            ) == PackageManager.PERMISSION_GRANTED
        }
        return listOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_CONNECT,
        ).all {
            ContextCompat.checkSelfPermission(context, it) ==
                PackageManager.PERMISSION_GRANTED
        }
    }

    /**
     * Bring up the radio. Idempotent. `BLE-IDENTITY-CHAR-WORLD-READABLE`: the radio
     * no longer accepts or stores the node's real identity hash — over
     * GATT only one-off connection labels travel ([linkLabel]).
     * With no adapter, no permissions, or BT off: log + no-op (no crash);
     * the UI layer is responsible for requesting permissions / enabling BT.
     */
    @SuppressLint("MissingPermission") // hasBlePerms() gates every path.
    fun start() {
        if (started) return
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

        startGattServerAndAdvertise(ad)
        startScan(ad)
        startOutboundPump()
        Timber.i("BLE radio started")
    }

    /** Full teardown. Idempotent. */
    @SuppressLint("MissingPermission")
    fun stop() {
        if (!started) return
        started = false
        outboundJob?.cancel()
        outboundJob = null
        runCatching { scanner?.stopScan(scanCallback) }
        runCatching { advertiser?.stopAdvertising(advCallback) }
        centralGatts.values.forEach { runCatching { it.close() } }
        centralGatts.clear()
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
        pendingChallengeNonce.clear()
        pendingPeerId.clear()
        Timber.i("BLE radio stopped")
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
                val gatt = centralGatts[idHex]
                if (gatt != null && egressToLinkedPeripheralAllowed(auth, gatt.device.address)) {
                    val svc = gatt.getService(SERVICE_UUID)
                    val rx = svc?.getCharacteristic(RX_CHAR_UUID)
                    if (rx != null) {
                        writeChar(gatt, rx, out.chunk)
                        continue
                    }
                }
                // peripheral path: notify on TX to an AUTHENTICATED central that
                // subscribed. A CCCD subscription proves nothing — anyone who can reach
                // the GATT server can set it.
                val dev = serverDeviceById[idHex]
                val srv = gattServer
                if (dev != null && srv != null &&
                    egressToSubscribedCentralAllowed(
                        auth,
                        dev.address,
                        serverSubscribed[dev.address] == true,
                    )
                ) {
                    val ch = srv.getService(SERVICE_UUID)?.getCharacteristic(TX_CHAR_UUID)
                    if (ch != null) {
                        notifyChar(srv, dev, ch, out.chunk)
                        continue
                    }
                }
                Timber.d("BLE: no connection for %s — chunk dropped", idHex)
            }
        }
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun writeChar(
        gatt: BluetoothGatt,
        ch: BluetoothGattCharacteristic,
        data: ByteArray,
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeCharacteristic(
                ch,
                data,
                BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE,
            )
        } else {
            ch.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
            ch.value = data
            gatt.writeCharacteristic(ch)
        }
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun notifyChar(
        srv: BluetoothGattServer,
        dev: BluetoothDevice,
        ch: BluetoothGattCharacteristic,
        data: ByteArray,
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            srv.notifyCharacteristicChanged(dev, ch, false, data)
        } else {
            ch.value = data
            srv.notifyCharacteristicChanged(dev, ch, false)
        }
    }

    // ---- peripheral: GATT server + advertise ----

    @SuppressLint("MissingPermission")
    private fun startGattServerAndAdvertise(ad: BluetoothAdapter) {
        if (!ad.isMultipleAdvertisementSupported) {
            // D3: the device cannot advertise → central-only "leaf".
            Timber.w("BLE: advertise not supported — central-only mode")
            return
        }
        val srv = btManager?.openGattServer(context, gattServerCallback) ?: run {
            Timber.w("BLE: openGattServer returned null")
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
        }
    }

    private val gattServerCallback = object : BluetoothGattServerCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(
            device: BluetoothDevice,
            status: Int,
            newState: Int,
        ) {
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                // `BLE-PEER-DISCONNECT-UNAUTHENTICATED`: the guard was watching the wrong
                // pair — the comment promised "only if the peer was authenticated", while the
                // condition checked only `peer != null`, i.e. what the neighbour itself
                // wrote first with a 24-byte write. We ask the FSM BEFORE
                // `forgetPeripheral`, otherwise the answer is already erased.
                val peer = serverDisconnectCleanup(
                    device.address,
                    device,
                    auth,
                    serverPeerByAddr,
                    serverSubscribed,
                    serverAuthRespSubscribed,
                    serverMtu,
                    serverDeviceById,
                )
                serverLabelByAddr.remove(device.address)
                if (peer != null) {
                    scope.launch {
                        runCatching { nodeApi.blePeerDisconnected(peer) }
                    }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            // `BLE-IDENTITY-CHAR-WORLD-READABLE`: the Identity-char READ returns a
            // one-off connection label, NOT the node's real identity hash.
            val full = if (characteristic.uuid == IDENTITY_CHAR_UUID) {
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
            // `BLE-PREPARED-WRITE-UNHANDLED`: a prepared write queues in the controller
            // and is applied on EXECUTE. The previous code executed such a fragment at once,
            // as a plain write — so the protocol ran twice and in the wrong order, and on
            // EXECUTE nobody answered. Our protocol does not use long writes: we refuse
            // explicitly so that the stack does not wait.
            if (preparedWriteDisposition(preparedWrite) == BleWriteDisposition.REJECT_UNSUPPORTED) {
                Timber.w("BLE peripheral: prepared write rejected (addr=%s)", device.address)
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
            when (characteristic.uuid) {
                RX_CHAR_UUID -> {
                    val known = serverPeerByAddr[device.address]
                    if (known == null && value.size == ID_LEN) {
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
                        val label = linkLabel(device.address, ::mintLinkLabel, serverLabelByAddr)
                        serverPeerByAddr[device.address] = label
                        auth.peripheralOnIdWrite(device.address, label)
                    } else if (known != null) {
                        // SEC-BLE gate: while the FSM is not Authed — drop the data.
                        when (val d = auth.peripheralOnDataChunk(device.address)) {
                            is BleChallengeStateMachine.PeripheralIngestDecision.Forward -> {
                                scope.launch {
                                    runCatching { nodeApi.ingestBleChunk(d.peerId, value) }
                                }
                            }
                            BleChallengeStateMachine.PeripheralIngestDecision.Drop -> {
                                Timber.d(
                                    "BLE peripheral: drop data chunk pre-auth from %s",
                                    device.address,
                                )
                            }
                        }
                    }
                }
                AUTH_CHALLENGE_CHAR_UUID -> {
                    // SEC-BLE: the central sent a 32B nonce. We sign the bound
                    // payload, assemble the combined response (+ the counter-
                    // nonce) and notify. This proves OUR identity — not yet the
                    // central's: `Authed` and registration in
                    // `serverDeviceById` wait for AUTH_PEER_RESPONSE below
                    // (`SEC-BLE-SYMMETRIC-AUTH`).
                    when (val outcome = auth.peripheralOnChallenge(device.address, value)) {
                        is BleChallengeStateMachine.ChallengeOutcome.Respond -> {
                            val srv = gattServer
                            val ch = srv?.getService(SERVICE_UUID)
                                ?.getCharacteristic(AUTH_RESPONSE_CHAR_UUID)
                            if (srv != null && ch != null &&
                                serverAuthRespSubscribed[device.address] == true
                            ) {
                                notifyChar(srv, device, ch, outcome.payload)
                            } else {
                                Timber.w(
                                    "BLE peripheral: AUTH_RESPONSE subscriber missing " +
                                        "(addr=%s, sub=%s)",
                                    device.address,
                                    serverAuthRespSubscribed[device.address],
                                )
                            }
                        }
                        is BleChallengeStateMachine.ChallengeOutcome.Reject -> {
                            Timber.w(
                                "BLE peripheral: challenge rejected (addr=%s): %s",
                                device.address,
                                outcome.reason,
                            )
                            runCatching { gattServer?.cancelConnection(device) }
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
                    when (val outcome = auth.peripheralOnPeerProof(device.address, value)) {
                        is BleChallengeStateMachine.AuthResult.Ok -> {
                            val peer = serverPeerByAddr[device.address]
                            if (peer != null) {
                                registerAuthedServerPeer(peer.toHex(), device, serverDeviceById)
                                scope.launch {
                                    runCatching {
                                        nodeApi.blePeerConnected(
                                            peer,
                                            negotiatedMtu(device).toUShort(),
                                        )
                                    }
                                }
                            } else {
                                Timber.w(
                                    "BLE peripheral: peer proof ok, but claimed id is empty (addr=%s)",
                                    device.address,
                                )
                            }
                        }
                        is BleChallengeStateMachine.AuthResult.Reject -> {
                            Timber.w(
                                "BLE peripheral: peer proof rejected (addr=%s): %s",
                                device.address,
                                outcome.reason,
                            )
                            runCatching { gattServer?.cancelConnection(device) }
                        }
                    }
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
            if (descriptor.uuid == CCCD_UUID) {
                val enabled = value.isNotEmpty() && value[0].toInt() != 0
                when (descriptor.characteristic?.uuid) {
                    TX_CHAR_UUID -> serverSubscribed[device.address] = enabled
                    AUTH_RESPONSE_CHAR_UUID ->
                        serverAuthRespSubscribed[device.address] = enabled
                    else -> Unit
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
        }

        @SuppressLint("MissingPermission")
        override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) {
            // `BLE-PREPARED-WRITE-UNHANDLED`: we do not build a queue (each
            // prepared fragment is rejected above), but on EXECUTE we must answer
            // — otherwise the client waits for the ATT timeout.
            gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            serverMtu[device.address] = mtu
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
            // `BLE-MAC-ARBITRATION-DEAD`: here stood an ordering by MAC
            // ("the smaller one initiates connect"), taken from `_select_peers_to_connect` in
            // ble-reticulum. On Android it is not an arbitration but a lottery:
            // `BluetoothAdapter.getAddress()` returns a constant to the app
            // (`LOCAL_MAC_ADDRESS` — a system permission), while the neighbour's
            // address is real and, moreover, rotates (RPA). Comparing a constant
            // with a rotating value gave different outcomes for the same
            // pair at different times — exactly the lack of determinism the branch was written to
            // avoid. Link dedup relies on
            // `centralConnectedByAddr` + `dialing`.
            // `BLE-UNBOUNDED-CONCURRENT-DIAL`: without a cap, a dense air opened
            // as many GATT clients as it managed to scan — the Android stack
            // starts returning 133/GATT_ERROR, and live links suffer
            // together with the new ones.
            if (!shouldDialPeer(
                    alreadyConnected = centralConnectedByAddr(addr),
                    activeLinks = dialing.size + centralGatts.size,
                    maxLinks = MAX_CENTRAL_LINKS,
                )
            ) {
                Timber.d(
                    "BLE central: %s skipped (already linked or ceiling %d)",
                    addr,
                    MAX_CENTRAL_LINKS,
                )
                return
            }
            if (dialing.putIfAbsent(addr, true) != null) return
            // TASK-277: a dial the stack refused leaves no callback to clear
            // its `dialing` entry, which would hold a link slot for good.
            if (device.connectGatt(context, false, gattClientCallback) == null) {
                dialing.remove(addr)
            }
        }

        override fun onScanFailed(errorCode: Int) {
            Timber.w("BLE scan failed: %d", errorCode)
        }
    }

    private fun centralConnectedByAddr(addr: String): Boolean =
        centralGatts.values.any { it.device.address == addr }

    private val gattClientCallback = object : android.bluetooth.BluetoothGattCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(
            gatt: BluetoothGatt,
            status: Int,
            newState: Int,
        ) {
            when (newState) {
                BluetoothProfile.STATE_CONNECTED ->
                    gatt.requestMtu(MAX_MTU)
                BluetoothProfile.STATE_DISCONNECTED -> {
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
                    if (peerHex != null) {
                        centralTx.remove(peerHex)
                        centralMtu.remove(peerHex)
                        hexToBytes(peerHex)?.let { pid ->
                            scope.launch {
                                runCatching { nodeApi.blePeerDisconnected(pid) }
                            }
                        }
                    }
                    runCatching { gatt.close() }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                pendingMtu[gatt.device.address] = mtu.coerceIn(MIN_MTU, MAX_MTU)
                gatt.discoverServices()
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
            gatt.discoverServices()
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
                Timber.w("BLE central: no Identity-char — disconnecting")
                runCatching { gatt.disconnect() }
                return
            }
            // Android central: an explicit read of the Identity char (there is no
            // analogue: without it the peripheral's identity is unknown at connect).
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
            // SEC-BLE: after subscribing to AUTH_RESPONSE NOTIFY (the CCCD WRITE
            // ACK) we write the nonce to AUTH_CHALLENGE. Subscribing BEFORE the write
            // closes a race: the peripheral may answer instantly, and without the
            // subscription the notify would be lost.
            if (descriptor.uuid != CCCD_UUID) return
            val char = descriptor.characteristic ?: return
            if (char.uuid != AUTH_RESPONSE_CHAR_UUID) return
            if (status != BluetoothGatt.GATT_SUCCESS) {
                // The subscription to AUTH_RESPONSE did not take — the handshake will not
                // get through; we honestly drop the connection rather than a silent hang.
                Timber.w("BLE central: CCCD write failed status=%d — disconnect", status)
                pendingChallengeNonce.remove(gatt.device.address)
                runCatching { gatt.disconnect() }
                return
            }
            val nonce = pendingChallengeNonce.remove(gatt.device.address) ?: return
            val svc = gatt.getService(SERVICE_UUID) ?: return
            val authCh = svc.getCharacteristic(AUTH_CHALLENGE_CHAR_UUID) ?: run {
                Timber.w("BLE central: peripheral without AUTH_CHALLENGE — disconnect")
                runCatching { gatt.disconnect() }
                return
            }
            writeCharWithResponse(gatt, authCh, nonce)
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

    /** Map device.address → the pending WRITE nonce (after the CCCD-ACK on AUTH_RESPONSE). */
    private val pendingChallengeNonce = ConcurrentHashMap<String, ByteArray>()
    /** Map device.address → claimed peer identity-hash ([ID_LEN] bytes, the address width). */
    private val pendingPeerId = ConcurrentHashMap<String, ByteArray>()

    private val pendingMtu = ConcurrentHashMap<String, Int>()

    /**
     * SEC-BLE central step 1 — after the READ of the Identity char: stash the claimed
     * peer id, generate a 32B nonce, subscribe to AUTH_RESPONSE NOTIFY.
     * The WRITE of the nonce to AUTH_CHALLENGE is sent from `onDescriptorWrite`,
     * when the CCCD-ACK arrives — otherwise the peripheral could notify before
     * we have subscribed.
     */
    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun beginCentralAuth(gatt: BluetoothGatt, peerId: ByteArray) {
        val svc = gatt.getService(SERVICE_UUID) ?: run {
            runCatching { gatt.disconnect() }
            return
        }
        val authResp = svc.getCharacteristic(AUTH_RESPONSE_CHAR_UUID)
        val authChal = svc.getCharacteristic(AUTH_CHALLENGE_CHAR_UUID)
        if (authResp == null || authChal == null) {
            Timber.w("BLE central: peripheral without AUTH characteristics — disconnect")
            runCatching { gatt.disconnect() }
            return
        }
        val peerHex = peerId.toHex()
        pendingPeerId[gatt.device.address] = peerId
        val nonce = auth.centralOnIdentityClaimed(gatt.device.address, peerHex)
        pendingChallengeNonce[gatt.device.address] = nonce

        // Subscribe to AUTH_RESPONSE NOTIFY BEFORE the WRITE of the challenge.
        gatt.setCharacteristicNotification(authResp, true)
        val cccd = authResp.getDescriptor(CCCD_UUID) ?: run {
            Timber.w("BLE central: AUTH_RESPONSE without CCCD — disconnect")
            runCatching { gatt.disconnect() }
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
        } else {
            cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            gatt.writeDescriptor(cccd)
        }
        // → onDescriptorWrite(AUTH_RESPONSE) → write the nonce to AUTH_CHALLENGE.
    }

    /**
     * SEC-BLE central step 2 — AUTH_RESPONSE NOTIFY arrived (combined,
     * [BleChallengeStateMachine.COMBINED_RESPONSE_LEN]B). Verify
     * sig + identity hash through the FSM. On success the peripheral proved ITSELF — but we
     * have not yet proved ourselves TO IT (`SEC-BLE-SYMMETRIC-AUTH`): we sign
     * the trailing peer_nonce and WRITE it to AUTH_PEER_RESPONSE before
     * finishCentralHandshake. On failure — disconnect.
     */
    @SuppressLint("MissingPermission")
    private fun handleAuthResponse(gatt: BluetoothGatt, payload: ByteArray) {
        val peerId = pendingPeerId[gatt.device.address] ?: run {
            Timber.w("BLE central: AUTH_RESPONSE without pending peer (addr=%s)", gatt.device.address)
            runCatching { gatt.disconnect() }
            return
        }
        val peerHex = peerId.toHex()
        when (val r = auth.centralOnResponse(gatt.device.address, payload)) {
            is BleChallengeStateMachine.AuthResult.Ok -> {
                // `BLE-IDENTITY-CHAR-WORLD-READABLE`: the pair is one-off,
                // `r.addressVerified` is always `false` — recognising the permanent
                // counterpart is decided by the layer above (contact card / bundle), not by BLE.
                pendingChallengeNonce.remove(gatt.device.address)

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
                    Timber.w("BLE central: could not sign peer proof: %s", t.message)
                    runCatching { gatt.disconnect() }
                    return
                }
                val svc = gatt.getService(SERVICE_UUID)
                val peerRespCh = svc?.getCharacteristic(AUTH_PEER_RESPONSE_CHAR_UUID)
                if (peerRespCh == null) {
                    Timber.w("BLE central: peripheral without AUTH_PEER_RESPONSE — disconnect")
                    runCatching { gatt.disconnect() }
                    return
                }
                writeCharWithResponse(gatt, peerRespCh, proof)
                finishCentralHandshake(gatt, peerId)
            }
            is BleChallengeStateMachine.AuthResult.Reject -> {
                Timber.w(
                    "BLE central: auth rejected for peer=%s addr=%s: %s",
                    peerHex, gatt.device.address, r.reason,
                )
                pendingPeerId.remove(gatt.device.address)
                pendingChallengeNonce.remove(gatt.device.address)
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
                got, mtu, ID_LEN, gatt.device.address,
            )
        } else {
            Timber.w(
                "BLE central: Identity-char length %d B instead of %d (MTU=%d) — disconnect, addr=%s",
                got, ID_LEN, mtu, gatt.device.address,
            )
        }
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun finishCentralHandshake(gatt: BluetoothGatt, peerId: ByteArray) {
        val svc = gatt.getService(SERVICE_UUID) ?: return
        val tx = svc.getCharacteristic(TX_CHAR_UUID) ?: return
        val rx = svc.getCharacteristic(RX_CHAR_UUID) ?: return
        val peerHex = peerId.toHex()
        if (!claimCentralLabel(centralGatts, peerHex, gatt)) {
            Timber.w("BLE central: label already held by a live link — drop %s", gatt.device.address)
            runCatching { gatt.disconnect() }
            return
        }
        centralTx[peerHex] = tx
        val mtu = pendingMtu[gatt.device.address] ?: DEFAULT_MTU
        centralMtu[peerHex] = mtu

        // subscribe TX-notify (CCCD).
        gatt.setCharacteristicNotification(tx, true)
        tx.getDescriptor(CCCD_UUID)?.let { cccd ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                gatt.writeDescriptor(
                    cccd,
                    BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE,
                )
            } else {
                cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                gatt.writeDescriptor(cccd)
            }
        }
        // `BLE-IDENTITY-CHAR-WORLD-READABLE`: the write to RX (handshake to the
        // peripheral) carries a one-off label of this connection, not the
        // real `ownId`.
        writeChar(gatt, rx, linkLabel(gatt.device.address, ::mintLinkLabel, centralLabelByAddr))
        scope.launch {
            runCatching { nodeApi.blePeerConnected(peerId, mtu.toUShort()) }
        }
    }

    /**
     * SEC-BLE: a write with ACK. For AUTH_CHALLENGE we must know that the peripheral
     * really received the nonce (a write-no-response can be lost without a
     * GATT notification, so here auth must not sink silently).
     */
    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun writeCharWithResponse(
        gatt: BluetoothGatt,
        ch: BluetoothGattCharacteristic,
        data: ByteArray,
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeCharacteristic(
                ch,
                data,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            )
        } else {
            ch.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            ch.value = data
            gatt.writeCharacteristic(ch)
        }
    }

    private fun dispatchInbound(gatt: BluetoothGatt, data: ByteArray) {
        // SEC-BLE gate: the identity is taken from the state of THIS connection. The former
        // reverse lookup in `centralGatts` went through the key "claimed id"
        // (`BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`).
        val peerHex = auth.centralAuthedPeer(gatt.device.address) ?: run {
            Timber.d("BLE central: drop pre-auth chunk from %s", gatt.device.address)
            return
        }
        hexToBytes(peerHex)?.let { pid ->
            scope.launch { runCatching { nodeApi.ingestBleChunk(pid, data) } }
        }
    }

    // ---- utilities ----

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
         * `BLE-UNBOUNDED-CONCURRENT-DIAL`: the cap on simultaneous central links.
         * The number is not this project's empiricism but a known limit of the Android stack
         * (7 simultaneous LE connections per controller on most chipsets);
         * we stay below it so that room is left for incoming ones. The criterion for
         * revisiting it is the count of `status=133` in the log on a dense bench.
         */
        const val MAX_CENTRAL_LINKS = 4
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
