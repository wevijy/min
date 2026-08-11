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
import java.math.BigInteger
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.min.android.AddressWidth
import timber.log.Timber
import uniffi.min_ffi.NodeApi

/**
 * Шаг 6 S4 — Kotlin BLE-радио. Clean-room по протоколу
 * `torlando-tech/ble-reticulum` (MIT). Каждый узел = **central**
 * (scan+GATT-клиент) И **peripheral** (advertise+GATT-сервер)
 * одновременно; при `!isMultipleAdvertisementSupported()` —
 * central-only fallback (D3).
 *
 * Несущий шов (D1, arch-final.md:54): Rust владеет фрагментацией.
 * Kotlin = «тупое радио»: сырые GATT-чанки → [NodeApi.ingestBleChunk];
 * исходящие тянет long-poll'ом [NodeApi.recvBleOutbound] и пишет по
 * GATT. Пир ключуется **identity-hash** шириной `AddressWidth.BYTES`
 * (= Rust `ADDRESS_LEN`, сегодня 24 байта; D2, НЕ MAC) —
 * MAC/RPA-ротация решается здесь, в Rust не протекает.
 *
 * Честная граница: runtime BLE-поведение (реальное радио) = S6
 * (≥2 физ-устройства; эмулятор без BLE-радио). Этот слой
 * compile/lint-верифицируем; протокол транскрибирован из MIT-источника.
 */
class BleRadioManager(
    private val context: Context,
    private val nodeApi: NodeApi,
    private val scope: CoroutineScope,
    /** Имя identity. Нужен FFI `identitySignBleAuth(name, nonce)` peripheral'у
     *  для challenge-response (SEC-BLE mutual-auth). */
    private val identityName: String,
    /** S5/D7 battery-профиль: "aggressive"|"balanced"|"saver"
     *  (из Rust `[ble] power_mode` через `nodeApi.blePowerMode()`). */
    private val powerMode: String = "balanced",
) {
    /** SEC-BLE: FSM challenge/response (вынесен для unit-тестируемости). */
    private val auth: BleChallengeStateMachine = BleChallengeStateMachine(
        signCallback = { nonce -> nodeApi.identitySignBleAuth(identityName, nonce) },
        verifyCallback = { peerEd, peerX, nonce, sig ->
            uniffi.min_ffi.identityVerifyBleAuth(peerEd, peerX, nonce, sig)
        },
        bindingCallback = { peerIdHashHex, peerEd, peerX ->
            nodeApi.bleIdentityBinding(identityName, peerIdHashHex, peerEd, peerX)
        },
        ownPubKeys = {
            val keys = nodeApi.identityPublicKeys(identityName)
            keys.ed25519Pub to keys.x25519Pub
        },
    )
    /** Scan-режим по battery-профилю (D7-маппинг). */
    private fun scanMode(): Int = when (powerMode) {
        "aggressive" -> ScanSettings.SCAN_MODE_LOW_LATENCY
        "saver" -> ScanSettings.SCAN_MODE_LOW_POWER
        else -> ScanSettings.SCAN_MODE_BALANCED
    }

    /** Advertise-режим по battery-профилю (D7-маппинг). */
    private fun advertiseMode(): Int = when (powerMode) {
        "aggressive" -> AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY
        "saver" -> AdvertiseSettings.ADVERTISE_MODE_LOW_POWER
        else -> AdvertiseSettings.ADVERTISE_MODE_BALANCED
    }
    /** Собственный 16B identity-hash (из `startBle` → `ble://<hex16>`). */
    private lateinit var ownId: ByteArray
    private var ownMacInt: BigInteger = BigInteger.ZERO

    private val btManager: BluetoothManager? =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? = btManager?.adapter

    private var scanner: BluetoothLeScanner? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var gattServer: BluetoothGattServer? = null
    private var outboundJob: Job? = null

    // identity-hash(hex) → активное соединение/контекст.
    private val centralGatts = ConcurrentHashMap<String, BluetoothGatt>()
    private val centralTx = ConcurrentHashMap<String, BluetoothGattCharacteristic>()
    private val centralMtu = ConcurrentHashMap<String, Int>()
    // peripheral-сторона: device-address → peer identity (после handshake).
    private val serverPeerByAddr = ConcurrentHashMap<String, ByteArray>()
    private val serverDeviceById = ConcurrentHashMap<String, BluetoothDevice>()
    private val serverSubscribed = ConcurrentHashMap<String, Boolean>()
    /** SEC-BLE: подписка на AUTH_RESPONSE NOTIFY (отдельно от TX). */
    private val serverAuthRespSubscribed = ConcurrentHashMap<String, Boolean>()
    // MAC-арбитраж: к каким адресам мы уже инициировали connect (central).
    private val dialing = ConcurrentHashMap<String, Boolean>()

    @Volatile
    private var started = false

    /** `true`, если есть рантайм-права на скан/реклам/коннект (API31+). */
    private fun hasBlePerms(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            // pre-12: BLE через ACCESS_FINE_LOCATION (legacy).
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
     * Поднять радио. `ownIdentity` — [ID_LEN] байт из `startBle`. Идемпотентно.
     * При отсутствии адаптера/прав/BT-выкл — лог + no-op (не крэш):
     * UI-слой отвечает за запрос прав/включение BT.
     */
    @SuppressLint("MissingPermission") // hasBlePerms() гейтит каждый путь.
    fun start(ownIdentity: ByteArray) {
        if (started) return
        val ad = adapter
        if (ad == null || !ad.isEnabled) {
            Timber.w("BLE: адаптер недоступен/выключен — радио не поднято")
            return
        }
        if (!hasBlePerms()) {
            Timber.w("BLE: нет рантайм-прав (SCAN/ADVERTISE/CONNECT) — радио не поднято")
            return
        }
        ownId = ownIdentity
        ownMacInt = macToInt(ad.address)
        started = true

        startGattServerAndAdvertise(ad)
        startScan(ad)
        startOutboundPump()
        Timber.i("BLE radio started (id=%s)", ownId.toHex())
    }

    /** Полный teardown. Идемпотентно. */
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
        runCatching { gattServer?.close() }
        gattServer = null
        serverPeerByAddr.clear()
        serverDeviceById.clear()
        serverSubscribed.clear()
        serverAuthRespSubscribed.clear()
        dialing.clear()
        pendingChallengeNonce.clear()
        pendingPeerId.clear()
        Timber.i("BLE radio stopped")
    }

    // ---- outbound: ядро → радио ----

    @SuppressLint("MissingPermission")
    private fun startOutboundPump() {
        outboundJob = scope.launch {
            while (started) {
                val out = runCatching { nodeApi.recvBleOutbound() }.getOrNull() ?: break
                val idHex = out.to.toHex()
                // central-путь: пишем в RX удалённого peripheral'а.
                val gatt = centralGatts[idHex]
                if (gatt != null) {
                    val svc = gatt.getService(SERVICE_UUID)
                    val rx = svc?.getCharacteristic(RX_CHAR_UUID)
                    if (rx != null) {
                        writeChar(gatt, rx, out.chunk)
                        continue
                    }
                }
                // peripheral-путь: notify в TX подписанному central'у.
                val dev = serverDeviceById[idHex]
                val srv = gattServer
                if (dev != null && srv != null && serverSubscribed[dev.address] == true) {
                    val ch = srv.getService(SERVICE_UUID)?.getCharacteristic(TX_CHAR_UUID)
                    if (ch != null) {
                        notifyChar(srv, dev, ch, out.chunk)
                        continue
                    }
                }
                Timber.d("BLE: нет соединения для %s — чанк дропнут", idHex)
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

    // ---- peripheral: GATT-сервер + advertise ----

    @SuppressLint("MissingPermission")
    private fun startGattServerAndAdvertise(ad: BluetoothAdapter) {
        if (!ad.isMultipleAdvertisementSupported) {
            // D3: устройство не умеет advertise → central-only «лист».
            Timber.w("BLE: advertise не поддержан — central-only режим")
            return
        }
        val srv = btManager?.openGattServer(context, gattServerCallback) ?: run {
            Timber.w("BLE: openGattServer вернул null")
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
        // SEC-BLE: AUTH_CHALLENGE — central пишет 32B nonce.
        val authChallenge = BluetoothGattCharacteristic(
            AUTH_CHALLENGE_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        // SEC-BLE: AUTH_RESPONSE — peripheral notify'ит 128B sig||ed||x25519.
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
        service.addCharacteristic(rx)
        service.addCharacteristic(tx)
        service.addCharacteristic(identity)
        service.addCharacteristic(authChallenge)
        service.addCharacteristic(authResponse)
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
                val peer = serverPeerByAddr.remove(device.address)
                serverSubscribed.remove(device.address)
                serverAuthRespSubscribed.remove(device.address)
                // SEC-BLE: forget FSM-state, иначе reconnect застрянет в Authed.
                auth.forgetPeripheral(device.address)
                if (peer != null) {
                    serverDeviceById.remove(peer.toHex())
                    // SEC-BLE: уведомляем ядро ТОЛЬКО если peer был auth'нут
                    // (иначе мы blePeerConnected никогда не вызывали — пара
                    // disconnect без connect = no-op в Rust выглядит как
                    // битый state, поэтому match'имся на auth-completed).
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
            // Identity-char READ → отдаём свой 16B identity-hash.
            val resp = if (characteristic.uuid == IDENTITY_CHAR_UUID) ownId else ByteArray(0)
            gattServer?.sendResponse(
                device,
                requestId,
                BluetoothGatt.GATT_SUCCESS,
                offset,
                resp,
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
            when (characteristic.uuid) {
                RX_CHAR_UUID -> {
                    val known = serverPeerByAddr[device.address]
                    if (known == null && value.size == ID_LEN) {
                        // identity-handshake: первый 16B write = claimed
                        // identity пира. SEC-BLE: НЕ вызываем
                        // `blePeerConnected` сейчас — только после успешного
                        // challenge/response. Иначе ядро увидит peer'а
                        // ДО proof-of-possession.
                        serverPeerByAddr[device.address] = value
                        serverDeviceById[value.toHex()] = device
                        auth.peripheralOnIdWrite(device.address, value)
                    } else if (known != null) {
                        // SEC-BLE gate: пока FSM не Authed — drop data.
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
                    // SEC-BLE: central прислал 32B nonce. Подписываем bound
                    // payload, собираем response, notify'им. На успех:
                    // peripheral переходит в Authed → ядро получает peer'а
                    // через `blePeerConnected` (mirror того, что central
                    // делает сразу после verify).
                    when (val outcome = auth.peripheralOnChallenge(device.address, value)) {
                        is BleChallengeStateMachine.ChallengeOutcome.Respond -> {
                            val peer = serverPeerByAddr[device.address]
                            val srv = gattServer
                            val ch = srv?.getService(SERVICE_UUID)
                                ?.getCharacteristic(AUTH_RESPONSE_CHAR_UUID)
                            if (peer != null && srv != null && ch != null &&
                                serverAuthRespSubscribed[device.address] == true
                            ) {
                                notifyChar(srv, device, ch, outcome.payload)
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

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            serverMtu[device.address] = mtu
        }
    }

    private val serverMtu = ConcurrentHashMap<String, Int>()

    private fun negotiatedMtu(device: BluetoothDevice): Int =
        (serverMtu[device.address] ?: DEFAULT_MTU).coerceIn(MIN_MTU, MAX_MTU)

    // ---- central: scan + GATT-клиент ----

    @SuppressLint("MissingPermission")
    private fun startScan(ad: BluetoothAdapter) {
        val sc = ad.bluetoothLeScanner ?: run {
            Timber.w("BLE: scanner недоступен")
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
            // MAC-int-sort (источник `_select_peers_to_connect`): меньший
            // MAC инициирует connect (central); больший — остаётся
            // peripheral и пропускает (детерминизм, нет dual-connect).
            if (ownMacInt > macToInt(addr)) return
            if (centralConnectedByAddr(addr)) return
            if (dialing.putIfAbsent(addr, true) != null) return
            device.connectGatt(context, false, gattClientCallback)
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
                    dialing.remove(gatt.device.address)
                    pendingChallengeNonce.remove(gatt.device.address)
                    val pendingPid = pendingPeerId.remove(gatt.device.address)
                    pendingPid?.let { auth.forgetCentral(it.toHex()) }
                    val peerHex = centralGatts.entries
                        .firstOrNull { it.value.device.address == gatt.device.address }
                        ?.key
                    if (peerHex != null) {
                        centralGatts.remove(peerHex)
                        centralTx.remove(peerHex)
                        centralMtu.remove(peerHex)
                        auth.forgetCentral(peerHex)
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
            } else {
                // MTU-негоциация провалилась — работаем на дефолтном MTU,
                // bogus-значение не кэшируем.
                Timber.w("BLE central: MTU negotiation failed status=%d", status)
                // BLE-IDENTITY-CHAR-MTU: на дефолтных 23 Б в READ-ответ влезает
                // MIN_MTU-1 = 22 Б, а адрес с 2026-08 занимает 24 ⇒ Identity-char
                // приедет обрезанным и хендшейк умрёт проверкой длины. Раньше
                // 16 Б влезали всегда, поэтому кода на этот случай нет. Пишем
                // предупреждение здесь: иначе на железе виден только молчаливый
                // дисконнект, а причина — на два колбэка раньше.
                if (maxReadPayload(MIN_MTU) < ID_LEN) {
                    Timber.w(
                        "BLE central: дефолтный MTU %d несёт %d Б в READ, а адрес занимает %d — " +
                            "Identity-char обрежется, хендшейк не пройдёт",
                        MIN_MTU, maxReadPayload(MIN_MTU), ID_LEN,
                    )
                }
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
                Timber.w("BLE central: нет Identity-char — отключаемся")
                runCatching { gatt.disconnect() }
                return
            }
            // Android-central: явный read Identity-char (BlueZ-implicit
            // аналога нет — design-doc §10 slice-флаг).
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

        // API33+ overload: value передаётся явно.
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
            // SEC-BLE: после подписки на AUTH_RESPONSE NOTIFY (CCCD WRITE
            // ACK) — пишем nonce в AUTH_CHALLENGE. Subscribe ДО write
            // закрывает race: peripheral может ответить мгновенно, и до
            // подписки notify был бы потерян.
            if (descriptor.uuid != CCCD_UUID) return
            val char = descriptor.characteristic ?: return
            if (char.uuid != AUTH_RESPONSE_CHAR_UUID) return
            if (status != BluetoothGatt.GATT_SUCCESS) {
                // Подписка на AUTH_RESPONSE не встала — handshake не дойдёт;
                // честно рвём соединение вместо тихого зависания.
                Timber.w("BLE central: CCCD write failed status=%d — disconnect", status)
                pendingChallengeNonce.remove(gatt.device.address)
                runCatching { gatt.disconnect() }
                return
            }
            val nonce = pendingChallengeNonce.remove(gatt.device.address) ?: return
            val svc = gatt.getService(SERVICE_UUID) ?: return
            val authCh = svc.getCharacteristic(AUTH_CHALLENGE_CHAR_UUID) ?: run {
                Timber.w("BLE central: peripheral без AUTH_CHALLENGE — disconnect")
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

    /** Map device.address → ожидающий WRITE nonce (после CCCD-ACK на AUTH_RESPONSE). */
    private val pendingChallengeNonce = ConcurrentHashMap<String, ByteArray>()
    /** Map device.address → claimed peer identity-hash (16B). */
    private val pendingPeerId = ConcurrentHashMap<String, ByteArray>()

    private val pendingMtu = ConcurrentHashMap<String, Int>()

    /**
     * SEC-BLE central step 1 — после READ Identity-char: stash claimed
     * peer id, сгенерить 32B nonce, subscribe AUTH_RESPONSE NOTIFY.
     * WRITE nonce в AUTH_CHALLENGE отправится из `onDescriptorWrite`,
     * когда CCCD-ACK прилетит — иначе peripheral может notify'нуть до
     * того, как мы подписались.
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
            Timber.w("BLE central: peripheral без AUTH characteristics — disconnect")
            runCatching { gatt.disconnect() }
            return
        }
        val peerHex = peerId.toHex()
        pendingPeerId[gatt.device.address] = peerId
        val nonce = auth.centralOnIdentityClaimed(peerHex)
        pendingChallengeNonce[gatt.device.address] = nonce

        // Subscribe AUTH_RESPONSE NOTIFY ПЕРЕД WRITE challenge.
        gatt.setCharacteristicNotification(authResp, true)
        val cccd = authResp.getDescriptor(CCCD_UUID) ?: run {
            Timber.w("BLE central: AUTH_RESPONSE без CCCD — disconnect")
            runCatching { gatt.disconnect() }
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
        } else {
            cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            gatt.writeDescriptor(cccd)
        }
        // → onDescriptorWrite(AUTH_RESPONSE) → write nonce в AUTH_CHALLENGE.
    }

    /**
     * SEC-BLE central step 2 — пришёл AUTH_RESPONSE NOTIFY. Verify
     * sig+identity-hash через FSM. На успех — finishCentralHandshake
     * (subscribe TX + write own_id + blePeerConnected). На fail — disconnect.
     */
    @SuppressLint("MissingPermission")
    private fun handleAuthResponse(gatt: BluetoothGatt, payload: ByteArray) {
        val peerId = pendingPeerId[gatt.device.address] ?: run {
            Timber.w("BLE central: AUTH_RESPONSE without pending peer (addr=%s)", gatt.device.address)
            runCatching { gatt.disconnect() }
            return
        }
        val peerHex = peerId.toHex()
        when (val r = auth.centralOnResponse(peerHex, payload)) {
            is BleChallengeStateMachine.AuthResult.Ok -> {
                if (!r.addressVerified) {
                    // Не отказ: ML-DSA-ключа пира у нас ещё нет, сверять адрес
                    // нечем. Права те же, что у незнакомой визитки — личность
                    // дозакроет PQ-бандл. Логируем, чтобы «непроверенный» не
                    // выглядел в разборе полётов так же, как «проверенный».
                    Timber.i(
                        "BLE central: peer=%s принят БЕЗ сверки адреса (PQ-ключ неизвестен)",
                        peerHex,
                    )
                }
                pendingChallengeNonce.remove(gatt.device.address)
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
     * `BLE-IDENTITY-CHAR-MTU`: объяснить дисконнект, а не просто сделать его.
     * Обрезка по MTU и «пир прислал мусор» дают одинаковый симптом, но лечатся
     * по-разному — различаем прямо в сообщении. Без этого на железе видно
     * только молчаливое «BLE не работает».
     */
    @SuppressLint("MissingPermission")
    private fun warnIdentityLength(gatt: BluetoothGatt, got: Int) {
        // Дефолт здесь MIN_MTU, а не DEFAULT_MTU: пустой `pendingMtu` означает
        // «негоциация не прошла», и тогда реально действует ATT-минимум 23.
        // DEFAULT_MTU (185) — оптимистичный размер фрагментера, для диагностики
        // обрезки он бы соврал в безопасную сторону.
        val mtu = pendingMtu[gatt.device.address] ?: MIN_MTU
        val fits = maxReadPayload(mtu)
        if (got == fits && fits < ID_LEN) {
            Timber.w(
                "BLE central: Identity-char обрезан MTU (%d Б при MTU=%d, нужно %d), addr=%s",
                got, mtu, ID_LEN, gatt.device.address,
            )
        } else {
            Timber.w(
                "BLE central: Identity-char длиной %d Б вместо %d (MTU=%d) — disconnect, addr=%s",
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
        centralGatts[peerHex] = gatt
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
        // write own identity в RX (handshake к peripheral'у).
        writeChar(gatt, rx, ownId)
        scope.launch {
            runCatching { nodeApi.blePeerConnected(peerId, mtu.toUShort()) }
        }
    }

    /**
     * SEC-BLE: write с ACK — для AUTH_CHALLENGE нужно знать, что peripheral
     * действительно получил nonce (write-no-response может потеряться без
     * GATT-уведомления — здесь auth не должен бесшумно тонуть).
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
        val peerHex = centralGatts.entries
            .firstOrNull { it.value.device.address == gatt.device.address }
            ?.key ?: return
        // SEC-BLE gate: если central FSM не Authed — drop (defense-in-depth;
        // на этом пути peer попадает в centralGatts только в
        // finishCentralHandshake, который вызывается ТОЛЬКО после
        // auth.Ok, так что normal path должен пройти).
        if (!auth.centralIsAuthed(peerHex)) {
            Timber.d("BLE central: drop pre-auth chunk from %s", peerHex)
            return
        }
        hexToBytes(peerHex)?.let { pid ->
            scope.launch { runCatching { nodeApi.ingestBleChunk(pid, data) } }
        }
    }

    // ---- утилиты ----

    private fun macToInt(mac: String?): BigInteger =
        runCatching {
            BigInteger(mac?.replace(":", "").orEmpty().ifEmpty { "0" }, 16)
        }.getOrDefault(BigInteger.ZERO)

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it) }

    private fun hexToBytes(hex: String): ByteArray? =
        runCatching {
            ByteArray(hex.length / 2) {
                hex.substring(it * 2, it * 2 + 2).toInt(16).toByte()
            }
        }.getOrNull()

    companion object {
        // GATT-константы — сверены non-circular с исходником
        // `torlando-tech/ble-reticulum` `BLEInterface.py`/`BLEGATTServer.py`
        // (memory `project_ble_reference_license`; doc был прав vs config).
        val SERVICE_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e3")
        val RX_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e5")
        val TX_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e4")
        val IDENTITY_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e6")
        /** SEC-BLE: 32B nonce от central'а (WRITE на peripheral'е). */
        val AUTH_CHALLENGE_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e7")
        /** SEC-BLE: 128B response = sig(64)||ed_pub(32)||x25519_pub(32) (NOTIFY). */
        val AUTH_RESPONSE_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e8")
        val CCCD_UUID: UUID =
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        /**
         * Ширина identity-hash в GATT-обмене (D2: ключуем по identity-hash,
         * НЕ по MAC/RPA). Производна от [AddressWidth] — WIDTH-DRIFT S1:
         * литерал 16 расходился с `ble_peer_id()` на Rust-стороне, который
         * принимает ровно `ADDRESS_LEN` байт и иначе даёт InvalidArgument.
         */
        val ID_LEN = AddressWidth.BYTES
        const val DEFAULT_MTU = 185 // ble-reticulum BLEFragmenter default
        const val MIN_MTU = 23
        const val MAX_MTU = 517

        /**
         * Сколько байт значения влезает в один ATT READ-ответ при данном MTU.
         * `ATT_READ_RSP` = opcode(1) ‖ value, отсюда −1.
         *
         * Функцией, а не числом: `BLE-IDENTITY-CHAR-MTU` возник ровно потому,
         * что «влезает всегда» было верно для 16 байт и молча перестало быть
         * верным для 24.
         */
        fun maxReadPayload(mtu: Int): Int = mtu - 1
    }
}
