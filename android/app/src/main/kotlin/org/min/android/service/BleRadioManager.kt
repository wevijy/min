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
 * GATT. Пир ключуется 16-байтовым **identity-hash** (D2, НЕ MAC) —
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
    /** S5/D7 battery-профиль: "aggressive"|"balanced"|"saver"
     *  (из Rust `[ble] power_mode` через `nodeApi.blePowerMode()`). */
    private val powerMode: String = "balanced",
) {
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
     * Поднять радио. `ownIdentity` — 16B из `startBle`. Идемпотентно.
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
        dialing.clear()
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
        service.addCharacteristic(rx)
        service.addCharacteristic(tx)
        service.addCharacteristic(identity)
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
                if (peer != null) {
                    serverDeviceById.remove(peer.toHex())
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
            if (characteristic.uuid == RX_CHAR_UUID) {
                val known = serverPeerByAddr[device.address]
                if (known == null && value.size == ID_LEN) {
                    // identity-handshake: первый 16B write = identity пира.
                    serverPeerByAddr[device.address] = value
                    serverDeviceById[value.toHex()] = device
                    scope.launch {
                        runCatching {
                            nodeApi.blePeerConnected(value, negotiatedMtu(device).toUShort())
                        }
                    }
                } else if (known != null) {
                    scope.launch {
                        runCatching { nodeApi.ingestBleChunk(known, value) }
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
                serverSubscribed[device.address] =
                    value.isNotEmpty() && value[0].toInt() != 0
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
                    val peerHex = centralGatts.entries
                        .firstOrNull { it.value.device.address == gatt.device.address }
                        ?.key
                    if (peerHex != null) {
                        centralGatts.remove(peerHex)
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
            pendingMtu[gatt.device.address] = mtu.coerceIn(MIN_MTU, MAX_MTU)
            gatt.discoverServices()
        }

        @SuppressLint("MissingPermission")
        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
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
            @Suppress("DEPRECATION")
            val peerId = characteristic.value ?: return
            if (peerId.size != ID_LEN) {
                runCatching { gatt.disconnect() }
                return
            }
            finishCentralHandshake(gatt, peerId)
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
            if (value.size != ID_LEN) {
                runCatching { gatt.disconnect() }
                return
            }
            finishCentralHandshake(gatt, value)
        }

        @SuppressLint("MissingPermission")
        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            if (characteristic.uuid != TX_CHAR_UUID) return
            @Suppress("DEPRECATION")
            val data = characteristic.value ?: return
            dispatchInbound(gatt, data)
        }

        // API33+ overload.
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            if (characteristic.uuid != TX_CHAR_UUID) return
            dispatchInbound(gatt, value)
        }
    }

    private val pendingMtu = ConcurrentHashMap<String, Int>()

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

    private fun dispatchInbound(gatt: BluetoothGatt, data: ByteArray) {
        val peerHex = centralGatts.entries
            .firstOrNull { it.value.device.address == gatt.device.address }
            ?.key ?: return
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
        val CCCD_UUID: UUID =
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        const val ID_LEN = 16 // 16B identity-hash (D2)
        const val DEFAULT_MTU = 185 // ble-reticulum BLEFragmenter default
        const val MIN_MTU = 23
        const val MAX_MTU = 517
    }
}
