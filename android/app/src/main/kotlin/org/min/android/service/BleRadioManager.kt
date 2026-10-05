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
 * `BLE-GATT-READ-IGNORES-OFFSET`: хвост значения характеристики для ATT
 * READ_BLOB. `null` — сдвиг за пределами значения, то есть в ответ идёт
 * `GATT_INVALID_OFFSET`, а не молча снова начало буфера.
 *
 * Отдельной функцией, а не выражением в колбэке: колбэк тянет BLE-стэк и
 * unit-тестом не берётся, а арифметика сдвига берётся (тот же приём, что
 * [BleChallengeStateMachine], вынесенный из этого файла ради теста).
 */
internal fun attReadSlice(value: ByteArray, offset: Int): ByteArray? =
    if (offset < 0 || offset > value.size) null else value.copyOfRange(offset, value.size)

/** identity-hash в нижнем hex. Отдельно от члена [BleRadioManager], чтобы
 *  вынесенные решения не тянули класс (а с ним BLE-стэк) в unit-тест. */
internal fun ByteArray.bleIdHex(): String = joinToString("") { "%02x".format(it) }

/**
 * `BLE-IDENTITY-CHAR-WORLD-READABLE`: одноразовая метка GATT-соединения
 * вместо стабильного `ownId`. Чеканится РОВНО один раз на `deviceAddr` (через
 * [cache]) и дальше отдаётся тем же значением — иначе повторный READ
 * Identity-char на разных offset'ах ([attReadSlice]) резал бы РАЗНЫЕ буферы, а
 * первый write в RX и последующий чтение Identity-char того же соединения
 * разошлись бы.
 *
 * Пуре-функция теста ради (тот же приём, что [attReadSlice],
 * [registerAuthedServerPeer]): [mint] и [cache] вызывающий подставляет сам,
 * поэтому источник случайности проверяется без BLE-стэка.
 */
internal fun linkLabel(
    deviceAddr: String,
    mint: () -> ByteArray,
    cache: MutableMap<String, ByteArray>,
): ByteArray = cache.getOrPut(deviceAddr, mint)

/**
 * Реальный источник [linkLabel]'а: `SecureRandom`, ширина —
 * [AddressWidth.BYTES] (та же, что была у `ownId`, чтобы `attReadSlice`/
 * `warnIdentityLength`/`BLE-IDENTITY-CHAR-MTU` не задело).
 */
internal fun mintLinkLabel(): ByteArray =
    ByteArray(AddressWidth.BYTES).also { SecureRandom().nextBytes(it) }

/**
 * `BLE-EGRESS-NO-AUTH-GATE`, central-плечо: можно ли писать исходящий чанк в
 * RX пира, к которому подключились мы.
 *
 * Прежняя помпа не спрашивала об этом ничего — аутентификация гейтила приём и
 * не гейтила отдачу, и трафик узла уходил стороне, не доказавшей владение
 * ключом. Решение вынесено из помпы, потому что помпа тянет `NodeApi` и GATT,
 * а сам вопрос чистый (тот же приём, что [attReadSlice]).
 */
internal fun egressToLinkedPeripheralAllowed(
    auth: BleChallengeStateMachine,
    deviceAddr: String,
): Boolean = auth.centralIsAuthed(deviceAddr)

/**
 * `BLE-EGRESS-NO-AUTH-GATE`, peripheral-плечо: можно ли слать NOTIFY
 * подключившемуся к нам central'у.
 *
 * Подписка на CCCD (`subscribed`) не доказывает ничего: её ставит кто угодно,
 * дотянувшийся до GATT-сервера. Прежняя редакция смотрела только на неё.
 */
internal fun egressToSubscribedCentralAllowed(
    auth: BleChallengeStateMachine,
    deviceAddr: String,
    subscribed: Boolean,
): Boolean = subscribed && auth.peripheralIsAuthed(deviceAddr)

/**
 * `BLE-UNBOUNDED-CONCURRENT-DIAL`: открывать ли ещё одно central-соединение.
 *
 * `activeLinks` = уже набираемые + уже установленные. Без потолка густой эфир
 * открывал столько GATT-клиентов, сколько успел просканировать, а стек Android
 * начинает отдавать `status=133` и роняет заодно живые линки.
 *
 * `BLE-MAC-ARBITRATION-DEAD`: у решения намеренно **нет** MAC-входа. Сортировка
 * «меньший MAC инициирует connect» здесь стояла, но арбитражем не была: своему
 * приложению `BluetoothAdapter.getAddress()` отдаёт константу, а у соседа
 * адрес настоящий и ротируемый.
 */
internal fun shouldDialPeer(
    alreadyConnected: Boolean,
    activeLinks: Int,
    maxLinks: Int,
): Boolean = !alreadyConnected && activeLinks < maxLinks

/** `BLE-PREPARED-WRITE-UNHANDLED`: что делать с фрагментом ATT-записи. */
internal enum class BleWriteDisposition {
    /** Обычная запись — исполняем протокол. */
    PROCESS,

    /** Prepared write: копится в контроллере до EXECUTE. Наш протокол длинных
     *  записей не использует, поэтому отвечаем `GATT_REQUEST_NOT_SUPPORTED`.
     *  Прежняя редакция исполняла такой фрагмент немедленно и как обычный
     *  write — протокол шёл дважды и не в том порядке. */
    REJECT_UNSUPPORTED,
}

internal fun preparedWriteDisposition(preparedWrite: Boolean): BleWriteDisposition =
    if (preparedWrite) BleWriteDisposition.REJECT_UNSUPPORTED else BleWriteDisposition.PROCESS

/** `BLE-IDENTITY-CHAR-MTU`: что делать со связью после провала MTU-негоциации. */
internal enum class MtuFailureDisposition {
    /** `mtu` всё ещё несёт `idLen` байт в READ-ответе — продолжаем как обычно. */
    PROCEED,

    /** Identity-char гарантированно обрежется на этом MTU — доводить связь до
     *  `discoverServices()`/`readCharacteristic()` бессмысленно, тратит два
     *  round-trip'а на исход, который уже известен здесь. */
    DISCONNECT,
}

/**
 * `BLE-IDENTITY-CHAR-MTU`: исход уже известен в `onMtuChanged`, а не через
 * два колбэка на обрезанном `onCharacteristicRead` — считаем его здесь и
 * прямой функцией, а не только логом, чтобы поведение было проверяемо тестом.
 */
internal fun mtuFailureDisposition(mtu: Int, idLen: Int): MtuFailureDisposition =
    if (BleRadioManager.maxReadPayload(mtu) < idLen) {
        MtuFailureDisposition.DISCONNECT
    } else {
        MtuFailureDisposition.PROCEED
    }

/**
 * Регистрация пира в карте маршрутизации исходящего ПОСЛЕ того, как FSM
 * признала соединение `Authed`. Вынесена отдельной функцией по тому же
 * поводу, что и остальные решения в этом файле: сам `put` непроверяем на
 * устройстве, а вопрос «должны ли мы вообще сюда попадать» — да
 * (`BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`).
 *
 * Функция НЕ гейтит ничего сама — она делает то же, что раньше делала
 * inline-строка `serverDeviceById[peer.toHex()] = device` (безусловный
 * `put`, вытесняющий прежнюю запись под этим ключом). Гейт живёт у
 * ВЫЗЫВАЮЩЕГО: до фикса `SEC-BLE-SYMMETRIC-AUTH` вызывающий достигал этой
 * точки, доказав только СВОЮ личность (peripheral отвечал на challenge
 * central'а), а личность central'а — заявленный `peerIdHex` — не
 * проверялась вовсе. Возвращает вытесненную запись (или `null`), чтобы
 * вызывающий и тесты видели цену вызова числом, а не как «упало/не упало».
 */
internal fun <D : Any> registerAuthedServerPeer(
    peerIdHex: String,
    device: D,
    serverDeviceById: ConcurrentMap<String, D>,
): D? = serverDeviceById.put(peerIdHex, device)

/**
 * Разбор отключения на серверном (peripheral) плече. Возвращает id пира, о чьём
 * отключении надо сообщить ядру, либо `null`.
 *
 * Три строки бэклога сходятся здесь:
 * * `BLE-PEER-DISCONNECT-UNAUTHENTICATED` — уведомляем ядро только если пир был
 *   аутентифицирован. Прежнее условие проверяло `peer != null`, то есть то, что
 *   сосед сам записал первым `ID_LEN`-байтовым write'ом; неаутентифицированный
 *   сосед отключением сбрасывал живой линк жертвы. Ответ FSM снимается **до**
 *   `forgetPeripheral`, иначе он уже стёрт.
 * * `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION` — из карты маршрутизации
 *   удаляется только **своя** пара (двухаргументный `remove`), иначе уходит
 *   запись пира, чей id этот сосед назвал своим.
 * * `BLE-MTU-MAPS-NEVER-EVICTED` — `serverMtu` теряет адрес здесь; раньше
 *   `remove` не было ни на одном пути, и карта росла по вращающемуся RPA.
 *
 * Обобщена по типу устройства, чтобы тест подставлял строку вместо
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
 * Разбор отключения на central-плече. Возвращает доказанный id пира (hex) или
 * `null`, если до `Authed` дело не дошло.
 *
 * `BLE-MTU-MAPS-NEVER-EVICTED` — у `pendingMtu` не было ни одного `remove`.
 * `BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID` — личность берётся из состояния этого
 * соединения, а не обратным поиском по карте, ключуемой заявленным id.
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
    if (peerHex != null) centralGatts.remove(peerHex, gatt)
    return peerHex
}

/**
 * Шаг 6 S4 — Kotlin BLE-радио. Clean-room по протоколу
 * `torlando-tech/ble-reticulum` (MIT). Каждый узел = **central**
 * (scan+GATT-клиент) И **peripheral** (advertise+GATT-сервер)
 * одновременно; при `!isMultipleAdvertisementSupported()` —
 * central-only fallback (D3).
 *
 * Несущий шов (D1): Rust владеет фрагментацией.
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
    /** S5/D7 battery-профиль: "aggressive"|"balanced"|"saver"
     *  (из Rust `[ble] power_mode` через `nodeApi.blePowerMode()`). */
    private val powerMode: String = "balanced",
) {
    /** SEC-BLE: FSM challenge/response (вынесен для unit-тестируемости). */
    private val auth: BleChallengeStateMachine = BleChallengeStateMachine(
        // `BLE-IDENTITY-CHAR-WORLD-READABLE` плечо (б): одноразовая пара на
        // соединение, генерируется и подписывает внутри ОДНОГО FFI-вызова —
        // приватный ключ наружу не выходит и не переживает вызов.
        ephemeralSign = { nonce -> uniffi.min_ffi.bleEphemeralSign(nonce) },
        verifyCallback = { peerEd, peerX, nonce, sig ->
            uniffi.min_ffi.identityVerifyBleAuth(peerEd, peerX, nonce, sig)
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
    /**
     * `BLE-IDENTITY-CHAR-WORLD-READABLE`: одноразовая метка этого соединения
     * (device-address, НЕ identity-hash) — см. [linkLabel]. Раздельно для
     * peripheral- и central-роли: у одного и того же удалённого устройства
     * это два независимых GATT-соединения (мы peripheral для его central'а и
     * central для его peripheral'а), метка не должна совпасть.
     */
    private val serverLabelByAddr = ConcurrentHashMap<String, ByteArray>()
    private val centralLabelByAddr = ConcurrentHashMap<String, ByteArray>()
    // К каким адресам мы уже инициировали connect (central). Дедуп + потолок
    // одновременных линков; арбитража по MAC здесь больше нет — см.
    // `BLE-MAC-ARBITRATION-DEAD` в `scanCallback`.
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
     * Поднять радио. Идемпотентно. `BLE-IDENTITY-CHAR-WORLD-READABLE`: радио
     * больше не принимает и не хранит настоящий identity-hash узла — по
     * GATT ходят только одноразовые метки соединения ([linkLabel]).
     * При отсутствии адаптера/прав/BT-выкл — лог + no-op (не крэш):
     * UI-слой отвечает за запрос прав/включение BT.
     */
    @SuppressLint("MissingPermission") // hasBlePerms() гейтит каждый путь.
    fun start() {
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
        started = true

        startGattServerAndAdvertise(ad)
        startScan(ad)
        startOutboundPump()
        Timber.i("BLE radio started")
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

    // ---- outbound: ядро → радио ----

    @SuppressLint("MissingPermission")
    private fun startOutboundPump() {
        outboundJob = scope.launch {
            while (started) {
                val out = runCatching { nodeApi.recvBleOutbound() }.getOrNull() ?: break
                val idHex = out.to.toHex()
                // `BLE-EGRESS-NO-AUTH-GATE`: аутентификация гейтила ingress и не
                // гейтила egress — трафик узла уходил стороне, не доказавшей
                // владение ключом. Оба плеча спрашивают FSM тем же вопросом,
                // что и приём.
                // central-путь: пишем в RX удалённого peripheral'а.
                val gatt = centralGatts[idHex]
                if (gatt != null && egressToLinkedPeripheralAllowed(auth, gatt.device.address)) {
                    val svc = gatt.getService(SERVICE_UUID)
                    val rx = svc?.getCharacteristic(RX_CHAR_UUID)
                    if (rx != null) {
                        writeChar(gatt, rx, out.chunk)
                        continue
                    }
                }
                // peripheral-путь: notify в TX подписанному АУТЕНТИФИЦИРОВАННОМУ
                // central'у. Подписка на CCCD ничего не доказывает — её ставит
                // кто угодно, кто дотянулся до GATT-сервера.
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
        // SEC-BLE: AUTH_RESPONSE — peripheral notify'ит combined
        // sig||ed||x25519||peer_nonce (SEC-BLE-SYMMETRIC-AUTH: хвостовые 32B —
        // встречный challenge central'у).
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
        // SEC-BLE-SYMMETRIC-AUTH: AUTH_PEER_RESPONSE — central WRITE'ит
        // встречный proof (128B sig||ed||x25519) до того, как peripheral
        // поставит `Authed`.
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
                // `BLE-PEER-DISCONNECT-UNAUTHENTICATED`: страж сторожил не ту
                // пару — комментарий обещал «только если peer был auth'нут», а
                // условие проверяло лишь `peer != null`, то есть то, что сосед
                // сам записал первым 24-байтовым write'ом. Спрашиваем FSM ДО
                // `forgetPeripheral`, иначе ответ уже стёрт.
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
            // `BLE-IDENTITY-CHAR-WORLD-READABLE`: Identity-char READ отдаёт
            // одноразовую метку соединения, НЕ настоящий identity-hash узла.
            val full = if (characteristic.uuid == IDENTITY_CHAR_UUID) {
                linkLabel(device.address, ::mintLinkLabel, serverLabelByAddr)
            } else {
                ByteArray(0)
            }
            // `BLE-GATT-READ-IGNORES-OFFSET`: ATT-клиент дочитывает длинное
            // значение серией READ_BLOB со сдвигом. Прежний обработчик слал
            // весь буфер на любой offset ⇒ повтор первых байт вместо хвоста.
            // Сегодня адрес (24 Б) влезает в один ответ при MTU ≥ 26, но
            // «влезает всегда» уже один раз перестало быть верным
            // (`BLE-IDENTITY-CHAR-MTU`), поэтому режем честно.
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
            // `BLE-PREPARED-WRITE-UNHANDLED`: prepared write копится в очереди
            // контроллера и применяется по EXECUTE. Прежний код исполнял такой
            // фрагмент немедленно и как обычный write — то есть протокол
            // выполнялся дважды и не в том порядке, а на EXECUTE никто не
            // отвечал. Наш протокол длинных записей не использует: отказываем
            // явно, чтобы стек не ждал.
            if (preparedWriteDisposition(preparedWrite) == BleWriteDisposition.REJECT_UNSUPPORTED) {
                Timber.w("BLE peripheral: prepared write отвергнут (addr=%s)", device.address)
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
                        // identity-handshake: первый 24B write. Длина ещё
                        // гейтит распознавание шага (совместимость со старой
                        // сборкой, которая шлёт настоящий `ownId` той же
                        // длины) — но `BLE-IDENTITY-CHAR-WORLD-READABLE`:
                        // СОДЕРЖИМОЕ `value` больше не читаем и не храним,
                        // заявлять нечего. Ключ — СВОЯ метка этого же
                        // соединения (та же, что отдана READ Identity-char).
                        //
                        // SEC-BLE: НЕ вызываем `blePeerConnected` сейчас —
                        // только после успешного challenge/response. Иначе
                        // ядро увидит peer'а ДО proof-of-possession.
                        //
                        // `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION`: карта
                        // `serverDeviceById` заполняется ПОСЛЕ auth (см. ветку
                        // AUTH_PEER_RESPONSE — с `SEC-BLE-SYMMETRIC-AUTH` это
                        // уже ВТОРОЙ раунд, не первый).
                        val label = linkLabel(device.address, ::mintLinkLabel, serverLabelByAddr)
                        serverPeerByAddr[device.address] = label
                        auth.peripheralOnIdWrite(device.address, label)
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
                    // payload, собираем combined response (+ встречный
                    // nonce), notify'им. Это доказывает НАШУ личность — ещё
                    // не central'ову: `Authed` и регистрация в
                    // `serverDeviceById` ждут AUTH_PEER_RESPONSE ниже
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
                    // `SEC-BLE-SYMMETRIC-AUTH`: central доказывает владение
                    // ОДНОРАЗОВОЙ парой встречным подписанным nonce. Только на
                    // успех — `Authed` и место в карте маршрутизации
                    // исходящего (закрывает
                    // `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`
                    // требованием второго раунда до регистрации — но не
                    // привязкой к заявленному id: `BLE-IDENTITY-CHAR-WORLD-READABLE`
                    // убрал саму привязку, `addressVerified` теперь всегда `false`).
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
                                    "BLE peripheral: peer proof ok, но claimed id пуст (addr=%s)",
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
            // `BLE-PREPARED-WRITE-UNHANDLED`, дескрипторное плечо — см. выше.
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
            // `BLE-PREPARED-WRITE-UNHANDLED`: очередь мы не набираем (каждый
            // prepared-фрагмент отвергнут выше), но на EXECUTE ответить обязаны
            // — иначе клиент ждёт ATT-таймаут.
            gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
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
            // `BLE-MAC-ARBITRATION-DEAD`: здесь стояла сортировка по MAC
            // («меньший инициирует connect»), взятая из `_select_peers_to_connect`
            // ble-reticulum. На Android она не арбитраж, а лотерея:
            // `BluetoothAdapter.getAddress()` приложению отдаёт константу
            // (`LOCAL_MAC_ADDRESS` — системное разрешение), тогда как у соседа
            // адрес настоящий и вдобавок ротируемый (RPA). Сравнение константы
            // с ротируемым значением давало разный исход для одной и той же
            // пары в разное время — то есть ровно то отсутствие детерминизма,
            // ради которого ветку и писали. Дедупликация линка держится на
            // `centralConnectedByAddr` + `dialing`.
            // `BLE-UNBOUNDED-CONCURRENT-DIAL`: без потолка густой эфир открывал
            // столько GATT-клиентов, сколько успел просканировать, — стек
            // Android начинает отдавать 133/GATT_ERROR, и живые линки страдают
            // вместе с новыми.
            if (!shouldDialPeer(
                    alreadyConnected = centralConnectedByAddr(addr),
                    activeLinks = dialing.size + centralGatts.size,
                    maxLinks = MAX_CENTRAL_LINKS,
                )
            ) {
                Timber.d(
                    "BLE central: %s пропущен (уже линк либо потолок %d)",
                    addr,
                    MAX_CENTRAL_LINKS,
                )
                return
            }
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
            // MTU-негоциация провалилась — работаем на дефолтном MTU,
            // bogus-значение не кэшируем.
            Timber.w("BLE central: MTU negotiation failed status=%d", status)
            // BLE-IDENTITY-CHAR-MTU: на дефолтных 23 Б в READ-ответ влезает
            // MIN_MTU-1 = 22 Б, а адрес с 2026-08 занимает 24 ⇒ Identity-char
            // приедет обрезанным и хендшейк всё равно умрёт проверкой длины —
            // исход уже известен здесь, отключаемся сразу вместо того, чтобы
            // тратить discoverServices()+readCharacteristic() на связь, у
            // которой нет шанса дойти до Authed.
            if (mtuFailureDisposition(MIN_MTU, ID_LEN) == MtuFailureDisposition.DISCONNECT) {
                Timber.w(
                    "BLE central: дефолтный MTU %d несёт %d Б в READ, а адрес занимает %d — " +
                        "Identity-char обрежется, отключаемся не дожидаясь хендшейка",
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
                Timber.w("BLE central: нет Identity-char — отключаемся")
                runCatching { gatt.disconnect() }
                return
            }
            // Android-central: явный read Identity-char (BlueZ-implicit
            // аналога нет — без него identity peripheral'а при connect неизвестна).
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
    /** Map device.address → claimed peer identity-hash ([ID_LEN] bytes, the address width). */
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
        val nonce = auth.centralOnIdentityClaimed(gatt.device.address, peerHex)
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
     * SEC-BLE central step 2 — пришёл AUTH_RESPONSE NOTIFY (combined,
     * [BleChallengeStateMachine.COMBINED_RESPONSE_LEN]B). Verify
     * sig+identity-hash через FSM. На успех peripheral доказал СЕБЯ — но мы
     * ещё не доказали себя ЕМУ (`SEC-BLE-SYMMETRIC-AUTH`): подписываем
     * хвостовой peer_nonce и WRITE'им в AUTH_PEER_RESPONSE, прежде чем
     * finishCentralHandshake. На fail — disconnect.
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
                // `BLE-IDENTITY-CHAR-WORLD-READABLE`: пара одноразовая,
                // `r.addressVerified` всегда `false` — узнавание постоянного
                // собеседника решает слой выше (визитка/бандл), не BLE.
                pendingChallengeNonce.remove(gatt.device.address)

                // `SEC-BLE-SYMMETRIC-AUTH`: peripheral вложил встречный nonce
                // в хвост combined-ответа — теперь наш черёд доказать ему
                // владение заявленным `peerId`.
                val peerNonce = payload.copyOfRange(
                    BleChallengeStateMachine.RESPONSE_LEN,
                    BleChallengeStateMachine.COMBINED_RESPONSE_LEN,
                )
                val proof = try {
                    auth.buildPeerProof(peerNonce)
                } catch (t: Throwable) {
                    Timber.w("BLE central: не смог подписать peer proof: %s", t.message)
                    runCatching { gatt.disconnect() }
                    return
                }
                val svc = gatt.getService(SERVICE_UUID)
                val peerRespCh = svc?.getCharacteristic(AUTH_PEER_RESPONSE_CHAR_UUID)
                if (peerRespCh == null) {
                    Timber.w("BLE central: peripheral без AUTH_PEER_RESPONSE — disconnect")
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
        // `BLE-IDENTITY-CHAR-WORLD-READABLE`: write в RX (handshake к
        // peripheral'у) несёт одноразовую метку этого соединения, не
        // настоящий `ownId`.
        writeChar(gatt, rx, linkLabel(gatt.device.address, ::mintLinkLabel, centralLabelByAddr))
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
        // SEC-BLE gate: личность берём из состояния ЭТОГО соединения. Прежний
        // обратный поиск по `centralGatts` шёл через ключ «заявленный id»
        // (`BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`).
        val peerHex = auth.centralAuthedPeer(gatt.device.address) ?: run {
            Timber.d("BLE central: drop pre-auth chunk from %s", gatt.device.address)
            return
        }
        hexToBytes(peerHex)?.let { pid ->
            scope.launch { runCatching { nodeApi.ingestBleChunk(pid, data) } }
        }
    }

    // ---- утилиты ----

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
        // (MIT, порт констант разрешён; service-UUID в протокол-доке и в
        // `config_example.toml` расходились — права оказалась дока).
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
        /**
         * SEC-BLE: `COMBINED_RESPONSE_LEN`B response (NOTIFY) =
         * sig(64)||ed_pub(32)||x25519_pub(32)||peer_nonce(32) = 160 Б.
         * `SEC-BLE-SYMMETRIC-AUTH`: хвостовые 32 Б — встречный nonce
         * central'у, см. [AUTH_PEER_RESPONSE_CHAR_UUID].
         */
        val AUTH_RESPONSE_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e8")
        /**
         * `SEC-BLE-SYMMETRIC-AUTH`: central WRITE'ит сюда 128B
         * sig||ed_pub||x25519_pub — proof владения claimed id, доказанный
         * встречным nonce из хвоста combined AUTH_RESPONSE. Без этого шага
         * peripheral раньше ставил `Authed` и регистрировал пира в
         * `serverDeviceById`, доказав только СВОЮ личность
         * (`BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION-GATE-IS-FREE`).
         */
        val AUTH_PEER_RESPONSE_CHAR_UUID: UUID =
            UUID.fromString("37145b00-442d-4a94-917f-8f42c5da28e9")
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

        /**
         * `BLE-UNBOUNDED-CONCURRENT-DIAL`: потолок одновременных central-линков.
         * Число — не эмпирика этого проекта, а известная граница стека Android
         * (7 одновременных LE-соединений на контроллер у большинства чипсетов);
         * держим ниже неё, чтобы место оставалось и входящим. Различитель для
         * пересмотра — счёт `status=133` в логе на плотном стенде.
         */
        const val MAX_CENTRAL_LINKS = 4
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
