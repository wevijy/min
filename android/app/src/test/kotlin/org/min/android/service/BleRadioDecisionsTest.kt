// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.ConcurrentHashMap
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * Красно-зелёные руки на решения BLE-радио, вынесенные из
 * Android-колбэков ради теста (`attReadSlice` — тот же приём).
 *
 * Каждая рука названа строкой бэклога, которую она сторожит, и каждая
 * проверена контрфактом: тело вынесенной функции временно возвращалось к
 * до-фиксовому предикату, рука краснела, фикс возвращался — зеленела. Что
 * именно подменялось, сказано в докблоке руки.
 *
 * Всё здесь — чистый JVM: FSM [BleChallengeStateMachine] Android-стэка не
 * тянет, карты подставляются `ConcurrentHashMap`, устройство — строкой
 * (функции обобщены по его типу именно за этим).
 */
class BleRadioDecisionsTest {

    private val addr = "AA:BB:CC:DD:EE:01"
    private val otherAddr = "AA:BB:CC:DD:EE:02"
    private val peerId = ByteArray(AddressWidth.BYTES) { 0x11.toByte() }
    private val peerHex = peerId.bleIdHex()

    /** FSM с детерминированными ключами; чужие подписи считаются верными. */
    private fun fsm(): BleChallengeStateMachine =
        BleChallengeStateMachine(
            ephemeralSign = { _ ->
                BleEphemeralSignature(
                    edPub = ByteArray(32) { 0x44.toByte() },
                    x25519Pub = ByteArray(32) { 0x55.toByte() },
                    sig = ByteArray(BleChallengeStateMachine.SIG_LEN) { 0x33.toByte() },
                )
            },
            verifyCallback = { _, _, _, _ -> true },
            rng = { ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x66.toByte() } },
        )

    /**
     * Доводит peripheral-плечо FSM до `Authed` по этому адресу — оба раунда
     * `SEC-BLE-SYMMETRIC-AUTH`: challenge/response (доказываем СЕБЯ) и
     * peer-proof (central доказывает СЕБЯ нам). `fsm()` принимает любую
     * подпись/биндинг, поэтому proof здесь — любые 128 байт нужной длины.
     */
    private fun authPeripheral(auth: BleChallengeStateMachine, address: String, id: ByteArray) {
        auth.peripheralOnIdWrite(address, id)
        val outcome = auth.peripheralOnChallenge(
            address,
            ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x77.toByte() },
        )
        assertTrue(
            "предусловие руки: challenge принят",
            outcome is BleChallengeStateMachine.ChallengeOutcome.Respond,
        )
        assertFalse(
            "предусловие руки: после первого раунда ЕЩЁ не Authed (SEC-BLE-SYMMETRIC-AUTH)",
            auth.peripheralIsAuthed(address),
        )
        val peerProofResult = auth.peripheralOnPeerProof(
            address,
            ByteArray(BleChallengeStateMachine.RESPONSE_LEN) { 0x99.toByte() },
        )
        assertTrue(
            "предусловие руки: peer proof принят",
            peerProofResult is BleChallengeStateMachine.AuthResult.Ok,
        )
        assertTrue("предусловие руки: peripheral дошёл до Authed", auth.peripheralIsAuthed(address))
    }

    /** Доводит central-плечо FSM до `Authed` по этому адресу. */
    private fun authCentral(auth: BleChallengeStateMachine, address: String, idHex: String) {
        auth.centralOnIdentityClaimed(address, idHex)
        val response = ByteArray(BleChallengeStateMachine.COMBINED_RESPONSE_LEN) { 0x88.toByte() }
        val result = auth.centralOnResponse(address, response)
        assertTrue(
            "предусловие руки: central принял ответ",
            result is BleChallengeStateMachine.AuthResult.Ok,
        )
        assertTrue("предусловие руки: central дошёл до Authed", auth.centralIsAuthed(address))
    }

    // ---- BLE-EGRESS-NO-AUTH-GATE ----

    /**
     * Контрфакт: тело [egressToSubscribedCentralAllowed] возвращалось к
     * до-фиксовому `subscribed` — рука краснела ровно на первом ассерте
     * (подписан, не аутентифицирован ⇒ раньше слали).
     */
    @Test
    fun cccd_subscription_alone_does_not_open_egress_to_a_central() {
        val auth = fsm()
        // Сосед подписался на TX и назвал id — но челленджа ещё не было.
        auth.peripheralOnIdWrite(addr, peerId)
        assertFalse(
            "подписка без auth не должна открывать отдачу",
            egressToSubscribedCentralAllowed(auth, addr, subscribed = true),
        )

        val authed = fsm()
        authPeripheral(authed, addr, peerId)
        assertTrue(
            "после auth отдача открыта",
            egressToSubscribedCentralAllowed(authed, addr, subscribed = true),
        )
        assertFalse(
            "без подписки отдавать некуда",
            egressToSubscribedCentralAllowed(authed, addr, subscribed = false),
        )
    }

    /**
     * Контрфакт: тело [egressToLinkedPeripheralAllowed] возвращалось к
     * до-фиксовому `true` (помпа central-плеча не спрашивала ничего) — рука
     * краснела на первом ассерте.
     */
    @Test
    fun a_dialed_link_does_not_open_egress_before_the_peer_proved_its_key() {
        val auth = fsm()
        auth.centralOnIdentityClaimed(addr, peerHex)
        assertFalse(
            "линк есть, доказательства нет",
            egressToLinkedPeripheralAllowed(auth, addr),
        )

        authCentral(auth, addr, peerHex)
        assertTrue("после auth отдача открыта", egressToLinkedPeripheralAllowed(auth, addr))
        assertFalse(
            "другой адрес авторизацию не наследует",
            egressToLinkedPeripheralAllowed(auth, otherAddr),
        )
    }

    // ---- BLE-UNBOUNDED-CONCURRENT-DIAL ----

    /**
     * Контрфакт: тело [shouldDialPeer] возвращалось к до-фиксовому
     * `!alreadyConnected` (потолка не было) — рука краснела на ассерте про
     * `activeLinks == maxLinks`.
     */
    @Test
    fun dialing_stops_at_the_link_cap() {
        assertTrue(shouldDialPeer(alreadyConnected = false, activeLinks = 0, maxLinks = 4))
        assertTrue(shouldDialPeer(alreadyConnected = false, activeLinks = 3, maxLinks = 4))
        assertFalse(
            "на потолке новый connect не открывается",
            shouldDialPeer(alreadyConnected = false, activeLinks = 4, maxLinks = 4),
        )
        assertFalse(
            "за потолком тоже",
            shouldDialPeer(alreadyConnected = false, activeLinks = 9, maxLinks = 4),
        )
        assertFalse(
            "уже подключённого не набираем и под потолком",
            shouldDialPeer(alreadyConnected = true, activeLinks = 0, maxLinks = 4),
        )
    }

    /** Потолок из прода — не литерал теста: значение берётся из кода. */
    @Test
    fun the_shipped_cap_is_positive_and_bounded() {
        assertTrue(BleRadioManager.MAX_CENTRAL_LINKS in 1..7)
    }

    // ---- BLE-PREPARED-WRITE-UNHANDLED ----

    /**
     * Контрфакт: [preparedWriteDisposition] возвращала `PROCESS` на любой
     * вход (до-фиксовое поведение — prepared-фрагмент исполнялся немедленно
     * как обычная запись) — рука краснела на первом ассерте.
     */
    @Test
    fun a_prepared_write_fragment_never_reaches_the_protocol() {
        assertEquals(
            BleWriteDisposition.REJECT_UNSUPPORTED,
            preparedWriteDisposition(preparedWrite = true),
        )
        assertEquals(
            BleWriteDisposition.PROCESS,
            preparedWriteDisposition(preparedWrite = false),
        )
    }

    // ---- BLE-IDENTITY-CHAR-MTU ----

    /**
     * Контрфакт: тело [mtuFailureDisposition] возвращало `PROCEED`
     * безусловно (до-фиксовое поведение — `onMtuChanged` падал в
     * `discoverServices()` независимо от исхода) — рука краснела на первом
     * ассерте.
     */
    @Test
    fun a_doomed_mtu_after_failed_negotiation_disconnects_instead_of_probing() {
        assertEquals(
            "22 Б в READ-ответ не несут 24-байтовый адрес — доигрывать некуда",
            MtuFailureDisposition.DISCONNECT,
            mtuFailureDisposition(mtu = 23, idLen = 24),
        )
        assertEquals(
            "MTU с запасом — продолжаем как обычно",
            MtuFailureDisposition.PROCEED,
            mtuFailureDisposition(mtu = 185, idLen = 24),
        )
    }

    /** Граница: `maxReadPayload(mtu) == idLen` — ровно влезает, ещё не DISCONNECT. */
    @Test
    fun mtu_failure_disposition_flips_exactly_where_the_payload_stops_fitting() {
        assertEquals(
            "mtu=24 -> payload=23 < idLen=24, ещё обрежется",
            MtuFailureDisposition.DISCONNECT,
            mtuFailureDisposition(mtu = 24, idLen = 24),
        )
        assertEquals(
            "mtu=25 -> payload=24 == idLen=24, влезает впритык",
            MtuFailureDisposition.PROCEED,
            mtuFailureDisposition(mtu = 25, idLen = 24),
        )
    }

    /** Сегодняшние прод-константы реально доходят до DISCONNECT, не гипотетический вход. */
    @Test
    fun the_shipped_default_mtu_is_doomed_for_the_shipped_address_width() {
        assertEquals(
            MtuFailureDisposition.DISCONNECT,
            mtuFailureDisposition(BleRadioManager.MIN_MTU, BleRadioManager.ID_LEN),
        )
    }

    // ---- BLE-PEER-DISCONNECT-UNAUTHENTICATED / -SERVER-DEVICE-MAP-CROSS-PEER-EVICTION / -MTU-MAPS-NEVER-EVICTED ----

    private class ServerMaps {
        val peerByAddr = ConcurrentHashMap<String, ByteArray>()
        val subscribed = ConcurrentHashMap<String, Boolean>()
        val authRespSubscribed = ConcurrentHashMap<String, Boolean>()
        val mtu = ConcurrentHashMap<String, Int>()
        val deviceById = ConcurrentHashMap<String, String>()
    }

    private fun serverCleanup(
        auth: BleChallengeStateMachine,
        maps: ServerMaps,
        address: String,
        device: String,
    ): ByteArray? = serverDisconnectCleanup(
        address,
        device,
        auth,
        maps.peerByAddr,
        maps.subscribed,
        maps.authRespSubscribed,
        maps.mtu,
        maps.deviceById,
    )

    /**
     * Контрфакт: условие уведомления возвращалось к до-фиксовому
     * `peer != null` — рука краснела на ассерте про `null`.
     */
    @Test
    fun an_unauthenticated_peer_cannot_announce_a_disconnect_for_the_id_it_claimed() {
        val auth = fsm()
        val maps = ServerMaps()
        // Сосед прислал только 24-байтовый id-write — челленджа не было.
        auth.peripheralOnIdWrite(addr, peerId)
        maps.peerByAddr[addr] = peerId
        maps.subscribed[addr] = true
        maps.mtu[addr] = 247
        maps.deviceById[peerHex] = "device-of-the-real-peer"

        val notify = serverCleanup(auth, maps, addr, "device-of-the-impostor")

        assertNull("ядру о таком отключении сообщать нечего", notify)
        assertEquals(
            "чужая запись маршрутизации уцелела",
            "device-of-the-real-peer",
            maps.deviceById[peerHex],
        )
    }

    /**
     * Контрфакт: `serverDeviceById.remove(key, value)` возвращался к
     * одноаргументному `remove(key)` — рука краснела на ассерте про
     * уцелевшую запись настоящего пира.
     */
    @Test
    fun a_disconnect_evicts_only_its_own_routing_entry() {
        val auth = fsm()
        val maps = ServerMaps()
        authPeripheral(auth, addr, peerId)
        maps.peerByAddr[addr] = peerId
        // Настоящий пир с тем же id живёт на другом соединении.
        maps.deviceById[peerHex] = "device-of-the-real-peer"

        val notify = serverCleanup(auth, maps, addr, "device-of-the-impostor")

        assertArrayEquals("аутентифицированный отключился — ядру сообщаем", peerId, notify)
        assertEquals(
            "снесена была бы чужая пара",
            "device-of-the-real-peer",
            maps.deviceById[peerHex],
        )

        // А своя пара уходит.
        val own = ServerMaps()
        val ownAuth = fsm()
        authPeripheral(ownAuth, addr, peerId)
        own.peerByAddr[addr] = peerId
        own.deviceById[peerHex] = "own-device"
        assertArrayEquals(peerId, serverCleanup(ownAuth, own, addr, "own-device"))
        assertNull("своя пара снята", own.deviceById[peerHex])
    }

    /**
     * Контрфакт: строка `serverMtu.remove(deviceAddr)` убиралась из
     * [serverDisconnectCleanup] (до-фиксовое состояние — `remove` не было ни
     * на одном пути) — рука краснела на ассерте про пустую карту.
     */
    @Test
    fun server_mtu_map_does_not_grow_with_rotating_addresses() {
        val auth = fsm()
        val maps = ServerMaps()
        // Тот же телефон под тремя RPA подряд.
        listOf("11:11:11:11:11:11", "22:22:22:22:22:22", "33:33:33:33:33:33").forEach { rpa ->
            auth.peripheralOnIdWrite(rpa, peerId)
            maps.peerByAddr[rpa] = peerId
            maps.subscribed[rpa] = true
            maps.authRespSubscribed[rpa] = true
            maps.mtu[rpa] = 185
            serverCleanup(auth, maps, rpa, "device-$rpa")
        }
        assertTrue("MTU-карта пуста после отключений: ${maps.mtu}", maps.mtu.isEmpty())
        assertTrue(maps.subscribed.isEmpty())
        assertTrue(maps.authRespSubscribed.isEmpty())
        assertTrue(maps.peerByAddr.isEmpty())
    }

    /**
     * Central-плечо той же карты. Контрфакт: строка
     * `pendingMtu.remove(deviceAddr)` убиралась из
     * [centralDisconnectCleanup] — рука краснела на ассерте про пустую карту.
     */
    @Test
    fun pending_mtu_map_does_not_grow_with_rotating_addresses() {
        val auth = fsm()
        val dialing = ConcurrentHashMap<String, Boolean>()
        val nonces = ConcurrentHashMap<String, ByteArray>()
        val peerIds = ConcurrentHashMap<String, ByteArray>()
        val pendingMtu = ConcurrentHashMap<String, Int>()
        val gatts = ConcurrentHashMap<String, String>()

        listOf("11:11:11:11:11:11", "22:22:22:22:22:22", "33:33:33:33:33:33").forEach { rpa ->
            dialing[rpa] = true
            nonces[rpa] = ByteArray(BleChallengeStateMachine.NONCE_LEN)
            peerIds[rpa] = peerId
            pendingMtu[rpa] = 247
            centralDisconnectCleanup(rpa, "gatt-$rpa", auth, dialing, nonces, peerIds, pendingMtu, gatts)
        }
        assertTrue("pendingMtu пуста после отключений: $pendingMtu", pendingMtu.isEmpty())
        assertTrue(dialing.isEmpty())
        assertTrue(nonces.isEmpty())
        assertTrue(peerIds.isEmpty())
    }

    /**
     * Central-плечо `BLE-SERVER-DEVICE-MAP-CROSS-PEER-EVICTION`: карта
     * соединений теряет запись только вместе со своим `gatt`.
     */
    @Test
    fun central_disconnect_evicts_only_its_own_gatt() {
        val auth = fsm()
        authCentral(auth, addr, peerHex)
        val gatts = ConcurrentHashMap<String, String>()
        gatts[peerHex] = "gatt-of-the-live-link"

        val hex = centralDisconnectCleanup(
            addr,
            "gatt-of-the-dead-link",
            auth,
            ConcurrentHashMap(),
            ConcurrentHashMap(),
            ConcurrentHashMap(),
            ConcurrentHashMap(),
            gatts,
        )

        assertEquals(peerHex, hex)
        assertEquals("живой линк не снесён", "gatt-of-the-live-link", gatts[peerHex])
        assertFalse("состояние соединения забыто", auth.centralIsAuthed(addr))
    }
}
