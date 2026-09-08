package org.min.android.service

import java.util.concurrent.ConcurrentHashMap
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature
import uniffi.min_ffi.BleIdentityBinding

/**
 * `SEC-BLE-SYMMETRIC-AUTH` — фикс: peripheral теперь верифицирует id-binding
 * central'а ВТОРЫМ раундом (`peripheralOnPeerProof`) ДО `Authed`, и вызывающий
 * (`BleRadioManager`) регистрирует пира в `serverDeviceById` /
 * зовёт `blePeerConnected` только на его `Ok`.
 *
 * **ЗЕЛЁНАЯ рука после фикса — парная к `BleServerDeviceMapEvictionTest`**
 * (написан и прогнан ДО этого файла на до-фиксовом коде, где вытеснение
 * прошло 5 из 5). Здесь та же сцена, но с гейтом, каким его теперь пишет
 * `BleRadioManager.kt` (`AUTH_PEER_RESPONSE_CHAR_UUID`-ветка: `registerAuthedServerPeer`
 * вызывается ТОЛЬКО на `AuthResult.Ok`).
 *
 * Контрфакт ИСПОЛНЕН (не только описан): гейт в `registerIfAuthed` временно
 * заменён на безусловный `registerAuthedServerPeer` (строка гейта
 * закомментирована), прогнан `testDebugUnitTest --tests
 * "...BleSymmetricAuthTest"` — красно, `symmetricAuthClosesTheEvictionForAKnownPeer`
 * упал именно на этом ассерте: `expected:<0> but was:<5>` (эвикшенов снова
 * 5 из 5, число совпало с до-фиксовым замером `BleServerDeviceMapEvictionTest`
 * бит-в-бит). Гейт восстановлен, полный `testDebugUnitTest` перепрогнан —
 * снова зелёный (56 XML, 443 tests, 0 failures/errors, 1 skipped — см.
 * `hand-l-ble-auth.md`).
 */
class BleSymmetricAuthTest {

    private val realPeerId = ByteArray(AddressWidth.BYTES) { 0x11 }
    private val realPeerHex = realPeerId.bleIdHex()
    private val realPeerEd = ByteArray(32) { 0xE0.toByte() }
    private val realPeerX = ByteArray(32) { 0xE1.toByte() }

    /** peripheral (жертва) знает настоящего пира: его (ed,x) вшиты в binding. */
    private fun victimFsm(): BleChallengeStateMachine =
        BleChallengeStateMachine(
            ephemeralSign = { _ ->
                BleEphemeralSignature(
                    edPub = ByteArray(32) { 0x44 },
                    x25519Pub = ByteArray(32) { 0x55 },
                    sig = ByteArray(BleChallengeStateMachine.SIG_LEN) { 0x22.toByte() },
                )
            },
            verifyCallback = { _, _, _, _ -> true }, // тест не про подпись, а про binding
            bindingCallback = { claimedHex, peerEd, peerX ->
                when {
                    claimedHex != realPeerHex -> BleIdentityBinding.UNKNOWN_PEER
                    peerEd.contentEquals(realPeerEd) && peerX.contentEquals(realPeerX) ->
                        BleIdentityBinding.VERIFIED
                    else -> BleIdentityBinding.MISMATCH
                }
            },
        )

    /** Гоняет оба раунда до конца, возвращает финальный [BleChallengeStateMachine.AuthResult]. */
    private fun runBothRounds(
        auth: BleChallengeStateMachine,
        deviceAddr: String,
        claimedId: ByteArray,
        proofEd: ByteArray,
        proofX: ByteArray,
    ): BleChallengeStateMachine.AuthResult {
        auth.peripheralOnIdWrite(deviceAddr, claimedId)
        val outcome = auth.peripheralOnChallenge(
            deviceAddr,
            ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x77 },
        )
        check(outcome is BleChallengeStateMachine.ChallengeOutcome.Respond) {
            "предусловие сцены: challenge принят, получено $outcome"
        }
        val proofSig = ByteArray(BleChallengeStateMachine.SIG_LEN) { 0x00 }
        val proof = proofSig + proofEd + proofX
        return auth.peripheralOnPeerProof(deviceAddr, proof)
    }

    /**
     * То же соединение производства, что и `BleRadioManager`: `serverDeviceById`
     * регистрируется ТОЛЬКО на `AuthResult.Ok`. Ровно эта строка — гейт,
     * который до фикса не существовал вовсе (регистрация шла из
     * `peripheralOnChallenge`, до которого central не доказывал ничего).
     */
    private fun registerIfAuthed(
        result: BleChallengeStateMachine.AuthResult,
        peerHex: String,
        device: String,
        map: ConcurrentHashMap<String, String>,
    ): Boolean {
        if (result !is BleChallengeStateMachine.AuthResult.Ok) return false
        registerAuthedServerPeer(peerHex, device, map)
        return true
    }

    @Test
    fun symmetricAuthClosesTheEvictionForAKnownPeer() {
        val serverDeviceById = ConcurrentHashMap<String, String>()

        // Настоящий пир проходит ОБА раунда честно.
        val victimAuth1 = victimFsm()
        val realResult = runBothRounds(
            victimAuth1,
            "AA:BB:CC:00:00:01",
            realPeerId,
            realPeerEd,
            realPeerX,
        )
        val realRegistered = registerIfAuthed(realResult, realPeerHex, "device-of-the-real-peer", serverDeviceById)
        println("[SYM] real: result=$realResult, зарегистрирован=$realRegistered")
        assertTrue("предусловие: настоящий пир Authed", realRegistered)
        assertEquals("device-of-the-real-peer", serverDeviceById[realPeerHex])

        // 5 атакующих линков, каждый заявляет realPeerHex, но подписывается
        // СВОИМИ (произвольными) ключами — verify пройдёт (тест его не
        // проверяет содержательно), binding обязана поймать подмену.
        var examined = 0
        var evicted = 0
        for (i in 0 until 5) {
            examined++
            val attackerAuth = victimFsm()
            val link = "AA:BB:CC:01:00:%02x".format(i)
            val attackerEd = ByteArray(32) { (0xA0 + i).toByte() }
            val attackerX = ByteArray(32) { (0xB0 + i).toByte() }
            val result = runBothRounds(attackerAuth, link, realPeerId, attackerEd, attackerX)
            val registered = registerIfAuthed(result, realPeerHex, "device-$i", serverDeviceById)
            if (registered) evicted++
            println("[SYM] attacker#$i: result=$result, зарегистрирован=$registered")
        }

        println(
            "[SYM] атакующих линков рассмотрено=$examined, вытеснений=$evicted, " +
                "финальная карта=${serverDeviceById.toMap()}",
        )
        assertEquals("рассмотрены все 5", 5, examined)
        assertEquals(
            "0 из 5 — MISMATCH останавливает каждого (было 5 из 5 ДО фикса, BleServerDeviceMapEvictionTest)",
            0,
            evicted,
        )
        assertEquals(
            "запись настоящего пира цела",
            "device-of-the-real-peer",
            serverDeviceById[realPeerHex],
        )
    }

    /**
     * Парность с central-плечом: `UNKNOWN_PEER` — принятое допущение, не
     * новая дыра. Претендент на НЕЗНАКОМЫЙ (не встречавшийся binding'у) id
     * всё ещё проходит — правами визитки, как и раньше на central-стороне.
     */
    @Test
    fun symmetricAuthStillAdmitsUnknownPeerWithSameRightsAsCentral() {
        val unknownId = ByteArray(AddressWidth.BYTES) { 0x99.toByte() }
        val auth = victimFsm()
        val result = runBothRounds(
            auth,
            "AA:BB:CC:02:00:01",
            unknownId,
            ByteArray(32) { 0x01 },
            ByteArray(32) { 0x02 },
        )
        println("[SYM] unknown peer: result=$result")
        assertEquals(BleChallengeStateMachine.AuthResult.Ok(addressVerified = false), result)
        assertTrue(auth.peripheralIsAuthed("AA:BB:CC:02:00:01"))
    }

    /**
     * Первый раунд (ответ на challenge) сам по себе НИЧЕГО не регистрирует —
     * гейт живёт после второго раунда, не после первого. Контрфакт этого
     * утверждения — `BleServerDeviceMapEvictionTest` (до фикса регистрация
     * шла отсюда).
     */
    @Test
    fun firstRoundAloneNeverReachesAuthed() {
        val auth = victimFsm()
        val addr = "AA:BB:CC:03:00:01"
        auth.peripheralOnIdWrite(addr, realPeerId)
        val outcome = auth.peripheralOnChallenge(
            addr,
            ByteArray(BleChallengeStateMachine.NONCE_LEN) { 0x01 },
        )
        assertTrue(outcome is BleChallengeStateMachine.ChallengeOutcome.Respond)
        assertFalse("после ТОЛЬКО первого раунда — не Authed", auth.peripheralIsAuthed(addr))
        assertEquals(
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            auth.peripheralOnDataChunk(addr),
        )
    }
}
