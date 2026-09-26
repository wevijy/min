// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * `SEC-BLE-SYMMETRIC-AUTH` — фикс: peripheral переводит в `Authed` только
 * ПОСЛЕ второго раунда (`peripheralOnPeerProof`), не после первого ответа на
 * challenge; вызывающий (`BleRadioManager`) регистрирует пира в
 * `serverDeviceById` / зовёт `blePeerConnected` только на `AuthResult.Ok`
 * этого второго раунда.
 *
 * `BLE-IDENTITY-CHAR-WORLD-READABLE` убрал из этого раунда id-binding
 * (`bindingCallback`/`BleIdentityBinding`) целиком: пара теперь одноразовая,
 * сверять заявленный адрес не с чем по построению, `addressVerified` всегда
 * `false`. Прежний тест `symmetricAuthClosesTheEvictionForAKnownPeer` (MISMATCH
 * останавливает атакующего, заявившего чужой id) снят вместе с механизмом,
 * который он проверял. Заявлять чужой id с тех пор не во что: `BleRadioManager`
 * ключует `serverDeviceById` меткой, которую peripheral сам чеканит на
 * соединение, а не записанным id; замер ключёвки —
 * `BleServerDeviceMapEvictionTest.aSecondLinkGetsItsOwnLabelKeyAndEvictsNothing`.
 */
class BleSymmetricAuthTest {

    private val realPeerId = ByteArray(AddressWidth.BYTES) { 0x11 }

    /** peripheral (жертва): verify всегда проходит — тест не про подпись. */
    private fun victimFsm(): BleChallengeStateMachine =
        BleChallengeStateMachine(
            ephemeralSign = { _ ->
                BleEphemeralSignature(
                    edPub = ByteArray(32) { 0x44 },
                    x25519Pub = ByteArray(32) { 0x55 },
                    sig = ByteArray(BleChallengeStateMachine.SIG_LEN) { 0x22.toByte() },
                )
            },
            verifyCallback = { _, _, _, _ -> true },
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
     * Любой второй раунд, прошедший verify, достигает `Authed` с
     * `addressVerified = false` — `BLE-IDENTITY-CHAR-WORLD-READABLE` убрал
     * саму возможность узнать постоянного собеседника на этом уровне, так
     * что известный/незнакомый id больше не различаются здесь никак.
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
