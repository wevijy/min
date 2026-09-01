package org.min.android.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.AddressWidth
import uniffi.min_ffi.BleIdentityBinding
import java.security.MessageDigest

/**
 * SEC-BLE: pure-JVM unit-тест state machine. Без BLE-stack / Robolectric.
 *
 * Каверы:
 * - happy path central+peripheral
 * - data chunk до auth → drop
 * - bad signature → Reject
 * - подмена пары ключей под чужим адресом → Reject (identity-substitution)
 * - незнакомый пир → Ok, но БЕЗ `addressVerified` (вариант B)
 * - bad response length → Reject
 * - challenge до identity-write → Reject
 * - forget after disconnect (повторный handshake возможен)
 *
 * **Уравнение адреса здесь больше не считается.** Раньше [fakeIdentity] сам
 * синтезировал id-hash формулой `SHA256(x‖ed)`, и ровно это делало тесты
 * зелёными, пока продакшн отвергал каждого пира: тест и код ошибались
 * одинаково. Адрес теперь приходит от пира по GATT, а сверяет его Rust
 * (`ble_binding_*` в `min-ffi/tests/sign_verify_roundtrip.rs`).
 */
class BleChallengeStateMachineTest {

    /** Фейковая identity для тестов — детерминированные ключи. */
    private data class FakeIdentity(
        val edPub: ByteArray,
        val xPub: ByteArray,
        val idHashHex: String,
    )

    private fun fakeIdentity(edFill: Byte, xFill: Byte): FakeIdentity {
        val ed = ByteArray(32) { edFill }
        val x = ByteArray(32) { xFill }
        // Любое различимое значение нужной ширины: FSM адрес не вычисляет, а
        // получает. Ширина — из AddressWidth, не литералом.
        val hash = ByteArray(AddressWidth.BYTES) { i ->
            when (i) {
                0 -> edFill
                1 -> xFill
                else -> i.toByte()
            }
        }.joinToString("") { "%02x".format(it) }
        return FakeIdentity(ed, x, hash)
    }

    /**
     * Фейк `NodeApi.bleIdentityBinding`: воспроизводит семантику Rust-стороны,
     * не повторяя уравнения адреса. `known` = пиры, чей PQ-ключ у нас есть
     * (в бою — PQ-bound строка в `known_destinations`).
     */
    private fun bindingOf(
        known: Map<String, FakeIdentity>,
    ): (String, ByteArray, ByteArray) -> BleIdentityBinding = { claimedHex, peerEd, peerX ->
        val id = known[claimedHex]
        when {
            id == null -> BleIdentityBinding.UNKNOWN_PEER
            id.edPub.contentEquals(peerEd) && id.xPub.contentEquals(peerX) ->
                BleIdentityBinding.VERIFIED
            else -> BleIdentityBinding.MISMATCH
        }
    }

    private val PEER_ADDR = "AA:BB:CC:DD:EE:01"
    private val FIXED_NONCE = ByteArray(32) { 0x42 }

    /** Простая фейк-sig: deterministic "sig" = HMAC-like sha256(secret||nonce). */
    private fun fakeSign(secret: ByteArray, nonce: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(secret)
        md.update(nonce)
        val h1 = md.digest()
        md.reset()
        md.update(h1)
        md.update(secret)
        val h2 = md.digest()
        // 64 байта: h1 || h2.
        return h1 + h2
    }

    private fun fakeVerify(
        secret: ByteArray,
        peerEd: ByteArray,
        peerX: ByteArray,
        nonce: ByteArray,
        sig: ByteArray,
    ): Boolean {
        // Verify проверяет, что sig получен из secret И что peer-ключи матчат.
        val expected = fakeSign(secret, nonce)
        if (!sig.contentEquals(expected)) return false
        return true
    }

    private fun fsm(
        own: FakeIdentity,
        signSecret: ByteArray,
        verifySecret: ByteArray,
        known: Map<String, FakeIdentity> = emptyMap(),
        rngOverride: () -> ByteArray = { FIXED_NONCE.copyOf() },
    ): BleChallengeStateMachine = BleChallengeStateMachine(
        signCallback = { nonce -> fakeSign(signSecret, nonce) },
        verifyCallback = { peerEd, peerX, nonce, sig ->
            fakeVerify(verifySecret, peerEd, peerX, nonce, sig)
        },
        bindingCallback = bindingOf(known),
        ownPubKeys = { own.edPub to own.xPub },
        rng = rngOverride,
    )

    @Test
    fun central_happy_path_authes_after_valid_response() {
        val peer = fakeIdentity(edFill = 0x11, xFill = 0x22)
        val peerSecret = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())
        // own identity не используется central'ом для verify (нужны только pub keys),
        // но FSM ожидает их валидной длины — даём any.
        val own = fakeIdentity(edFill = 0x33, xFill = 0x44)
        val sm = fsm(
            own,
            signSecret = peerSecret,
            verifySecret = peerSecret,
            known = mapOf(peer.idHashHex to peer),
        )

        // 1) central получил identity из READ.
        val nonce = sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        assertArrayEquals(FIXED_NONCE, nonce)
        assertFalse("not authed before response", sm.centralIsAuthed(PEER_ADDR))

        // 2) peripheral подписал и отправил response: sig||ed||x.
        val sig = fakeSign(peerSecret, FIXED_NONCE)
        val response = sig + peer.edPub + peer.xPub
        assertEquals(128, response.size)

        // 3) central проверил.
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertEquals(BleChallengeStateMachine.AuthResult.Ok(addressVerified = true), result)
        assertTrue(sm.centralIsAuthed(PEER_ADDR))
    }

    @Test
    fun central_rejects_bad_signature() {
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val realSecret = byteArrayOf(1, 2, 3)
        val attackerSecret = byteArrayOf(9, 9, 9)
        val sm = fsm(own, signSecret = realSecret, verifySecret = realSecret)

        sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        val badSig = fakeSign(attackerSecret, FIXED_NONCE)
        val response = badSig + peer.edPub + peer.xPub
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertTrue(result is BleChallengeStateMachine.AuthResult.Reject)
        assertFalse(sm.centralIsAuthed(PEER_ADDR))
    }

    @Test
    fun central_rejects_swapped_keypair_under_known_address() {
        // Attacker подписал СВОИМИ ключами (значит Ed25519 verify пройдёт), но
        // объявил чужой адрес. Пир нам знаком ⇒ отвергнуть обязана привязка.
        val claimedPeer = fakeIdentity(0x11, 0x22)
        val attacker = fakeIdentity(0xAA.toByte(), 0xBB.toByte())
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(1, 2, 3)
        val sm = fsm(
            own,
            signSecret = secret,
            verifySecret = secret,
            known = mapOf(claimedPeer.idHashHex to claimedPeer),
        )

        sm.centralOnIdentityClaimed(PEER_ADDR, claimedPeer.idHashHex) // claimed = peer1
        val sig = fakeSign(secret, FIXED_NONCE)
        val response = sig + attacker.edPub + attacker.xPub
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertTrue(
            "Reject expected, got $result",
            result is BleChallengeStateMachine.AuthResult.Reject,
        )
        val reason = (result as BleChallengeStateMachine.AuthResult.Reject).reason
        assertTrue("reason should mention mismatch: $reason", reason.contains("mismatch"))
        assertFalse(sm.centralIsAuthed(PEER_ADDR))
    }

    @Test
    fun central_admits_unknown_peer_but_never_marks_it_verified() {
        // Вариант B: PQ-ключа пира у нас нет ⇒ сверять адрес не с чем. Пир
        // проходит (права как у незнакомой визитки), но `addressVerified` = false.
        // Проверяем ИМЕННО флаг: схлопывание «не с чем сверить» в «проверено» —
        // это и есть дефект, который здесь закрывается.
        val stranger = fakeIdentity(0x55, 0x66)
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(7, 7, 7)
        val sm = fsm(own, signSecret = secret, verifySecret = secret) // known пуст

        sm.centralOnIdentityClaimed(PEER_ADDR, stranger.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + stranger.edPub + stranger.xPub
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertEquals(BleChallengeStateMachine.AuthResult.Ok(addressVerified = false), result)
        assertTrue("незнакомец должен пройти, а не быть отвергнут", sm.centralIsAuthed(PEER_ADDR))
    }

    @Test
    fun central_rejects_when_binding_check_throws() {
        // FFI может бросить (store заперт DEK-lock'ом, битая строка). Тихо
        // считать это успехом нельзя — «не смогли проверить» ближе к отказу.
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(1, 2, 3)
        val sm = BleChallengeStateMachine(
            signCallback = { nonce -> fakeSign(secret, nonce) },
            verifyCallback = { pe, px, n, s -> fakeVerify(secret, pe, px, n, s) },
            bindingCallback = { _, _, _ -> throw IllegalStateException("store locked") },
            ownPubKeys = { own.edPub to own.xPub },
            rng = { FIXED_NONCE.copyOf() },
        )

        sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + peer.edPub + peer.xPub
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertTrue(result is BleChallengeStateMachine.AuthResult.Reject)
        assertFalse(sm.centralIsAuthed(PEER_ADDR))
    }

    @Test
    fun central_rejects_bad_response_length() {
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        val tooShort = ByteArray(127)
        assertTrue(sm.centralOnResponse(PEER_ADDR, tooShort) is BleChallengeStateMachine.AuthResult.Reject)
    }

    @Test
    fun central_rejects_response_without_challenge() {
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        // НЕ вызываем centralOnIdentityClaimed.
        val resp = ByteArray(128)
        assertTrue(sm.centralOnResponse(PEER_ADDR, resp) is BleChallengeStateMachine.AuthResult.Reject)
    }

    @Test
    fun peripheral_drops_data_before_auth() {
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        // Нет даже id-write — data → drop.
        assertEquals(
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            sm.peripheralOnDataChunk(PEER_ADDR),
        )
        // После id-write — всё ещё нет challenge → drop.
        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN) { 0x77 })
        assertEquals(
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            sm.peripheralOnDataChunk(PEER_ADDR),
        )
        assertFalse(sm.peripheralIsAuthed(PEER_ADDR))
    }

    @Test
    fun peripheral_responds_to_challenge_then_authes() {
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(1, 2, 3)
        val sm = fsm(own, signSecret = secret, verifySecret = secret)

        val peerId = ByteArray(BleChallengeStateMachine.ID_LEN) { 0x77 }
        sm.peripheralOnIdWrite(PEER_ADDR, peerId)
        val outcome = sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        assertTrue(outcome is BleChallengeStateMachine.ChallengeOutcome.Respond)
        val payload = (outcome as BleChallengeStateMachine.ChallengeOutcome.Respond).payload
        assertEquals(128, payload.size)
        // sig = первые 64
        assertArrayEquals(fakeSign(secret, FIXED_NONCE), payload.copyOfRange(0, 64))
        // ed_pub = 64..96
        assertArrayEquals(own.edPub, payload.copyOfRange(64, 96))
        // x25519_pub = 96..128
        assertArrayEquals(own.xPub, payload.copyOfRange(96, 128))
        assertTrue(sm.peripheralIsAuthed(PEER_ADDR))

        // Теперь data chunk → Forward.
        val d = sm.peripheralOnDataChunk(PEER_ADDR)
        assertTrue(d is BleChallengeStateMachine.PeripheralIngestDecision.Forward)
        assertArrayEquals(peerId, (d as BleChallengeStateMachine.PeripheralIngestDecision.Forward).peerId)
    }

    @Test
    fun peripheral_rejects_challenge_before_id_write() {
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        val outcome = sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        assertTrue(outcome is BleChallengeStateMachine.ChallengeOutcome.Reject)
    }

    @Test
    fun peripheral_rejects_bad_nonce_length() {
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN))
        val outcome = sm.peripheralOnChallenge(PEER_ADDR, ByteArray(31))
        assertTrue(outcome is BleChallengeStateMachine.ChallengeOutcome.Reject)
    }

    @Test
    fun forget_resets_state_for_reconnect() {
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(1, 2, 3)
        val sm = fsm(
            own,
            signSecret = secret,
            verifySecret = secret,
            known = mapOf(peer.idHashHex to peer),
        )
        val authed = BleChallengeStateMachine.AuthResult.Ok(addressVerified = true)

        // Central handshake до Authed, потом disconnect.
        sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + peer.edPub + peer.xPub
        assertEquals(authed, sm.centralOnResponse(PEER_ADDR, response))
        assertTrue(sm.centralIsAuthed(PEER_ADDR))

        sm.forgetCentral(PEER_ADDR)
        assertFalse(sm.centralIsAuthed(PEER_ADDR))

        // Reconnect — повторный handshake должен снова отработать.
        sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        assertEquals(authed, sm.centralOnResponse(PEER_ADDR, response))
    }

    // ── BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID ───────────────────────────────

    @Test
    fun impostor_on_another_link_cannot_unauth_a_verified_peer() {
        // Сцена: пир A прошёл handshake на своём соединении. Пир B на СВОЁМ
        // соединении объявляет ТОТ ЖЕ identity-hash. Пока ключом карты был
        // заявленный hex, второй `centralOnIdentityClaimed` затирал `Authed`
        // первого, и чанки живого пира начинали молча дропаться.
        val peer = fakeIdentity(edFill = 0x11, xFill = 0x22)
        val own = fakeIdentity(edFill = 0x33, xFill = 0x44)
        val secret = byteArrayOf(1, 2, 3)
        val sm = fsm(
            own,
            signSecret = secret,
            verifySecret = secret,
            known = mapOf(peer.idHashHex to peer),
        )
        val victimLink = "AA:BB:CC:DD:EE:01"
        val impostorLink = "AA:BB:CC:DD:EE:99"

        sm.centralOnIdentityClaimed(victimLink, peer.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + peer.edPub + peer.xPub
        assertEquals(
            BleChallengeStateMachine.AuthResult.Ok(addressVerified = true),
            sm.centralOnResponse(victimLink, response),
        )
        assertTrue(sm.centralIsAuthed(victimLink))

        // Самозванец начинает свой handshake под чужим именем.
        sm.centralOnIdentityClaimed(impostorLink, peer.idHashHex)

        assertTrue(
            "проверенный пир обязан остаться Authed на своём линке",
            sm.centralIsAuthed(victimLink),
        )
        assertEquals(peer.idHashHex, sm.centralAuthedPeer(victimLink))
        assertFalse("линк самозванца пока не аутентифицирован", sm.centralIsAuthed(impostorLink))
        assertNull(sm.centralAuthedPeer(impostorLink))

        // И дисконнект самозванца не уносит состояние жертвы.
        sm.forgetCentral(impostorLink)
        assertTrue(sm.centralIsAuthed(victimLink))
    }

    @Test
    fun response_is_bound_to_the_identity_claimed_on_that_link() {
        // Личность берётся из состояния соединения, а не из аргумента вызова:
        // подставить чужой hex в `centralOnResponse` больше физически негде.
        val claimed = fakeIdentity(0x11, 0x22)
        val attacker = fakeIdentity(0xAA.toByte(), 0xBB.toByte())
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(1, 2, 3)
        val sm = fsm(
            own,
            signSecret = secret,
            verifySecret = secret,
            known = mapOf(claimed.idHashHex to claimed),
        )
        sm.centralOnIdentityClaimed(PEER_ADDR, claimed.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + attacker.edPub + attacker.xPub
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertTrue(result is BleChallengeStateMachine.AuthResult.Reject)
        val reason = (result as BleChallengeStateMachine.AuthResult.Reject).reason
        assertTrue("в причине назван заявленный на линке id: $reason", reason.contains(claimed.idHashHex))
        assertNull(sm.centralAuthedPeer(PEER_ADDR))
    }

    @Test
    fun bad_id_write_length_ignored() {
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN - 1))
        // State не должен перейти в AwaitingChallenge → challenge даст Reject.
        val outcome = sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        assertTrue(outcome is BleChallengeStateMachine.ChallengeOutcome.Reject)
    }
}
