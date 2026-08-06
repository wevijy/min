package org.min.android.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.AddressWidth
import java.security.MessageDigest

/**
 * SEC-BLE: pure-JVM unit-тест state machine. Без BLE-stack / Robolectric.
 *
 * Каверы:
 * - happy path central+peripheral
 * - data chunk до auth → drop
 * - bad signature → Reject
 * - identity_hash mismatch → Reject (закрывает identity-substitution)
 * - bad response length → Reject
 * - challenge до identity-write → Reject
 * - forget after disconnect (повторный handshake возможен)
 * - identityHashHex layout (SHA256(x25519||ed)[:ID_LEN] lowercase hex)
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
        return FakeIdentity(ed, x, BleChallengeStateMachine.identityHashHex(x, ed))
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
        rngOverride: () -> ByteArray = { FIXED_NONCE.copyOf() },
    ): BleChallengeStateMachine = BleChallengeStateMachine(
        signCallback = { nonce -> fakeSign(signSecret, nonce) },
        verifyCallback = { peerEd, peerX, nonce, sig ->
            fakeVerify(verifySecret, peerEd, peerX, nonce, sig)
        },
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
        val sm = fsm(own, signSecret = peerSecret, verifySecret = peerSecret)

        // 1) central получил identity из READ.
        val nonce = sm.centralOnIdentityClaimed(peer.idHashHex)
        assertArrayEquals(FIXED_NONCE, nonce)
        assertFalse("not authed before response", sm.centralIsAuthed(peer.idHashHex))

        // 2) peripheral подписал и отправил response: sig||ed||x.
        val sig = fakeSign(peerSecret, FIXED_NONCE)
        val response = sig + peer.edPub + peer.xPub
        assertEquals(128, response.size)

        // 3) central проверил.
        val result = sm.centralOnResponse(peer.idHashHex, response)
        assertEquals(BleChallengeStateMachine.AuthResult.Ok, result)
        assertTrue(sm.centralIsAuthed(peer.idHashHex))
    }

    @Test
    fun central_rejects_bad_signature() {
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val realSecret = byteArrayOf(1, 2, 3)
        val attackerSecret = byteArrayOf(9, 9, 9)
        val sm = fsm(own, signSecret = realSecret, verifySecret = realSecret)

        sm.centralOnIdentityClaimed(peer.idHashHex)
        val badSig = fakeSign(attackerSecret, FIXED_NONCE)
        val response = badSig + peer.edPub + peer.xPub
        val result = sm.centralOnResponse(peer.idHashHex, response)
        assertTrue(result is BleChallengeStateMachine.AuthResult.Reject)
        assertFalse(sm.centralIsAuthed(peer.idHashHex))
    }

    @Test
    fun central_rejects_identity_hash_mismatch() {
        // Attacker подписал своими ключами, но прислал чужой claimed id-hash.
        val claimedPeer = fakeIdentity(0x11, 0x22)
        val attacker = fakeIdentity(0xAA.toByte(), 0xBB.toByte())
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(1, 2, 3)
        val sm = fsm(own, signSecret = secret, verifySecret = secret)

        sm.centralOnIdentityClaimed(claimedPeer.idHashHex) // claimed = peer1
        val sig = fakeSign(secret, FIXED_NONCE)
        // Response с КЛЮЧАМИ attacker'а — verify пройдёт, но re-derive
        // identity_hash не совпадёт с claimed peer1.
        val response = sig + attacker.edPub + attacker.xPub
        val result = sm.centralOnResponse(claimedPeer.idHashHex, response)
        assertTrue(
            "Reject expected, got $result",
            result is BleChallengeStateMachine.AuthResult.Reject,
        )
        val reason = (result as BleChallengeStateMachine.AuthResult.Reject).reason
        assertTrue("reason should mention mismatch: $reason", reason.contains("mismatch"))
    }

    @Test
    fun central_rejects_bad_response_length() {
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        sm.centralOnIdentityClaimed(peer.idHashHex)
        val tooShort = ByteArray(127)
        assertTrue(sm.centralOnResponse(peer.idHashHex, tooShort) is BleChallengeStateMachine.AuthResult.Reject)
    }

    @Test
    fun central_rejects_response_without_challenge() {
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        // НЕ вызываем centralOnIdentityClaimed.
        val resp = ByteArray(128)
        assertTrue(sm.centralOnResponse(peer.idHashHex, resp) is BleChallengeStateMachine.AuthResult.Reject)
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
        val sm = fsm(own, signSecret = secret, verifySecret = secret)

        // Central handshake до Authed, потом disconnect.
        sm.centralOnIdentityClaimed(peer.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + peer.edPub + peer.xPub
        assertEquals(BleChallengeStateMachine.AuthResult.Ok, sm.centralOnResponse(peer.idHashHex, response))
        assertTrue(sm.centralIsAuthed(peer.idHashHex))

        sm.forgetCentral(peer.idHashHex)
        assertFalse(sm.centralIsAuthed(peer.idHashHex))

        // Reconnect — повторный handshake должен снова отработать.
        sm.centralOnIdentityClaimed(peer.idHashHex)
        assertEquals(BleChallengeStateMachine.AuthResult.Ok, sm.centralOnResponse(peer.idHashHex, response))
    }

    @Test
    fun identity_hash_hex_layout_is_sha256_x_then_ed_truncated_lowercase() {
        // Защищает layout-invariant: SHA-256(x25519 || ed25519)[:ID_LEN]
        // lowercase hex. Порядок аргументов критичен — перепутали, и
        // Rust-/Kotlin-стороны разойдутся. Ширина усечения из AddressWidth
        // (WIDTH-DRIFT S2), не литерал.
        val x = ByteArray(32) { 0x01 }
        val ed = ByteArray(32) { 0x02 }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(x)
        md.update(ed)
        val digest = md.digest()
        val expected = digest.copyOfRange(0, BleChallengeStateMachine.ID_LEN)
            .joinToString("") { "%02x".format(it) }
        assertEquals(expected, BleChallengeStateMachine.identityHashHex(x, ed))
        assertEquals(AddressWidth.HEX_CHARS, BleChallengeStateMachine.identityHashHex(x, ed).length)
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
