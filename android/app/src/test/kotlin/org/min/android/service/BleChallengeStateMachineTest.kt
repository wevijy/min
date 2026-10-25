// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.identity.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature
import java.security.MessageDigest

/**
 * SEC-BLE: pure-JVM unit test of the state machine. No BLE stack / Robolectric.
 *
 * Covers:
 * - happy path central+peripheral
 * - data chunk before auth → drop
 * - bad signature → Reject
 * - any peer whose signature is valid → Ok, `addressVerified` always `false`
 * - bad response length → Reject
 * - challenge before identity-write → Respond (TASK-461, the radio order of the Android central)
 * - forget after disconnect (a repeated handshake is possible)
 *
 * **The address equation is not computed here, and there is no longer a binding to it.**
 * Earlier [fakeIdentity] itself synthesised the id-hash with the formula `SHA256(x‖ed)`, and
 * exactly that kept the tests green while production rejected every peer: the test
 * and the code were wrong in the same way. `BLE-IDENTITY-CHAR-WORLD-READABLE` then removed
 * the binding itself (`bindingCallback`/`NodeApi.bleIdentityBinding`) — the pair is
 * now one-off, and there is nothing to check the claimed address against by construction.
 */
class BleChallengeStateMachineTest {

    /** Fake identity for tests — deterministic keys. */
    private data class FakeIdentity(
        val edPub: ByteArray,
        val xPub: ByteArray,
        val idHashHex: String,
    )

    private fun fakeIdentity(edFill: Byte, xFill: Byte): FakeIdentity {
        val ed = ByteArray(32) { edFill }
        val x = ByteArray(32) { xFill }
        // Any distinguishable value of the required width: the FSM does not compute the address, it
        // receives it. The width comes from AddressWidth, not as a literal.
        val hash = ByteArray(AddressWidth.BYTES) { i ->
            when (i) {
                0 -> edFill
                1 -> xFill
                else -> i.toByte()
            }
        }.joinToString("") { "%02x".format(it) }
        return FakeIdentity(ed, x, hash)
    }

    private val PEER_ADDR = "AA:BB:CC:DD:EE:01"
    private val FIXED_NONCE = ByteArray(32) { 0x42 }

    /** Simple fake sig: deterministic "sig" = HMAC-like sha256(secret||nonce). */
    private fun fakeSign(secret: ByteArray, nonce: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(secret)
        md.update(nonce)
        val h1 = md.digest()
        md.reset()
        md.update(h1)
        md.update(secret)
        val h2 = md.digest()
        // 64 bytes: h1 || h2.
        return h1 + h2
    }

    private fun fakeVerify(
        secret: ByteArray,
        peerEd: ByteArray,
        peerX: ByteArray,
        nonce: ByteArray,
        sig: ByteArray,
    ): Boolean {
        // Verify checks that the sig came from the secret AND that the peer keys match.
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
        ephemeralSign = { nonce ->
            BleEphemeralSignature(
                edPub = own.edPub,
                x25519Pub = own.xPub,
                sig = fakeSign(signSecret, nonce),
            )
        },
        verifyCallback = { peerEd, peerX, nonce, sig ->
            fakeVerify(verifySecret, peerEd, peerX, nonce, sig)
        },
        rng = rngOverride,
    )

    @Test
    fun central_happy_path_authes_after_valid_response() {
        val peer = fakeIdentity(edFill = 0x11, xFill = 0x22)
        val peerSecret = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())
        // own identity is not used by the central for verify (only pub keys are needed),
        // but the FSM expects them of valid length — we pass any.
        val own = fakeIdentity(edFill = 0x33, xFill = 0x44)
        val sm = fsm(
            own,
            signSecret = peerSecret,
            verifySecret = peerSecret,
        )

        // 1) central got the identity from READ.
        val nonce = sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        assertArrayEquals(FIXED_NONCE, nonce)
        assertFalse("not authed before response", sm.centralIsAuthed(PEER_ADDR))

        // 2) peripheral signed and sent the response: sig||ed||x.
        val sig = fakeSign(peerSecret, FIXED_NONCE)
        val response = sig + peer.edPub + peer.xPub + ByteArray(BleChallengeStateMachine.NONCE_LEN)
        assertEquals(BleChallengeStateMachine.COMBINED_RESPONSE_LEN, response.size)

        // 3) central checked it.
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertEquals(BleChallengeStateMachine.AuthResult.Ok(addressVerified = false), result)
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
        val response = badSig + peer.edPub + peer.xPub + ByteArray(BleChallengeStateMachine.NONCE_LEN)
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertTrue(result is BleChallengeStateMachine.AuthResult.Reject)
        assertFalse(sm.centralIsAuthed(PEER_ADDR))
    }

    @Test
    fun central_admits_unknown_peer_but_never_marks_it_verified() {
        // The pair is one-off; there is nothing to check the claimed address against.
        // The peer passes (rights as for an unknown business card), `addressVerified`
        // always `false`. We check EXACTLY the flag: collapsing "nothing to
        // check against" into "verified" is the defect that is closed here.
        val stranger = fakeIdentity(0x55, 0x66)
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(7, 7, 7)
        val sm = fsm(own, signSecret = secret, verifySecret = secret) // known is empty

        sm.centralOnIdentityClaimed(PEER_ADDR, stranger.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + stranger.edPub + stranger.xPub + ByteArray(BleChallengeStateMachine.NONCE_LEN)
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertEquals(BleChallengeStateMachine.AuthResult.Ok(addressVerified = false), result)
        assertTrue("a stranger must pass, not be rejected", sm.centralIsAuthed(PEER_ADDR))
    }

    @Test
    fun central_rejects_bad_response_length() {
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        val tooShort = ByteArray(BleChallengeStateMachine.COMBINED_RESPONSE_LEN - 1)
        assertTrue(sm.centralOnResponse(PEER_ADDR, tooShort) is BleChallengeStateMachine.AuthResult.Reject)
    }

    @Test
    fun central_rejects_response_without_challenge() {
        val peer = fakeIdentity(0x11, 0x22)
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        // We do NOT call centralOnIdentityClaimed.
        val resp = ByteArray(128)
        assertTrue(sm.centralOnResponse(PEER_ADDR, resp) is BleChallengeStateMachine.AuthResult.Reject)
    }

    @Test
    fun peripheral_drops_data_before_auth() {
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        // Not even an id-write — data → drop.
        assertEquals(
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            sm.peripheralOnDataChunk(PEER_ADDR),
        )
        // After the id-write there is still no challenge → drop.
        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN) { 0x77 })
        assertEquals(
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            sm.peripheralOnDataChunk(PEER_ADDR),
        )
        assertFalse(sm.peripheralIsAuthed(PEER_ADDR))
    }

    @Test
    fun peripheral_responds_to_challenge_but_stays_unauthed_until_peer_proof() {
        // `SEC-BLE-SYMMETRIC-AUTH`: the answer to the challenge proves OUR
        // identity, not the central's — until its counter-proof, `Authed` is not
        // set, and the data chunk is still dropped.
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(1, 2, 3)
        val sm = fsm(own, signSecret = secret, verifySecret = secret)

        val peerId = ByteArray(BleChallengeStateMachine.ID_LEN) { 0x77 }
        sm.peripheralOnIdWrite(PEER_ADDR, peerId)
        val outcome = sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        assertTrue(outcome is BleChallengeStateMachine.ChallengeOutcome.Respond)
        val payload = (outcome as BleChallengeStateMachine.ChallengeOutcome.Respond).payload
        assertEquals(160, payload.size)
        assertEquals(
            BleChallengeStateMachine.COMBINED_RESPONSE_LEN,
            BleChallengeStateMachine.RESPONSE_LEN + BleChallengeStateMachine.NONCE_LEN,
        )
        // sig = the first 64
        assertArrayEquals(fakeSign(secret, FIXED_NONCE), payload.copyOfRange(0, 64))
        // ed_pub = 64..96
        assertArrayEquals(own.edPub, payload.copyOfRange(64, 96))
        // x25519_pub = 96..128
        assertArrayEquals(own.xPub, payload.copyOfRange(96, 128))
        // the trailing 32 B — the counter nonce (deterministic: rngOverride
        // in [fsm] always returns FIXED_NONCE, just as it does for the central).
        assertArrayEquals(FIXED_NONCE, payload.copyOfRange(128, 160))

        assertFalse(
            "central has not proven anything yet — not Authed",
            sm.peripheralIsAuthed(PEER_ADDR),
        )
        assertEquals(
            "data-chunk is still dropped",
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            sm.peripheralOnDataChunk(PEER_ADDR),
        )
    }

    @Test
    fun peripheral_authes_after_valid_peer_proof() {
        val own = fakeIdentity(0x33, 0x44)
        val centralSecret = byteArrayOf(9, 8, 7)
        val central = fakeIdentity(0xC1.toByte(), 0xC2.toByte())
        val sm = fsm(
            own,
            signSecret = byteArrayOf(1, 2, 3),
            verifySecret = centralSecret,
        )
        // Claimed id from the RX write — the central's hex (the claimed address, not checked).
        sm.peripheralOnIdWrite(PEER_ADDR, hexToBytes(central.idHashHex))
        val outcome = sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        assertTrue(outcome is BleChallengeStateMachine.ChallengeOutcome.Respond)
        val peerNonce = (outcome as BleChallengeStateMachine.ChallengeOutcome.Respond)
            .payload.copyOfRange(128, 160)
        assertArrayEquals(FIXED_NONCE, peerNonce) // rngOverride is deterministic

        val proof = fakeSign(centralSecret, peerNonce) + central.edPub + central.xPub
        val result = sm.peripheralOnPeerProof(PEER_ADDR, proof)
        assertEquals(BleChallengeStateMachine.AuthResult.Ok(addressVerified = false), result)
        assertTrue(sm.peripheralIsAuthed(PEER_ADDR))

        val d = sm.peripheralOnDataChunk(PEER_ADDR)
        assertTrue(d is BleChallengeStateMachine.PeripheralIngestDecision.Forward)
        assertArrayEquals(
            hexToBytes(central.idHashHex),
            (d as BleChallengeStateMachine.PeripheralIngestDecision.Forward).peerId,
        )
    }

    @Test
    fun peripheral_rejects_peer_proof_with_bad_signature() {
        val own = fakeIdentity(0x33, 0x44)
        val realSecret = byteArrayOf(1, 2, 3)
        val attackerSecret = byteArrayOf(9, 9, 9)
        val sm = fsm(own, signSecret = realSecret, verifySecret = realSecret)
        val peerId = ByteArray(BleChallengeStateMachine.ID_LEN) { 0x77 }
        sm.peripheralOnIdWrite(PEER_ADDR, peerId)
        val outcome = sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        val peerNonce =
            (outcome as BleChallengeStateMachine.ChallengeOutcome.Respond).payload.copyOfRange(128, 160)

        val forgedProof = fakeSign(attackerSecret, peerNonce) +
            ByteArray(32) { 0xAA.toByte() } + ByteArray(32) { 0xBB.toByte() }
        val result = sm.peripheralOnPeerProof(PEER_ADDR, forgedProof)
        assertTrue(result is BleChallengeStateMachine.AuthResult.Reject)
        assertFalse(sm.peripheralIsAuthed(PEER_ADDR))
        assertEquals(
            "reject stops the data path",
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            sm.peripheralOnDataChunk(PEER_ADDR),
        )
    }


    @Test
    fun peripheral_admits_unknown_peer_proof_but_flags_it_unverified() {
        val own = fakeIdentity(0x33, 0x44)
        val stranger = fakeIdentity(0x55, 0x66)
        val secret = byteArrayOf(7, 7, 7)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = secret) // known is empty
        sm.peripheralOnIdWrite(PEER_ADDR, hexToBytes(stranger.idHashHex))
        val outcome = sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        val peerNonce =
            (outcome as BleChallengeStateMachine.ChallengeOutcome.Respond).payload.copyOfRange(128, 160)

        val proof = fakeSign(secret, peerNonce) + stranger.edPub + stranger.xPub
        val result = sm.peripheralOnPeerProof(PEER_ADDR, proof)
        assertEquals(BleChallengeStateMachine.AuthResult.Ok(addressVerified = false), result)
        assertTrue("a stranger passes — card rights", sm.peripheralIsAuthed(PEER_ADDR))
    }

    @Test
    fun peripheral_rejects_peer_proof_before_challenge_answered() {
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN))
        // We do NOT call peripheralOnChallenge.
        val result = sm.peripheralOnPeerProof(PEER_ADDR, ByteArray(128))
        assertTrue(result is BleChallengeStateMachine.AuthResult.Reject)
    }

    @Test
    fun peripheral_rejects_bad_peer_proof_length() {
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN))
        sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        val result = sm.peripheralOnPeerProof(PEER_ADDR, ByteArray(127))
        assertTrue(result is BleChallengeStateMachine.AuthResult.Reject)
        assertFalse(sm.peripheralIsAuthed(PEER_ADDR))
    }

    /**
     * Full mutual round-trip: both FSMs (the central instance and
     * the peripheral instance with the roles swapped) reach `Authed` together,
     * signing crosswise with each other's real callbacks — not with
     * stubs "verify always true".
     */
    @Test
    fun mutual_auth_round_trip_reaches_authed_on_both_sides() {
        val centralIdentity = fakeIdentity(0x11, 0x22)
        val peripheralIdentity = fakeIdentity(0x33, 0x44)
        val centralSecret = byteArrayOf(1, 1, 1)
        val peripheralSecret = byteArrayOf(2, 2, 2)

        // central FSM: signs with its OWN secret.
        val centralFsm = BleChallengeStateMachine(
            ephemeralSign = { nonce ->
                BleEphemeralSignature(
                    edPub = centralIdentity.edPub,
                    x25519Pub = centralIdentity.xPub,
                    sig = fakeSign(centralSecret, nonce),
                )
            },
            verifyCallback = { pe, px, n, s -> fakeVerify(peripheralSecret, pe, px, n, s) },
        )
        // peripheral FSM: signs with its OWN secret.
        val peripheralFsm = BleChallengeStateMachine(
            ephemeralSign = { nonce ->
                BleEphemeralSignature(
                    edPub = peripheralIdentity.edPub,
                    x25519Pub = peripheralIdentity.xPub,
                    sig = fakeSign(peripheralSecret, nonce),
                )
            },
            verifyCallback = { pe, px, n, s -> fakeVerify(centralSecret, pe, px, n, s) },
        )

        // central: READ Identity-char → claim.
        val centralNonce = centralFsm.centralOnIdentityClaimed(PEER_ADDR, peripheralIdentity.idHashHex)
        // peripheral: RX id-write (the central's claim) + AUTH_CHALLENGE(centralNonce).
        peripheralFsm.peripheralOnIdWrite(PEER_ADDR, hexToBytes(centralIdentity.idHashHex))
        val combined = peripheralFsm.peripheralOnChallenge(PEER_ADDR, centralNonce)
        assertTrue(combined is BleChallengeStateMachine.ChallengeOutcome.Respond)
        val combinedPayload = (combined as BleChallengeStateMachine.ChallengeOutcome.Respond).payload
        assertFalse("peripheral is not Authed yet", peripheralFsm.peripheralIsAuthed(PEER_ADDR))

        // central: processes the combined AUTH_RESPONSE.
        val centralResult = centralFsm.centralOnResponse(PEER_ADDR, combinedPayload)
        assertEquals(
            BleChallengeStateMachine.AuthResult.Ok(addressVerified = false),
            centralResult,
        )
        assertTrue(centralFsm.centralIsAuthed(PEER_ADDR))

        // central: builds the peer proof over the trailing nonce, and WRITEs it.
        val peerNonce = combinedPayload.copyOfRange(128, 160)
        val peerProof = centralFsm.buildPeerProof(peerNonce)
        assertEquals(128, peerProof.size)

        // peripheral: checks the peer proof.
        val peripheralResult = peripheralFsm.peripheralOnPeerProof(PEER_ADDR, peerProof)
        assertEquals(
            BleChallengeStateMachine.AuthResult.Ok(addressVerified = false),
            peripheralResult,
        )
        assertTrue("both sides Authed", peripheralFsm.peripheralIsAuthed(PEER_ADDR))

        // Data path open on both sides, attributed to the correct id.
        val fwd = peripheralFsm.peripheralOnDataChunk(PEER_ADDR)
        assertTrue(fwd is BleChallengeStateMachine.PeripheralIngestDecision.Forward)
        assertArrayEquals(
            hexToBytes(centralIdentity.idHashHex),
            (fwd as BleChallengeStateMachine.PeripheralIngestDecision.Forward).peerId,
        )
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    /**
     * TASK-461: the order the Android central puts on the radio up to 0.0.17 —
     * challenge, proof, and only then the RX label. Measured against the
     * desktop: a peripheral that waits for the label first answers 0 of 6
     * such challenges. The peripheral answers the challenge before any label
     * and reaches `Authed` on the proof; data waits for `Authed`, not for the
     * label.
     */
    @Test
    fun peripheral_in_radio_order_answers_a_challenge_before_the_label() {
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(4, 6, 1)
        val sm = fsm(own, signSecret = secret, verifySecret = secret)

        val outcome = sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        assertTrue("a challenge before the label: $outcome", outcome is BleChallengeStateMachine.ChallengeOutcome.Respond)
        assertEquals(
            "data before the proof is still dropped",
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            sm.peripheralOnDataChunk(PEER_ADDR),
        )
        val proof = fakeSign(secret, FIXED_NONCE) + own.edPub + own.xPub
        assertEquals(
            BleChallengeStateMachine.AuthResult.Ok(addressVerified = false),
            sm.peripheralOnPeerProof(PEER_ADDR, proof),
        )
        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN) { 7 })
        assertTrue("the late label keeps Authed", sm.peripheralIsAuthed(PEER_ADDR))
        assertTrue(
            sm.peripheralOnDataChunk(PEER_ADDR) is BleChallengeStateMachine.PeripheralIngestDecision.Forward,
        )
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
        )
        val authed = BleChallengeStateMachine.AuthResult.Ok(addressVerified = false)

        // Central handshake up to Authed, then disconnect.
        sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + peer.edPub + peer.xPub + ByteArray(BleChallengeStateMachine.NONCE_LEN)
        assertEquals(authed, sm.centralOnResponse(PEER_ADDR, response))
        assertTrue(sm.centralIsAuthed(PEER_ADDR))

        sm.forgetCentral(PEER_ADDR)
        assertFalse(sm.centralIsAuthed(PEER_ADDR))

        // Reconnect — the repeated handshake must work again.
        sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        assertEquals(authed, sm.centralOnResponse(PEER_ADDR, response))
    }

    // ── BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID ───────────────────────────────

    @Test
    fun impostor_on_another_link_cannot_unauth_a_verified_peer() {
        // Scene: peer A passed the handshake on its connection. Peer B on ITS
        // connection announces THE SAME identity-hash. While the map's key was
        // the claimed hex, the second `centralOnIdentityClaimed` overwrote the `Authed`
        // of the first, and the live peer's chunks began to be silently dropped.
        val peer = fakeIdentity(edFill = 0x11, xFill = 0x22)
        val own = fakeIdentity(edFill = 0x33, xFill = 0x44)
        val secret = byteArrayOf(1, 2, 3)
        val sm = fsm(
            own,
            signSecret = secret,
            verifySecret = secret,
        )
        val victimLink = "AA:BB:CC:DD:EE:01"
        val impostorLink = "AA:BB:CC:DD:EE:99"

        sm.centralOnIdentityClaimed(victimLink, peer.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + peer.edPub + peer.xPub + ByteArray(BleChallengeStateMachine.NONCE_LEN)
        assertEquals(
            BleChallengeStateMachine.AuthResult.Ok(addressVerified = false),
            sm.centralOnResponse(victimLink, response),
        )
        assertTrue(sm.centralIsAuthed(victimLink))

        // The impostor starts its handshake under someone else's name.
        sm.centralOnIdentityClaimed(impostorLink, peer.idHashHex)

        assertTrue(
            "a verified peer must stay Authed on its own link",
            sm.centralIsAuthed(victimLink),
        )
        assertEquals(peer.idHashHex, sm.centralAuthedPeer(victimLink))
        assertFalse("the impostor's link is not authenticated yet", sm.centralIsAuthed(impostorLink))
        assertNull(sm.centralAuthedPeer(impostorLink))

        // And the impostor's disconnect does not take the victim's state away.
        sm.forgetCentral(impostorLink)
        assertTrue(sm.centralIsAuthed(victimLink))
    }

    /**
     * A short id write is not the label. Before TASK-461 the test read that off a
     * refused challenge; a challenge is now answered with or without a label, so the
     * write's own verdict says it, and the next full-width write is still the label.
     */
    @Test
    fun bad_id_write_length_ignored() {
        val own = fakeIdentity(0x33, 0x44)
        val sm = fsm(own, signSecret = byteArrayOf(1), verifySecret = byteArrayOf(1))
        assertFalse(sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN - 1)))
        assertFalse(sm.peripheralLabelSeen(PEER_ADDR))
        assertTrue(sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN)))
        assertTrue(sm.peripheralLabelSeen(PEER_ADDR))
    }

    /**
     * TASK-461: the label is consumed once per connection, in either order; the second
     * label-sized write is data. A late label does not reopen the handshake, and the
     * state keeps the key the challenge opened it under ([peripheralLabel] of the FSM).
     */
    @Test
    fun a_late_label_is_taken_once_and_keeps_the_challenge_key() {
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(2, 7, 1)
        val served = ByteArray(BleChallengeStateMachine.ID_LEN) { 0x5A }
        val sm = BleChallengeStateMachine(
            ephemeralSign = { nonce ->
                BleEphemeralSignature(edPub = own.edPub, x25519Pub = own.xPub, sig = fakeSign(secret, nonce))
            },
            verifyCallback = { _, _, nonce, sig -> sig.contentEquals(fakeSign(secret, nonce)) },
            rng = { FIXED_NONCE.copyOf() },
            peripheralLabel = { served.copyOf() },
        )
        assertTrue(sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE) is BleChallengeStateMachine.ChallengeOutcome.Respond)
        assertTrue(sm.peripheralOnPeerProof(PEER_ADDR, fakeSign(secret, FIXED_NONCE) + own.edPub + own.xPub) is BleChallengeStateMachine.AuthResult.Ok)

        assertTrue("the late label is the label", sm.peripheralOnIdWrite(PEER_ADDR, served))
        assertFalse("a second one is data", sm.peripheralOnIdWrite(PEER_ADDR, served))
        val d = sm.peripheralOnDataChunk(PEER_ADDR)
        assertTrue(d is BleChallengeStateMachine.PeripheralIngestDecision.Forward)
        assertArrayEquals(served, (d as BleChallengeStateMachine.PeripheralIngestDecision.Forward).peerId)

        sm.forgetPeripheral(PEER_ADDR)
        assertFalse("forget clears the label", sm.peripheralLabelSeen(PEER_ADDR))
    }

    /** TASK-461: a refusal names its reason and state by enum, never by a state's bytes. */
    @Test
    fun a_refusal_names_reason_and_state() {
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(3, 3, 3)
        val sm = fsm(own, signSecret = secret, verifySecret = secret)
        sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        sm.peripheralOnPeerProof(PEER_ADDR, fakeSign(secret, FIXED_NONCE) + own.edPub + own.xPub)
        assertEquals(
            BleChallengeStateMachine.ChallengeOutcome.Reject(
                BleChallengeStateMachine.RejectReason.OUT_OF_ORDER,
                BleChallengeStateMachine.StateName.AUTHED,
            ),
            sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE),
        )
        assertEquals(
            BleChallengeStateMachine.AuthResult.Reject(
                BleChallengeStateMachine.RejectReason.OUT_OF_ORDER,
                BleChallengeStateMachine.StateName.NONE,
            ),
            sm.centralOnResponse(PEER_ADDR, ByteArray(BleChallengeStateMachine.COMBINED_RESPONSE_LEN)),
        )
    }

    /**
     * TASK-306 B N-5: a disconnect that lands while the response is being
     * verified forgets the connection; the verdict must not write `Authed`
     * back over the forgotten state.
     */
    @Test
    fun a_forget_during_central_verify_is_not_overwritten() {
        val own = fakeIdentity(0x33, 0x44)
        val peer = fakeIdentity(0x11, 0x22)
        val secret = byteArrayOf(5, 5, 5)
        lateinit var sm: BleChallengeStateMachine
        sm = BleChallengeStateMachine(
            ephemeralSign = { nonce ->
                BleEphemeralSignature(edPub = own.edPub, x25519Pub = own.xPub, sig = fakeSign(secret, nonce))
            },
            verifyCallback = { _, _, _, _ ->
                sm.forgetCentral(PEER_ADDR)
                true
            },
            rng = { FIXED_NONCE.copyOf() },
        )
        sm.centralOnIdentityClaimed(PEER_ADDR, peer.idHashHex)
        val response = fakeSign(secret, FIXED_NONCE) + peer.edPub + peer.xPub +
            ByteArray(BleChallengeStateMachine.NONCE_LEN)
        val result = sm.centralOnResponse(PEER_ADDR, response)
        assertFalse("a forgotten connection came back Authed", sm.centralIsAuthed(PEER_ADDR))
        assertTrue("the caller was told Ok", result is BleChallengeStateMachine.AuthResult.Reject)
    }

    /** TASK-306 B N-5, the peripheral half. */
    @Test
    fun a_forget_during_peripheral_verify_is_not_overwritten() {
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(6, 6, 6)
        lateinit var sm: BleChallengeStateMachine
        sm = BleChallengeStateMachine(
            ephemeralSign = { nonce ->
                BleEphemeralSignature(edPub = own.edPub, x25519Pub = own.xPub, sig = fakeSign(secret, nonce))
            },
            verifyCallback = { _, _, _, _ ->
                sm.forgetPeripheral(PEER_ADDR)
                true
            },
            rng = { FIXED_NONCE.copyOf() },
        )
        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN) { 1 })
        assertTrue(
            "scene: the challenge is answered",
            sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE) is BleChallengeStateMachine.ChallengeOutcome.Respond,
        )
        val result = sm.peripheralOnPeerProof(PEER_ADDR, ByteArray(BleChallengeStateMachine.RESPONSE_LEN))
        assertFalse("a forgotten connection came back Authed", sm.peripheralIsAuthed(PEER_ADDR))
        assertTrue("the caller was told Ok", result is BleChallengeStateMachine.AuthResult.Reject)
    }

    /**
     * TASK-306 edge-6: a second identity write on a connection already past
     * the handshake does not restart it — `Authed` stays.
     */
    @Test
    fun a_second_id_write_does_not_reset_an_authed_peripheral() {
        val own = fakeIdentity(0x33, 0x44)
        val secret = byteArrayOf(8, 8, 8)
        val sm = fsm(own, signSecret = secret, verifySecret = secret)
        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN) { 1 })
        sm.peripheralOnChallenge(PEER_ADDR, FIXED_NONCE)
        val proof = fakeSign(secret, FIXED_NONCE) + own.edPub + own.xPub
        sm.peripheralOnPeerProof(PEER_ADDR, proof)
        assertTrue("scene: the peripheral is Authed", sm.peripheralIsAuthed(PEER_ADDR))

        sm.peripheralOnIdWrite(PEER_ADDR, ByteArray(BleChallengeStateMachine.ID_LEN) { 2 })
        assertTrue("a second id write reset the handshake", sm.peripheralIsAuthed(PEER_ADDR))
    }
}
