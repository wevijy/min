// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.min_ffi.BleEphemeralSignature
import java.io.File
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.UUID

/**
 * TASK-459: the BLE GATT handshake against the corpus the desktop radio
 * (`min_transport::ble`) checks itself against too. The profile, the widths
 * and both signed messages are compared byte for byte; the signatures are
 * verified by the JDK's own Ed25519, not by the FFI, so the check does not
 * lean on the code it compares.
 */
class BleHandshakeVectorsTest {

    private val lines: List<String> by lazy {
        val file = File("../../crates/min-transport/src/ble/handshake_vectors.txt")
        assertTrue("no corpus at ${file.absolutePath} — the probe looks in the wrong place", file.isFile)
        file.readLines()
    }

    private fun values(key: String): List<String> =
        lines.filter { it.startsWith("$key=") }.map { it.substringAfter("$key=") }

    private fun value(key: String): String = values(key).single()

    private fun bytes(key: String): ByteArray = hex(value(key))

    private fun hex(s: String): ByteArray =
        ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private val sig = BleChallengeStateMachine.SIG_LEN
    private val pub = BleChallengeStateMachine.PUB_LEN
    private val proofLen = BleChallengeStateMachine.RESPONSE_LEN

    /** Split `sig ‖ ed ‖ x` the way both sides lay it out. */
    private fun parts(proof: ByteArray) = BleEphemeralSignature(
        edPub = proof.copyOfRange(sig, sig + pub),
        x25519Pub = proof.copyOfRange(sig + pub, proofLen),
        sig = proof.copyOfRange(0, sig),
    )

    /** JDK Ed25519 over `domain ‖ ed ‖ x ‖ nonce`. */
    private fun jdkVerify(ed: ByteArray, x: ByteArray, nonce: ByteArray, signature: ByteArray): Boolean {
        val spki = hex("302a300506032b6570032100") + ed
        val key = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
        return Signature.getInstance("Ed25519").run {
            initVerify(key)
            update(bytes("sig.domain") + ed + x + nonce)
            verify(signature)
        }
    }

    /** An FSM whose one-off pair signs with [proof] for [expectNonce]. */
    private fun fsm(proof: ByteArray, expectNonce: ByteArray, rngNonce: ByteArray) = BleChallengeStateMachine(
        ephemeralSign = { nonce ->
            assertArrayEquals("signed the wrong nonce", expectNonce, nonce)
            parts(proof)
        },
        verifyCallback = { ed, x, nonce, s -> jdkVerify(ed, x, nonce, s) },
        rng = { rngNonce.copyOf() },
    )

    @Test
    fun the_corpus_is_whole() {
        // A corpus that lost its lines would compare nothing.
        assertEquals(8, lines.count { it.startsWith("uuid.") })
        assertEquals(6, lines.count { it.startsWith("len.") })
        assertEquals(3, values("transcript").size)
        assertEquals(value("len.response").toInt(), bytes("response").size)
        assertEquals(value("len.proof").toInt(), bytes("proof").size)
    }

    @Test
    fun the_profile_matches() {
        val expected = mapOf(
            "uuid.service" to BleRadioManager.SERVICE_UUID,
            "uuid.tx" to BleRadioManager.TX_CHAR_UUID,
            "uuid.rx" to BleRadioManager.RX_CHAR_UUID,
            "uuid.identity" to BleRadioManager.IDENTITY_CHAR_UUID,
            "uuid.auth_challenge" to BleRadioManager.AUTH_CHALLENGE_CHAR_UUID,
            "uuid.auth_response" to BleRadioManager.AUTH_RESPONSE_CHAR_UUID,
            "uuid.auth_peer_response" to BleRadioManager.AUTH_PEER_RESPONSE_CHAR_UUID,
            "uuid.cccd" to BleRadioManager.CCCD_UUID,
        )
        for ((key, uuid) in expected) {
            assertEquals(key, UUID.fromString(value(key)), uuid)
        }
        assertEquals(value("len.label").toInt(), BleChallengeStateMachine.ID_LEN)
        assertEquals(value("len.nonce").toInt(), BleChallengeStateMachine.NONCE_LEN)
        assertEquals(value("len.sig").toInt(), sig)
        assertEquals(value("len.pub").toInt(), pub)
        assertEquals(value("len.proof").toInt(), proofLen)
        assertEquals(value("len.response").toInt(), BleChallengeStateMachine.COMBINED_RESPONSE_LEN)
        assertEquals(value("len.label").toInt(), bytes("label").size)
    }

    @Test
    fun the_corpus_signatures_verify_and_another_nonce_does_not() {
        val response = bytes("response")
        val p = parts(response.copyOfRange(0, proofLen))
        assertTrue(jdkVerify(p.edPub, p.x25519Pub, bytes("nonce.central"), p.sig))
        val c = parts(bytes("proof"))
        assertTrue(jdkVerify(c.edPub, c.x25519Pub, bytes("nonce.peripheral"), c.sig))
        // Live control: the verifier is not a constant `true`. The message is
        // flipped, not the signature: a flipped R is not a curve point, and the
        // JDK throws on it instead of answering.
        val otherNonce = bytes("nonce.peripheral").also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFalse(jdkVerify(c.edPub, c.x25519Pub, otherNonce, c.sig))
    }

    /** The peripheral, label first: the response is the corpus bytes, the proof passes. */
    @Test
    fun the_peripheral_reproduces_the_response_and_takes_the_proof() {
        val response = bytes("response")
        val fsm = fsm(response.copyOfRange(0, proofLen), bytes("nonce.central"), bytes("nonce.peripheral"))
        val addr = "AA:BB:CC:DD:EE:01"
        fsm.peripheralOnIdWrite(addr, bytes("label"))
        val out = fsm.peripheralOnChallenge(addr, bytes("nonce.central"))
        assertTrue("challenge after the label: $out", out is BleChallengeStateMachine.ChallengeOutcome.Respond)
        assertArrayEquals(response, (out as BleChallengeStateMachine.ChallengeOutcome.Respond).payload)
        val authed = fsm.peripheralOnPeerProof(addr, bytes("proof"))
        assertTrue("$authed", authed is BleChallengeStateMachine.AuthResult.Ok)
        assertTrue(fsm.peripheralOnDataChunk(addr) is BleChallengeStateMachine.PeripheralIngestDecision.Forward)
    }

    /** The central: the corpus response passes, and its proof is the corpus bytes. */
    @Test
    fun the_central_takes_the_response_and_reproduces_the_proof() {
        val fsm = fsm(bytes("proof"), bytes("nonce.peripheral"), bytes("nonce.central"))
        val addr = "AA:BB:CC:DD:EE:02"
        val labelHex = value("label")
        assertArrayEquals(bytes("nonce.central"), fsm.centralOnIdentityClaimed(addr, labelHex))
        val r = fsm.centralOnResponse(addr, bytes("response"))
        assertTrue("$r", r is BleChallengeStateMachine.AuthResult.Ok)
        assertEquals(labelHex, fsm.centralAuthedPeer(addr))
        val peerNonce = bytes("response").copyOfRange(proofLen, BleChallengeStateMachine.COMBINED_RESPONSE_LEN)
        assertArrayEquals(bytes("nonce.peripheral"), peerNonce)
        assertArrayEquals(bytes("proof"), fsm.buildPeerProof(peerNonce))
    }

    /**
     * The order the corpus records for the Android peripheral when the
     * challenge comes before the label. TASK-461 flipped the line to
     * `respond`: the Android central up to 0.0.17 sends the label after the
     * proof.
     */
    @Test
    fun a_challenge_before_the_label_is_what_the_corpus_says() {
        val response = bytes("response")
        val fsm = fsm(response.copyOfRange(0, proofLen), bytes("nonce.central"), bytes("nonce.peripheral"))
        val out = fsm.peripheralOnChallenge("AA:BB:CC:DD:EE:03", bytes("nonce.central"))
        val seen = when (out) {
            is BleChallengeStateMachine.ChallengeOutcome.Respond -> "respond"
            is BleChallengeStateMachine.ChallengeOutcome.Reject -> "reject"
        }
        assertEquals(value("android.challenge_first"), seen)
    }

    /**
     * TASK-461: both RX-label orders of the corpus, replayed on the Android peripheral
     * the way `BleRadioManager` drives it: a label-sized RX write asks
     * `peripheralOnIdWrite` first and is data only when that says no.
     */
    @Test
    fun the_android_peripheral_takes_both_label_orders() {
        val transcripts = values("transcript")
        assertEquals(3, transcripts.size)
        for (line in transcripts) {
            val (name, steps, outcomes) = line.split(':')
            val response = bytes("response")
            val fsm = fsm(response.copyOfRange(0, proofLen), bytes("nonce.central"), bytes("nonce.peripheral"))
            val addr = "AA:BB:CC:DD:EE:04"
            val seen = steps.split(',').map { step ->
                when (step) {
                    "rx_label" -> if (fsm.peripheralOnIdWrite(addr, bytes("label"))) "label" else "data?"
                    "challenge" -> when (fsm.peripheralOnChallenge(addr, bytes("nonce.central"))) {
                        is BleChallengeStateMachine.ChallengeOutcome.Respond -> "respond"
                        is BleChallengeStateMachine.ChallengeOutcome.Reject -> "reject"
                    }
                    "peer_proof" -> when (fsm.peripheralOnPeerProof(addr, bytes("proof"))) {
                        is BleChallengeStateMachine.AuthResult.Ok -> "authed"
                        is BleChallengeStateMachine.AuthResult.Reject -> "reject"
                    }
                    "rx_data" -> when (fsm.peripheralOnDataChunk(addr)) {
                        is BleChallengeStateMachine.PeripheralIngestDecision.Forward -> "data"
                        BleChallengeStateMachine.PeripheralIngestDecision.Drop -> "drop"
                    }
                    // A data chunk as long as a label: `BleRadioManager` asks the label
                    // question first, as it does for every label-sized RX write.
                    "rx_data_label_len" -> if (fsm.peripheralOnIdWrite(addr, ByteArray(value("len.label").toInt()))) {
                        "label"
                    } else {
                        when (fsm.peripheralOnDataChunk(addr)) {
                            is BleChallengeStateMachine.PeripheralIngestDecision.Forward -> "data"
                            BleChallengeStateMachine.PeripheralIngestDecision.Drop -> "drop"
                        }
                    }
                    else -> error("unknown step $step in $name")
                }
            }
            assertEquals(name, outcomes.split(','), seen)
        }
    }
}
