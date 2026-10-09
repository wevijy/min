// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.min_ffi.BleEphemeralSignature

/**
 * Audit probe F6 (BLE relay): a middle node that forwards the AUTH frames
 * between a victim central and a victim peripheral gets both sides to
 * `Authed`, but it gains nothing it could not get with its own one-off pair:
 * the BLE handshake proves possession of a throwaway key, not an identity
 * (`BLE-IDENTITY-CHAR-WORLD-READABLE`), and `Authed` is keyed by the
 * connection address and dropped on disconnect.
 *
 * Signatures are modelled so that only the holder of a secret can produce
 * them: `sig = H(secret‖nonce)‖H(nonce‖secret)`, `ed = H(secret)`, and the
 * verify oracle maps `ed` back to the secret it was derived from.
 */
class AuditProbeBleRelayTest {

    private class Party(seed: Byte) {
        val secret = ByteArray(32) { seed }
        val ed = sha(secret)
        val x = sha(ed)
        fun sign(nonce: ByteArray) = sha(secret + nonce) + sha(nonce + secret)
    }

    private val central = Party(0x01)
    private val peripheral = Party(0x02)
    private val attacker = Party(0x03)
    private val secretsByEd = listOf(central, peripheral, attacker).associateBy { it.ed.toList() }

    private fun verify(ed: ByteArray, nonce: ByteArray, sig: ByteArray): Boolean {
        val party = secretsByEd[ed.toList()] ?: return false
        return party.sign(nonce).contentEquals(sig)
    }

    private fun fsmOf(p: Party, nonceSeed: Byte) = BleChallengeStateMachine(
        ephemeralSign = { n -> BleEphemeralSignature(p.ed, p.x, p.sign(n)) },
        verifyCallback = { ed, _, n, s -> verify(ed, n, s) },
        rng = { ByteArray(BleChallengeStateMachine.NONCE_LEN) { nonceSeed } },
    )

    private val label = ByteArray(BleChallengeStateMachine.ID_LEN) { 0x5a }
    private val labelHex = label.joinToString("") { "%02x".format(it) }
    private val ok = BleChallengeStateMachine.AuthResult.Ok(addressVerified = false)

    /** Runs the handshake; [relay] = attacker forwards the victims' frames, else signs itself. */
    private fun handshake(
        victimCentral: BleChallengeStateMachine,
        victimPeripheral: BleChallengeStateMachine,
        attackerFsm: BleChallengeStateMachine?,
    ): Pair<BleChallengeStateMachine.AuthResult, BleChallengeStateMachine.AuthResult> {
        // Victim central connected to the attacker (address "ATT") and read its label.
        val n1 = victimCentral.centralOnIdentityClaimed("ATT", labelHex)
        // Attacker connected to the victim peripheral (address "ATT-C") as a central.
        victimPeripheral.peripheralOnIdWrite("ATT-C", label)
        val combined = if (attackerFsm == null) {
            // Relay: forward the victim central's nonce to the victim peripheral.
            val out = victimPeripheral.peripheralOnChallenge("ATT-C", n1)
            (out as BleChallengeStateMachine.ChallengeOutcome.Respond).payload
        } else {
            // No relay: the attacker answers with its own one-off pair.
            attackerFsm.peripheralOnIdWrite("VICTIM", label)
            val out = attackerFsm.peripheralOnChallenge("VICTIM", n1)
            (out as BleChallengeStateMachine.ChallengeOutcome.Respond).payload
        }
        val centralResult = victimCentral.centralOnResponse("ATT", combined)
        val peerNonce = combined.copyOfRange(
            BleChallengeStateMachine.RESPONSE_LEN,
            BleChallengeStateMachine.COMBINED_RESPONSE_LEN,
        )
        val proof = victimCentral.buildPeerProof(peerNonce)
        val peripheralResult = if (attackerFsm == null) {
            victimPeripheral.peripheralOnPeerProof("ATT-C", proof)
        } else {
            // The attacker proves itself to the victim peripheral with its own pair.
            val n2 = victimPeripheral.peripheralOnChallenge("ATT-C", n1)
            val p2 = (n2 as BleChallengeStateMachine.ChallengeOutcome.Respond).payload
            victimPeripheral.peripheralOnPeerProof(
                "ATT-C",
                attackerFsm.buildPeerProof(
                    p2.copyOfRange(
                        BleChallengeStateMachine.RESPONSE_LEN,
                        BleChallengeStateMachine.COMBINED_RESPONSE_LEN,
                    ),
                ),
            )
        }
        return centralResult to peripheralResult
    }

    @Test
    fun relayReachesNothingBeyondWhatTheAttackerReachesAlone() {
        val relayed = handshake(fsmOf(central, 0x11), fsmOf(peripheral, 0x22), null)
        val direct = handshake(fsmOf(central, 0x11), fsmOf(peripheral, 0x22), fsmOf(attacker, 0x33))
        assertEquals(ok to ok, relayed)
        assertEquals("the attacker alone gets the same outcome", relayed, direct)

        // Counter-arm: the signature model is not vacuous — presenting the victim
        // peripheral's key without its secret is rejected.
        val c = fsmOf(central, 0x11)
        val n1 = c.centralOnIdentityClaimed("ATT", labelHex)
        val forged = attacker.sign(n1) + peripheral.ed + peripheral.x +
            ByteArray(BleChallengeStateMachine.NONCE_LEN)
        assertTrue(c.centralOnResponse("ATT", forged) is BleChallengeStateMachine.AuthResult.Reject)
    }

    @Test
    fun authedDoesNotOutliveTheConnection() {
        val victimCentral = fsmOf(central, 0x11)
        val victimPeripheral = fsmOf(peripheral, 0x22)
        handshake(victimCentral, victimPeripheral, null)
        assertTrue(victimCentral.centralIsAuthed("ATT"))
        assertTrue(victimPeripheral.peripheralIsAuthed("ATT-C"))
        // DISCONNECTED cleanup on both legs.
        victimCentral.forgetCentral("ATT")
        victimPeripheral.forgetPeripheral("ATT-C")
        assertFalse(victimCentral.centralIsAuthed("ATT"))
        assertFalse(victimPeripheral.peripheralIsAuthed("ATT-C"))
        assertEquals(
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            victimPeripheral.peripheralOnDataChunk("ATT-C"),
        )
    }

    private companion object {
        fun sha(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
    }
}
