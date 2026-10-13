// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.identity.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * `SEC-BLE-SYMMETRIC-AUTH` — the fix: the peripheral moves to `Authed` only
 * AFTER the second round (`peripheralOnPeerProof`), not after the first answer to
 * the challenge; the caller (`BleRadioManager`) registers the peer in
 * `serverDeviceById` / calls `blePeerConnected` only on `AuthResult.Ok`
 * of this second round.
 *
 * `BLE-IDENTITY-CHAR-WORLD-READABLE` removed the id-binding from this round
 * (`bindingCallback`/`BleIdentityBinding`) entirely: the pairing is now one-off,
 * there is nothing to check the claimed address against by construction, `addressVerified` is
 * always
 * `false`. The former test `symmetricAuthClosesTheEvictionForAKnownPeer` (MISMATCH
 * stops an attacker who claims a foreign id) was removed together with the mechanism
 * it checked. Since then there is nothing to claim a foreign id with: `BleRadioManager`
 * keys `serverDeviceById` by a label that the peripheral mints itself for the
 * connection, not by a recorded id; the measurement of the keying —
 * `BleServerDeviceMapEvictionTest.aSecondLinkGetsItsOwnLabelKeyAndEvictsNothing`.
 */
class BleSymmetricAuthTest {

    private val realPeerId = ByteArray(AddressWidth.BYTES) { 0x11 }

    /** peripheral (victim): verify always passes — the test is not about the signature. */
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

    /** Runs both rounds to the end, returns the final [BleChallengeStateMachine.AuthResult]. */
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
            "scene precondition: challenge accepted, got $outcome"
        }
        val proofSig = ByteArray(BleChallengeStateMachine.SIG_LEN) { 0x00 }
        val proof = proofSig + proofEd + proofX
        return auth.peripheralOnPeerProof(deviceAddr, proof)
    }

    /**
     * Any second round that passed verify reaches `Authed` with
     * `addressVerified = false` — `BLE-IDENTITY-CHAR-WORLD-READABLE` removed
     * the very possibility of learning the permanent counterpart at this level, so
     * a known and an unknown id are no longer distinguished here in any way.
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
     * The first round (the answer to the challenge) by itself registers NOTHING —
     * the gate lives after the second round, not after the first. The counterfactual of this
     * assertion is `BleServerDeviceMapEvictionTest` (before the fix the registration
     * went from here).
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
        assertFalse("after ONLY the first round: not Authed", auth.peripheralIsAuthed(addr))
        assertEquals(
            BleChallengeStateMachine.PeripheralIngestDecision.Drop,
            auth.peripheralOnDataChunk(addr),
        )
    }
}
